import os, json, base64, sys, time, re, urllib.request
from collections import Counter
import pyodbc
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

START = time.time()
DEADLINE = START + 19 * 60          # soft budget; job timeout 45 min

PII_KEYS = ["postcode", "postal", "address", "nhs", "policy", "dob", "birth",
            "surname", "firstname", "forename", "email", "recipient", "phone",
            "national_ins", "ni_number", "sortcode", "sort_code", "account_number"]


def enc_write(obj):
    key = base64.b64decode(os.environ.get("W34R4_KEY", "").replace("\ufeff", "").strip())
    out = json.dumps(obj, default=str, ensure_ascii=False).encode("utf-8")
    nonce = b"\x22" * 12
    ct = AESGCM(key).encrypt(nonce, out, None)
    with open("/tmp/out.enc", "wb") as f:
        f.write(nonce + ct)


def m(v):
    """Mask any value: first char + class marker + length. Never returns full PII."""
    if v is None:
        return None
    s = str(v)
    if s == "":
        return ""
    if len(s) <= 2:
        return "***"
    return s[0] + "***" + ("L%d" % len(s))


def idq(x):
    return "[" + str(x).replace("]", "]]") + "]"


def fq(s, t):
    return idq(s) + "." + idq(t)


def col(cols, *cands):
    low = {c.lower(): c for c in cols}
    for cd in cands:
        if cd in low:
            return low[cd]
    for cd in cands:
        for k, v in low.items():
            if cd in k:
                return v
    return None


def classify(msg, state=None):
    s = str(msg) + " " + str(state or "")
    if "40615" in s:
        return "40615"
    if "18456" in s:
        return "18456"
    if "4060" in s:
        return "DB_MISSING"
    if "HYT00" in s or "08S01" in s or "timeout expired" in s.lower() or "login timeout" in s.lower():
        return "HYT00"
    if "40613" in s:
        return "40613"          # database unavailable (serverless paused / restoring)
    if "223" in s:
        return "ERR223"
    return "ERR"


def connect(p, db=None):
    cs = ("Driver={ODBC Driver 18 for SQL Server};Server=tcp:%s,1433;Database=%s;"
          "UID=%s;PWD=%s;Encrypt=yes;TrustServerCertificate=no;Connection Timeout=15;"
          % (p["server"], db or p["db"], p["uid"], p["pwd"]))
    cnx = pyodbc.connect(cs, timeout=15)
    cnx.timeout = 60
    return cnx


def fetch(cur, sql, args=()):
    cur.execute(sql, args)
    return cur.fetchall()


# ---------------------------------------------------------------- payload
s = os.environ.get("W34R4_PAYLOAD_B64", "").replace("\ufeff", "").strip()
if not s:
    enc_write({"tested": 0, "ok": 0, "results": [], "error": "EMPTY_PAYLOAD_SECRET"})
    print("TESTED=0 OK=0 ERR=EMPTY_PAYLOAD_SECRET")
    sys.exit(0)
try:
    pairs = json.loads(base64.b64decode(s).decode("utf-8"))
except Exception as e:
    enc_write({"tested": 0, "ok": 0, "results": [], "error": "DECODE:" + str(e)[:120]})
    print("TESTED=0 OK=0 ERR=DECODE")
    sys.exit(0)

# ---------------------------------------------------------------- egress
egress = None
for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
    try:
        egress = urllib.request.urlopen(url, timeout=12).read().decode().strip()[:40]
        break
    except Exception:
        pass

state = {"tested": 0, "ok": 0, "egress_ip": egress,
         "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(START)),
         "results": []}
results = state["results"]

# ---------------------------------------------------------------- pass 1: drift
print("PHASE1_START pairs=%d egress=%s" % (len(pairs), egress))
for p in pairs:
    row = {"tag": p["tag"], "kind": p["kind"], "server": p["server"],
           "db": p["db"], "uid": p["uid"], "status": None}
    cnx = None
    t0 = time.time()
    try:
        cnx = connect(p)
        cur = cnx.cursor()
        r = fetch(cur, "SELECT SUSER_SNAME(), DB_NAME(), @@SERVERNAME")
        row["sess"] = r[0][0]
        row["db_actual"] = r[0][1]
        row["server_actual"] = r[0][2]
        row["status"] = "OK"
        state["ok"] += 1
        try:
            row["user_perms"] = len(fetch(cur, "SELECT DISTINCT permission_name FROM fn_my_permissions(NULL,'DATABASE')"))
            row["is_sysadmin"] = fetch(cur, "SELECT IS_SRVROLEMEMBER('sysadmin')")[0][0]
            row["is_db_owner"] = fetch(cur, "SELECT IS_ROLEMEMBER('db_owner')")[0][0]
        except Exception as e:
            row["perm_err"] = str(e)[:100]
    except Exception as e:
        row["status"] = classify(e, getattr(e, "args", None))
        row["detail"] = str(e)[:300]
        if row["status"] == "DB_MISSING":
            # authenticate against master to separate "login dead" from "catalog name wrong"
            c2 = None
            try:
                c2 = connect(p, "master")
                k = c2.cursor()
                rr = fetch(k, "SELECT SUSER_SNAME()")
                row["master_auth"] = "OK"
                row["sess"] = rr[0][0]
                try:
                    dbs = [x[0] for x in fetch(k, "SELECT name FROM sys.databases ORDER BY name")]
                    row["databases"] = dbs[:80]
                    row["db_count"] = len(dbs)
                except Exception as e2:
                    row["dbs_err"] = str(e2)[:80]
            except Exception as e2:
                row["master_auth"] = classify(e2)
                row["master_detail"] = str(e2)[:200]
            finally:
                if c2:
                    try: c2.close()
                    except Exception: pass
    finally:
        if cnx:
            try: cnx.close()
            except Exception: pass
    row["elapsed_s"] = round(time.time() - t0, 1)
    results.append(row)
    state["tested"] = len(results)
    enc_write(state)
    print("P1 %-22s %-30s %-16s %s (%.1fs)" %
          (p["tag"], p["server"], p["db"], row["status"], row["elapsed_s"]))
    time.sleep(5)

print("PHASE1_DONE TALLY=%s" % json.dumps(dict(Counter(r["status"] for r in results))))

# ---------------------------------------------------------------- pass 2: deep
RICOH_TARGETS = ["StorageBlob", "StorageContainer", "Account", "Document",
                 "DocumentRecipient", "Job", "Blob"]


def deep(conn_row, p):
    """Bounded aggregates only. No row dumps, no per-row PII."""
    out = {"tag": p["tag"]}
    if time.time() > DEADLINE - 90:
        out["skipped"] = "budget"
        return out
    try:
        cnx = connect(p)
    except Exception as e:
        out["reconnect"] = classify(e, getattr(e, "args", None))
        return out
    try:
        cur = cnx.cursor()
        tabs = [(r[0], r[1]) for r in fetch(cur,
                "SELECT s.name,t.name FROM sys.tables t JOIN sys.schemas s "
                "ON s.schema_id=t.schema_id")]
        out["table_count"] = len(tabs)
        rc = {}
        try:
            for sch, tbl, n in fetch(cur,
                    "SELECT s.name,t.name,SUM(p.row_count) FROM sys.dm_db_partition_stats p "
                    "JOIN sys.tables t ON t.object_id=p.object_id "
                    "JOIN sys.schemas s ON s.schema_id=t.schema_id "
                    "WHERE p.index_id IN (0,1) GROUP BY s.name,t.name"):
                rc[(sch, tbl)] = int(n or 0)
            out["total_rows"] = sum(rc.values())
        except Exception as e:
            out["rowcount_err"] = str(e)[:100]
        ranked = sorted(tabs, key=lambda x: -rc.get(x, 0))
        out["top_tables"] = [{"t": "%s.%s" % (s_, t), "rows": rc.get((s_, t))} for s_, t in ranked[:15]]

        # --- ricoh attribution
        if p["tag"] == "W34-RICOH":
            found = {}
            for base in RICOH_TARGETS:
                for s_, t in tabs:
                    if t.lower() == base.lower():
                        found[base] = (s_, t)
                        break
            out["ricoh_tables_found"] = sorted(found.keys())
            for base in ("StorageBlob", "StorageContainer", "Account", "Document",
                         "DocumentRecipient", "Job"):
                if base in found:
                    out["count_" + base] = rc.get(found[base])
            if "StorageBlob" in found:
                bs, bt = found["StorageBlob"]
                bcols = [r[0] for r in fetch(cur,
                        "SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id "
                        "JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=? AND t.name=?", (bs, bt))]
                c_owner = col(bcols, "owneraccountid", "owner_account_id", "accountid", "account")
                c_size = col(bcols, "size", "bytes", "length")
                c_cont = col(bcols, "storagecontainerid", "containerid", "container")
                c_del = col(bcols, "deleted", "isdeleted")
                out["blob_cols_used"] = {"owner": c_owner, "size": c_size,
                                         "container": c_cont, "deleted": c_del}
                B = fq(bs, bt)
                where = ""
                if c_del:
                    where = " WHERE (%s IS NULL OR %s=0)" % (idq(c_del), idq(c_del))
                try:
                    tot = fetch(cur, "SELECT COUNT(*), SUM(CAST(%s AS bigint)) FROM %s%s"
                                % (idq(c_size), B, where))[0] if c_size else \
                                fetch(cur, "SELECT COUNT(*), NULL FROM %s%s" % (B, where))[0]
                    out["blob_total"] = {"blobs": int(tot[0] or 0),
                                         "bytes": int(tot[1] or 0) if tot[1] else 0}
                except Exception as e:
                    out["blob_total_err"] = str(e)[:120]

                if "Account" in found and c_owner:
                    a_s, a_t = found["Account"]
                    A = fq(a_s, a_t)
                    acols = [r[0] for r in fetch(cur,
                            "SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id "
                            "JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=? AND t.name=?", (a_s, a_t))]
                    a_id = col(acols, "accountid")
                    a_name = col(acols, "name", "accountname")
                    a_mn = col(acols, "mnemonic")
                    a_par = col(acols, "parentaccountid")
                    if a_id and a_name:
                        sel = [idq(a_name) + " AS org"] + ([idq(a_mn)] if a_mn else []) + \
                              ([idq(a_par)] if a_par else []) + \
                              ["COUNT(*) AS blobs", "COUNT(DISTINCT %s) AS containers" % idq(c_cont) if c_cont else "0 AS containers",
                               "SUM(CAST(%s AS bigint)) AS bytes" % idq(c_size) if c_size else "0 AS bytes"]
                        sql = ("SELECT TOP 60 %s FROM %s b LEFT JOIN %s a ON a.%s = b.%s%s "
                               "GROUP BY %s ORDER BY bytes DESC"
                               % (", ".join(sel), B, A, idq(a_id), idq(c_owner), where,
                                  ", ".join([idq(a_name)] + ([idq(a_mn)] if a_mn else []) + ([idq(a_par)] if a_par else []))))
                        try:
                            rows = fetch(cur, sql)
                            cols = [d[0] for d in cur.description]
                            orgs = []
                            for r in rows:
                                d = dict(zip(cols, r))
                                orgs.append({
                                    "org": (d.get("org") or "(unattributed)"),
                                    "mnemonic": d.get("Mnemonic") or d.get("mnemonic"),
                                    "parent": d.get("ParentAccountId") or d.get("parentaccountid"),
                                    "blobs": int(d.get("blobs") or 0),
                                    "containers": int(d.get("containers") or 0),
                                    "bytes": int(d.get("bytes") or 0),
                                })
                            out["attribution"] = orgs
                            out["attribution_orgs"] = len(orgs)
                        except Exception as e:
                            out["attribution_err"] = str(e)[:200]
                    # account path sample (names only, bounded)
                    try:
                        acols2 = acols
                        ncol = col(acols2, "name")
                        if ncol:
                            rows = fetch(cur, "SELECT TOP 40 * FROM %s" % A)
                            cols2 = [d[0] for d in cur.description]
                            keep = [i for i, c in enumerate(cols2)
                                    if c.lower() in ("name", "mnemonic", "accountid", "parentaccountid", "parentname")]
                            out["account_sample"] = [
                                {cols2[i]: (r[i] if str(cols2[i]).lower() in ("accountid", "parentaccountid") and r[i] and len(str(r[i])) > 8 else m(r[i])) for i in keep}
                                for r in rows[:20]]
                    except Exception as e:
                        out["account_sample_err"] = str(e)[:100]

                # container-level rollup (GUID names -> owning org)
                if "StorageContainer" in found and c_cont:
                    cs, ct = found["StorageContainer"]
                    C = fq(cs, ct)
                    ccols = [r[0] for r in fetch(cur,
                            "SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id "
                            "JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=? AND t.name=?", (cs, ct))]
                    cc_id = col(ccols, "storagecontainerid")
                    cc_name = col(ccols, "name")
                    if cc_id and cc_name and "Account" in found and c_owner:
                        try:
                            sql = ("SELECT TOP 25 c.%s AS container, ISNULL(a.%s,'(none)') AS org, "
                                   "COUNT(*) AS blobs, SUM(CAST(b.%s AS bigint)) AS bytes "
                                   "FROM %s b JOIN %s c ON c.%s=b.%s LEFT JOIN %s a ON a.%s=b.%s%s "
                                   "GROUP BY c.%s, a.%s ORDER BY bytes DESC"
                                   % (idq(cc_name), idq(a_name), idq(c_size), B, C, idq(cc_id), idq(c_cont),
                                      A, idq(a_id), idq(c_owner), where, idq(cc_name), idq(a_name)))
                            rows = fetch(cur, sql)
                            out["top_containers"] = [
                                {"container": str(r[0])[:40], "org": r[1],
                                 "blobs": int(r[2] or 0), "bytes": int(r[3] or 0)} for r in rows]
                        except Exception as e:
                            out["container_err"] = str(e)[:160]
                # distinct owner values incl NULL
                if c_owner:
                    try:
                        out["distinct_owners"] = int(fetch(cur,
                            "SELECT COUNT(DISTINCT %s) FROM %s%s" % (idq(c_owner), B, where))[0][0])
                        out["null_or_missing_owner"] = int(fetch(cur,
                            "SELECT COUNT(*) FROM %s b LEFT JOIN %s a ON a.%s=b.%s "
                            "WHERE a.%s IS NULL" % (B, A, idq(a_id), idq(c_owner), idq(a_id)))[0][0]) \
                            if "Account" in found else None
                    except Exception as e:
                        out["owner_count_err"] = str(e)[:120]
                # recipient PII classes on DocumentRecipient
                if "DocumentRecipient" in found:
                    ds, dt = found["DocumentRecipient"]
                    D = fq(ds, dt)
                    dcols = [r[0] for r in fetch(cur,
                            "SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id "
                            "JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=? AND t.name=?", (ds, dt))]
                    picks = [c for c in dcols if any(k in c.lower() for k in PII_KEYS)][:4]
                    cls = {}
                    for c in picks:
                        try:
                            cls[c] = int(fetch(cur, "SELECT COUNT(DISTINCT %s) FROM %s" % (idq(c), D))[0][0])
                        except Exception as e:
                            cls[c] = "ERR:" + str(e)[:40]
                    out["DocumentRecipient_pii_classes"] = cls
                    if picks:
                        try:
                            rows = fetch(cur, "SELECT TOP 5 %s FROM %s" % (", ".join(idq(c) for c in picks), D))
                            out["DocumentRecipient_sample_masked"] = [[m(v) for v in r] for r in rows]
                        except Exception as e:
                            out["sample_err"] = str(e)[:100]
        # --- generic PII planes for every OK db
        pii = {}
        for s_, t in ranked[:5]:
            if rc.get((s_, t), 0) == 0:
                continue
            try:
                tcols = [r[0] for r in fetch(cur,
                        "SELECT c.name FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id "
                        "JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=? AND t.name=?", (s_, t))]
            except Exception:
                continue
            picks = [c for c in tcols if any(k in c.lower() for k in PII_KEYS)][:4]
            if not picks:
                continue
            entry = {"rows": rc.get((s_, t)), "cols": {}}
            for c in picks:
                try:
                    entry["cols"][c] = int(fetch(cur, "SELECT COUNT(DISTINCT %s) FROM %s"
                                                 % (idq(c), fq(s_, t)))[0][0])
                except Exception as e:
                    entry["cols"][c] = "ERR:" + str(e)[:40]
            try:
                rows = fetch(cur, "SELECT TOP 5 %s FROM %s" % (", ".join(idq(c) for c in picks), fq(s_, t)))
                entry["sample_masked"] = [[m(v) for v in r] for r in rows]
            except Exception:
                pass
            entry["table"] = "%s.%s" % (s_, t)
            pii["%s.%s" % (s_, t)] = entry
        out["pii_tables"] = pii
    except Exception as e:
        out["error"] = str(e)[:250]
    finally:
        try: cnx.close()
        except Exception: pass
    return out


ok_rows = [(r, p) for r, p in zip(results, pairs) if r["status"] == "OK"]
print("PHASE2_START ok_pairs=%d" % len(ok_rows))
for r, p in ok_rows:
    if time.time() > DEADLINE - 60:
        r["deep"] = {"skipped": "budget"}
        break
    print("P2 start %s" % p["tag"])
    d = deep(r, p)
    r["deep"] = d
    enc_write(state)
    print("P2 done %s keys=%s" % (p["tag"], ",".join(sorted(d.keys()))[:160]))
    time.sleep(5)

state["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
state["elapsed_s"] = round(time.time() - START, 1)
enc_write(state)
print("DONE tested=%d ok=%d elapsed=%.0fs" % (state["tested"], state["ok"], state["elapsed_s"]))
print("TALLY=%s" % json.dumps(dict(Counter(r["status"] for r in results))))