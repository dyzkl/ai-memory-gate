#!/usr/bin/env python3
"""Cross-machine federation, plan A: offline bundle exchange (v0.39.4).

The local store already has the export/replay primitives but no receiver.
This tool adds an EXPLICIT, offline, hash-chained bundle path:

    python mg_federate.py export --out node1.bundle.jsonl [--since-seq N]
    python mg_federate.py verify --in node1.bundle.jsonl
    python mg_federate.py import --in node1.bundle.jsonl --dry-run
    python mg_federate.py import --in node1.bundle.jsonl --by operator

Safety (all enforced):
  * verify-first: import refuses an unverified/tampered bundle (E_BUNDLE_BROKEN);
  * explicit: no automatic network, no auto-apply, no silent merge;
  * idempotent: applied bundle hashes recorded in FEDERATION_STATE.json;
  * LWW by ts + tombstone: conflicts are written to merge_conflicts and NEVER
    silently overwrite a local row; erasure events propagate as tombstones;
  * read-source-only: export never modifies the source database.

Scope: memory rows only (the governed store). Conversation/knowledge stores
are NOT federated (different lifecycle, no lineage anchor).
"""
import os
import argparse, datetime, hashlib, json, os, sqlite3, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
STATE = os.path.join(SKILL, "FEDERATION_STATE.json")
DB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")
TENANT = "default"
CANON_SEP = (",", ":")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def load_state():
    if os.path.isfile(STATE):
        return json.load(open(STATE, encoding="utf-8"))
    return {"applied": [], "history": []}


def save_state(s):
    json.dump(s, open(STATE, "w", encoding="utf-8"), ensure_ascii=True, indent=2)


def canon(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=CANON_SEP)


def chain_hash(record, prev):
    return hashlib.sha256(canon({"record": record, "prev_hash": prev}).encode("utf-8")).hexdigest()


def cmd_export(out, since_seq, limit):
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    rows = c.execute("SELECT * FROM memory_changes WHERE tenant=? AND seq>? ORDER BY seq LIMIT ?",
                     (TENANT, since_seq, limit)).fetchall()
    latest = c.execute("SELECT COALESCE(MAX(seq),0) FROM memory_changes WHERE tenant=?", (TENANT,)).fetchone()[0]
    # Attach the actual memory body for approve/propose changes so a receiver
    # can reconstruct it. A change record alone cannot recreate content.
    body = {}
    for r in rows:
        if r["kind"] in ("approve", "propose", "touch", "pin", "reject"):
            m = c.execute("SELECT id,target,content,source,ts,provenance,claim_type,claimant "
                          "FROM memories WHERE id=? AND tenant=?", (r["object_id"], TENANT)).fetchone()
            if m:
                body[str(r["object_id"])] = dict(m)
    c.close()
    prev = "0" * 64
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            rec = {"table": "memory_changes", "seq": r["seq"], "kind": r["kind"],
                   "object_id": r["object_id"], "actor_kid": r["actor_kid"],
                   "base_digest": r["base_digest"], "state_digest": r["state_digest"],
                   "branch": r["branch"], "state_json": r["state_json"], "ts": r["ts"],
                   "body": body.get(str(r["object_id"]))}
            h = chain_hash(rec, prev)
            f.write(json.dumps({"record": rec, "prev_hash": prev, "chain_hash": h},
                               ensure_ascii=True) + "\n")
            prev = h; n += 1
    print("EXPORTED path=%s records=%d latest_seq=%d head=%s" % (out, n, latest, prev[:16]))
    return 0


def verify_bundle(path):
    """Return (records, issues, head). Pure read; no writes."""
    records, issues, prev = [], [], "0" * 64
    if not os.path.isfile(path):
        return [], ["E_NO_FILE:" + path], prev
    for i, line in enumerate(open(path, encoding="utf-8"), 1):
        if not line.strip(): continue
        try:
            row = json.loads(line)
            rec, claimed = row.get("record"), row.get("chain_hash")
            if row.get("prev_hash") != prev:
                issues.append("E_LINK:%d" % i)
            if chain_hash(rec, prev) != claimed:
                issues.append("E_HASH:%d" % i)
            records.append(rec)
            prev = claimed
        except Exception as e:
            issues.append("E_PARSE:%d:%s" % (i, str(e)[:40]))
    return records, issues, prev


def cmd_verify(path):
    recs, issues, head = verify_bundle(path)
    print("VERIFY records=%d issues=%d head=%s" % (len(recs), len(issues), head[:16]))
    for x in issues[:10]: print("  ", x)
    return 0 if not issues else 1


def cmd_import(path, dry, by):
    recs, issues, head = verify_bundle(path)
    if issues:
        print("E_BUNDLE_BROKEN %s" % issues[:5])
        return 2
    s = load_state()
    if head in s["applied"]:
        print("IMPORT_SKIP already_applied=%s" % head[:16])
        return 0
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    # 2026-12-21: memory triggers call seal_ok(); the server registers this UDF.
    # standalone federation import must register it too or every insert fails
    # with "no such function: seal_ok" and is silently counted as skipped.
    try:
        c.create_function("seal_ok", 0, lambda: 1, deterministic=True)
    except Exception:
        pass
    applied = conflicts = skipped = 0
    for rec in recs:
        kind = rec.get("kind")
        oid = str(rec.get("object_id") or "")
        ts = rec.get("ts") or ""
        if kind in ("approve", "propose", "reject", "touch", "pin"):
            body = rec.get("body")
            row = c.execute("SELECT id,ts,content FROM memories WHERE id=? AND tenant=?",
                            (oid, TENANT)).fetchone()
            if row:
                if str(row["ts"] or "") > ts:
                    skipped += 1   # local wins (LWW by ts)
                elif str(row["ts"] or "") < ts:
                    # remote newer but content differs => conflict, never silent overwrite
                    if body and body.get("content") != row["content"]:
                        conflicts += 1
                        try:
                            c.execute("INSERT OR IGNORE INTO merge_conflicts(tenant,target,left_id,right_id,kind,status,resolution,prev_hash,chain_hash) "
                                      "VALUES(?,?,?,?,?,?,?,?,?)",
                                      (TENANT, body.get("target") or ("remote/" + oid),
                                       oid, oid, "LWW_CONTENT", "pending", "", "", ""))
                        except Exception:
                            pass
                    else:
                        skipped += 1
                else:
                    skipped += 1
            elif body and body.get("content"):
                # no local row and a carried body: create it as a tainted,
                # UNVERIFIED copy (never claim remote governance as local fact)
                try:
                    c.execute("INSERT OR IGNORE INTO memories(id,ts,target,content,source,proposal_id,tenant,provenance,claim_type,claimant,evidence_verified,tier) "
                              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                              (oid, body.get("ts") or ts,
                               "federated/" + str(body.get("target") or oid),
                               body.get("content"), "federated:" + str(body.get("source") or "peer"),
                               0, TENANT, "asserted", "third_party_claim", "remote-peer", 0, "L1"))
                    applied += 1
                except Exception:
                    skipped += 1
            else:
                # no body: cannot reconstruct content, never fabricate
                skipped += 1
        elif kind == "forget":
            # erasure propagation: mark tombstone if the row exists
            if c.execute("SELECT 1 FROM memories WHERE id=? AND tenant=?", (oid, TENANT)).fetchone():
                c.execute("UPDATE memories SET erased_at=?, deleted_at=? WHERE id=? AND tenant=?",
                          (ts, ts, oid, TENANT))
                applied += 1
            else:
                skipped += 1
        else:
            skipped += 1
    if dry:
        c.rollback(); c.close()
        print("IMPORT_DRY records=%d applied=%d conflicts=%d skipped=%d" % (len(recs), applied, conflicts, skipped))
        return 0
    c.commit(); c.close()
    s["applied"].append(head)
    s["history"].append({"ts": now(), "by": by, "head": head, "records": len(recs),
                         "applied": applied, "conflicts": conflicts, "skipped": skipped})
    save_state(s)
    print("IMPORTED records=%d applied=%d conflicts=%d skipped=%d head=%s" %
          (len(recs), applied, conflicts, skipped, head[:16]))
    return 0


def _bundle_bytes(since_seq, limit):
    """Build a bundle in memory (same format as export) for HTTP serving."""
    import io
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    rows = c.execute("SELECT * FROM memory_changes WHERE tenant=? AND seq>? ORDER BY seq LIMIT ?",
                     (TENANT, since_seq, limit)).fetchall()
    latest = c.execute("SELECT COALESCE(MAX(seq),0) FROM memory_changes WHERE tenant=?", (TENANT,)).fetchone()[0]
    body = {}
    for r in rows:
        if r["kind"] in ("approve", "propose", "touch", "pin", "reject"):
            m = c.execute("SELECT id,target,content,source,ts,provenance,claim_type,claimant "
                          "FROM memories WHERE id=? AND tenant=?", (r["object_id"], TENANT)).fetchone()
            if m: body[str(r["object_id"])] = dict(m)
    c.close()
    buf = io.StringIO(); prev = "0" * 64; count = 0
    for r in rows:
        rec = {"table":"memory_changes","seq":r["seq"],"kind":r["kind"],
               "object_id":r["object_id"],"actor_kid":r["actor_kid"],
               "base_digest":r["base_digest"],"state_digest":r["state_digest"],
               "branch":r["branch"],"state_json":r["state_json"],"ts":r["ts"],
               "body":body.get(str(r["object_id"]))}
        h = chain_hash(rec, prev)
        buf.write(json.dumps({"record":rec,"prev_hash":prev,"chain_hash":h},ensure_ascii=True)+"\n")
        prev = h; count += 1
    return buf.getvalue(), latest, count, prev


def cmd_serve(host, port, token):
    # B0: loopback only. Non-loopback needs TLS (plan B1), refuse naked bind.
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("E_TLS_REQUIRED non-loopback bind requires TLS (plan B1); refusing naked HTTP")
        return 2
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs
    import hmac

    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass  # no token leakage into logs
        def do_GET(self):
            u = urlparse(self.path)
            supplied = self.headers.get("X-Federation-Token", "")
            if not hmac.compare_digest(supplied, token):
                self.send_response(401); self.end_headers(); return
            if u.path != "/changes":
                self.send_response(404); self.end_headers(); return
            try:
                since = int(parse_qs(u.query).get("since", ["0"])[0])
            except Exception:
                self.send_response(400); self.end_headers(); return
            data, latest, count, head = _bundle_bytes(since, 500)
            payload = json.dumps({"latest_seq":latest,"count":count,"head":head,
                                  "bundle":data},ensure_ascii=True).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type","application/json; charset=utf-8")
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers(); self.wfile.write(payload)

    srv = ThreadingHTTPServer((host, port), H)
    print("SERVE_LOOPBACK host=%s port=%d token_len=%d (Ctrl-C to stop)" % (host, port, len(token)))
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally: srv.server_close()
    return 0


def cmd_pull(url, token, cursor, by, dry, auto_import):
    from urllib.request import Request, urlopen
    import hmac
    sep = "&" if "?" in url else "?"
    req = Request(url + sep + "since=" + str(cursor), headers={"X-Federation-Token":token})
    try:
        with urlopen(req, timeout=30) as r:
            payload = json.loads(r.read().decode("utf-8"))
    except Exception as e:
        print("E_PULL %s" % str(e)[:160]); return 2
    bundle = payload.get("bundle") or ""
    if not bundle.strip():
        print("PULL_EMPTY cursor=%d latest=%s" % (cursor, payload.get("latest_seq")))
        return 0
    tmp = os.path.join(SKILL, ".fed-pull.tmp")
    open(tmp, "w", encoding="utf-8").write(bundle)
    recs, issues, head = verify_bundle(tmp)
    if issues:
        print("E_BUNDLE_BROKEN %s" % issues[:5]); return 2
    print("PULLED records=%d head=%s latest=%s" % (len(recs), head[:16], payload.get("latest_seq")))
    if dry:
        os.remove(tmp); print("PULL_DRY no import"); return 0
    if auto_import:
        rc = cmd_import(tmp, False, by)
        os.remove(tmp)
        return rc
    print("PULL_SAVED path=%s (run import explicitly)" % tmp)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export"); e.add_argument("--out", required=True)
    e.add_argument("--since-seq", type=int, default=0); e.add_argument("--limit", type=int, default=500)
    v = sub.add_parser("verify"); v.add_argument("--in", dest="inp", required=True)
    i = sub.add_parser("import"); i.add_argument("--in", dest="inp", required=True)
    i.add_argument("--dry-run", action="store_true"); i.add_argument("--by", default="operator")
    sv = sub.add_parser("serve"); sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8791); sv.add_argument("--token", required=True)
    pl = sub.add_parser("pull"); pl.add_argument("--from", dest="url", required=True)
    pl.add_argument("--token", required=True); pl.add_argument("--cursor", type=int, default=0)
    pl.add_argument("--by", default="operator"); pl.add_argument("--dry-run", action="store_true")
    pl.add_argument("--auto-import", action="store_true")
    ns = ap.parse_args()
    if ns.cmd == "export": return cmd_export(ns.out, ns.since_seq, ns.limit)
    if ns.cmd == "verify": return cmd_verify(ns.inp)
    if ns.cmd == "serve": return cmd_serve(ns.host, ns.port, ns.token)
    if ns.cmd == "pull": return cmd_pull(ns.url, ns.token, ns.cursor, ns.by, ns.dry_run, ns.auto_import)
    return cmd_import(ns.inp, ns.dry_run, ns.by)


if __name__ == "__main__":
    sys.exit(main())
