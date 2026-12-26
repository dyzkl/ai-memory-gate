#!/usr/bin/env python3
"""B4 Git-native signed replication log (multi-machine without a server).

    python scripts/mg_replog.py export <dir>     # append signed events for live memories
    python scripts/mg_replog.py verify <dir>     # offline verify chain + Ed25519 signatures
    python scripts/mg_replog.py demo             # 2-clone git sync self-test (temp dirs)

Event line (JSONL), append-only:
  {seq, prev, ts, memory_id, target, content_sha256, value_hash, state,
   public_key, alg, signature, chain_hash}
body    = seq,prev,ts,memory_id,target,content_sha256,value_hash,state
sig     = Ed25519(canonical(body))
chain   = sha256(canonical(body) + sig)   -> next event's prev

Transport = git (init/clone/pull/push). No ports, no server, works offline;
anyone can verify with the public_key embedded in each event.
"""
import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HOME = os.path.expanduser("~")
DB = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")
LOG = "replication.log"
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import ed25519_mini


def _canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha(s):
    if isinstance(s, str):
        s = s.encode("utf-8")
    return hashlib.sha256(s).hexdigest()


def _seed():
    for p in (os.environ.get("MEMORY_GATE_KEY_PATH"), os.environ.get("MEMORY_GATE_APPROVAL_KEY_PATH"),
              os.path.join(HOME, ".ai-memory-gate", "data", ".signing_key")):
        if p and os.path.isfile(p):
            b = open(p, "rb").read()[:32]
            if len(b) == 32:
                return b
    return None


def _body(seq, prev, ts, m):
    return {"seq": seq, "prev": prev, "ts": ts, "memory_id": m["id"], "target": m["target"],
            "content_sha256": _sha(m["content"] or ""), "value_hash": m["value_hash"] or "",
            "state": "SUPERSEDED" if m["superseded_by"] else "ACTIVE"}


def _event(body, seed):
    pub = ed25519_mini.public_key(seed).hex()
    sig = ed25519_mini.sign(_canon(body), seed).hex()
    return dict(body, public_key=pub, alg="Ed25519", signature=sig,
                chain_hash=_sha(_canon(body) + sig))


def export(dirpath):
    os.makedirs(dirpath, exist_ok=True)
    lp = os.path.join(dirpath, LOG)
    prev = "0" * 64
    seq = 0
    seen = set()
    if os.path.isfile(lp):
        for line in open(lp, encoding="utf-8"):
            if line.strip():
                e = json.loads(line)
                seq = e["seq"]; prev = e["chain_hash"]; seen.add(e["memory_id"])
    seed = _seed()
    if seed is None:
        print("REPLOG_FAILED no signing seed")
        return 1
    con = sqlite3.connect("file:%s?mode=ro" % DB.replace("?", "%3f"), uri=True)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(
        "SELECT id,target,content,value_hash,superseded_by FROM memories WHERE tenant='default' "
        "AND deleted_at IS NULL AND erased_at IS NULL ORDER BY id")]
    con.close()
    added = 0
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(lp, "a", encoding="utf-8") as f:
        for m in rows:
            if m["id"] in seen:
                continue
            body = _body(seq + 1, prev, ts, m)
            e = _event(body, seed)
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
            prev = e["chain_hash"]; seq += 1; added += 1
    print("REPLOG_EXPORT dir=%s added=%d total=%d" % (dirpath, added, seq))
    return 0


def verify(dirpath):
    lp = os.path.join(dirpath, LOG) if os.path.isdir(dirpath) else dirpath
    if not os.path.isfile(lp):
        print("REPLOG_FAILED no log: " + lp)
        return 1
    prev, seq, n = "0" * 64, 0, 0
    for i, line in enumerate(open(lp, encoding="utf-8"), 1):
        if not line.strip():
            continue
        e = json.loads(line)
        body = {k: e[k] for k in ("seq", "prev", "ts", "memory_id", "target", "content_sha256",
                                  "value_hash", "state")}
        if e.get("prev") != prev or e.get("seq") != seq + 1:
            print("REPLOG_FAILED chain break at line %d" % i); return 1
        ok = ed25519_mini.verify(bytes.fromhex(e["signature"]), _canon(body), bytes.fromhex(e["public_key"]))
        if not ok:
            print("REPLOG_FAILED bad signature at line %d (memory_id=%s)" % (i, e.get("memory_id"))); return 1
        if _sha(_canon(body) + e["signature"]) != e.get("chain_hash"):
            print("REPLOG_FAILED chain_hash mismatch at line %d" % i); return 1
        prev = e["chain_hash"]; seq += 1; n += 1
    print("REPLOG_VERIFY_OK events=%d last=%s" % (n, prev[:16]))
    return 0


def _git(cwd, *args):
    r = subprocess.run(["git"] + list(args), cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    if r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args[:2]), (r.stderr or r.stdout)[:200]))
    return r.stdout


def demo():
    tmp = tempfile.mkdtemp(prefix="mg_replog_demo_")
    global DB
    old_db = DB
    old_key = os.environ.get("MEMORY_GATE_KEY_PATH")
    try:
        # synthetic data so the demo is self-contained on any fresh host (CI)
        demo_db = os.path.join(tmp, "demo.db")
        con = sqlite3.connect(demo_db)
        con.execute("CREATE TABLE memories (id INTEGER PRIMARY KEY, tenant TEXT, target TEXT, "
                    "content TEXT, value_hash TEXT, superseded_by INTEGER, deleted_at TEXT, erased_at TEXT)")
        for i in (1, 2):
            c = "synthetic demo memory %d" % i
            con.execute("INSERT INTO memories (id,tenant,target,content,value_hash,superseded_by) "
                        "VALUES (?, 'default', ?, ?, ?, NULL)", (i, "demo/memory-%d" % i, c, _sha(c)))
        con.commit(); con.close()
        DB = demo_db
        keyfile = os.path.join(tmp, "demo.key")
        with open(keyfile, "wb") as f:
            f.write(bytes(range(32)))
        os.environ["MEMORY_GATE_KEY_PATH"] = keyfile
        remote = os.path.join(tmp, "remote.git")
        _git(tmp, "init", "--bare", "-q", remote)
        a = os.path.join(tmp, "a")
        b = os.path.join(tmp, "b")
        _git(tmp, "clone", "-q", remote, a)
        for d in (a,):
            _git(d, "config", "user.email", "replog@local")
            _git(d, "config", "user.name", "replog")
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            export(a)
        _git(a, "add", LOG)
        _git(a, "commit", "-q", "-m", "replog export")
        _git(a, "push", "-q", "origin", "HEAD")
        _git(tmp, "clone", "-q", remote, b)
        rc = verify(b)
        n = sum(1 for l in open(os.path.join(b, LOG), encoding="utf-8") if l.strip())
        print("REPLOG_GIT_SYNC_OK events=%d clones=2 (push A -> bare -> clone B, verified offline)" % n)
        return rc
    except Exception as e:
        print("REPLOG_DEMO_FAILED " + str(e)[:200])
        return 1
    finally:
        DB = old_db
        if old_key is None:
            os.environ.pop("MEMORY_GATE_KEY_PATH", None)
        else:
            os.environ["MEMORY_GATE_KEY_PATH"] = old_key
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export"); e.add_argument("dir")
    v = sub.add_parser("verify"); v.add_argument("dir")
    sub.add_parser("demo")
    ns = ap.parse_args()
    if ns.cmd == "export": return export(ns.dir)
    if ns.cmd == "verify": return verify(ns.dir)
    return demo()


if __name__ == "__main__":
    sys.exit(main())
