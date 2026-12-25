#!/usr/bin/env python3
"""B1 auto_session layer CLI (2026-12-20).

Auto-captured session lines go into the auto_session layer WITHOUT human
approval. The layer is deliberately separate from approved memories:

  * default memory.search hides auto_session rows; pass include_auto_session=true
    to read them (they come back state=UNVERIFIED, claim_type=third_party_claim);
  * every write appends a memory_changes row (hash chain);
  * one batch can be rolled back as a unit;
  * suspicious / sensitive / non-auto-capture proposals are refused.

The switch is OFF by default (AUTO_SESSION_STATE.json).

  python mg_auto_session.py status
  python mg_auto_session.py enable --by lead
  python mg_auto_session.py disable
  python mg_auto_session.py write --limit 5 [--batch auto-20261220-01]
  python mg_auto_session.py rollback --batch auto-20261220-01
  python mg_auto_session.py list
"""
import argparse
import datetime
import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
STATE = os.path.join(SKILL, "AUTO_SESSION_STATE.json")
sys.path.insert(0, HERE)


def _db_path():
    root = os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
    return os.path.join(root, "memory.db")


def _pending_ids():
    c = sqlite3.connect(_db_path())
    rows = c.execute("select id from proposals where status='pending' and source like 'auto-capture:%' "
                     "order by id").fetchall()
    c.close()
    return [r[0] for r in rows]


def load_state():
    if os.path.isfile(STATE):
        return json.load(open(STATE, encoding="utf-8"))
    return {"enabled": False, "history": []}


def save_state(s):
    json.dump(s, open(STATE, "w", encoding="utf-8"), ensure_ascii=True, indent=2)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def cmd_status():
    s = load_state()
    print("AUTO_SESSION enabled=%s by=%s written=%s" %
          (s.get("enabled"), s.get("enabled_by"), s.get("written", 0)))


def cmd_enable(by):
    s = load_state()
    s["enabled"] = True
    s["enabled_by"] = by
    s["enabled_at"] = now()
    save_state(s)
    print("AUTO_SESSION_ENABLED by=%s" % by)


def cmd_disable():
    s = load_state()
    s["enabled"] = False
    s["disabled_at"] = now()
    save_state(s)
    print("AUTO_SESSION_DISABLED")


def write_ids(ids, batch):
    """Move given pending auto-capture proposal ids to the auto_session layer.

    Caller must have checked the switch. Returns a summary dict.
    """
    import mg_cli
    ok = err = 0
    errors = []
    for pid in ids:
        o = mg_cli.call("memory.admin", {"action": "auto_session_write",
                                          "proposal_id": int(pid), "batch": batch})
        if isinstance(o, dict) and o.get("status") == "auto_session":
            ok += 1
        else:
            err += 1
            errors.append({"proposal_id": pid, "resp": str(o)[:200]})
    return {"batch": batch, "attempted": len(ids), "written": ok, "errors": err,
            "error_sample": errors[:3]}


def cmd_write(limit, batch, ids_arg):
    s = load_state()
    if not s.get("enabled"):
        print("AUTO_SESSION_DISABLED run `mg_auto_session.py enable --by <name>` first")
        return 2
    if ids_arg:
        ids = [int(x) for x in ids_arg.split(",") if x.strip()]
    else:
        ids = _pending_ids()[:limit]
    if not ids:
        print("AUTO_SESSION_NO_PENDING")
        return 0
    batch = batch or ("auto-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S"))
    r = write_ids(ids, batch)
    s["written"] = int(s.get("written", 0)) + r["written"]
    s.setdefault("history", []).append({"ts": now(), "batch": batch, "attempted": r["attempted"],
                                         "written": r["written"], "errors": r["errors"]})
    save_state(s)
    print("AUTO_SESSION_WRITE attempted=%d written=%d errors=%d batch=%s" %
          (r["attempted"], r["written"], r["errors"], batch))
    if r["error_sample"]:
        for e in r["error_sample"]:
            print("   ERR", e)
    return 0


def cmd_rollback(batch):
    import mg_cli
    o = mg_cli.call("memory.admin", {"action": "auto_session_rollback", "batch": batch})
    print(json.dumps(o, ensure_ascii=True)[:1000])
    return 0


def cmd_list():
    import mg_cli
    o = mg_cli.call("memory.admin", {"action": "auto_session_list"})
    print(json.dumps(o, ensure_ascii=True)[:2000])
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    e = sub.add_parser("enable"); e.add_argument("--by", default="operator")
    sub.add_parser("disable")
    w = sub.add_parser("write")
    w.add_argument("--limit", type=int, default=5)
    w.add_argument("--batch", default="")
    w.add_argument("--ids", default="")
    r = sub.add_parser("rollback"); r.add_argument("--batch", required=True)
    sub.add_parser("list")
    ns = ap.parse_args()
    if ns.cmd == "status": return cmd_status()
    if ns.cmd == "enable": return cmd_enable(ns.by)
    if ns.cmd == "disable": return cmd_disable()
    if ns.cmd == "write": return cmd_write(ns.limit, ns.batch, ns.ids)
    if ns.cmd == "rollback": return cmd_rollback(ns.batch)
    return cmd_list()


if __name__ == "__main__":
    sys.exit(main())
