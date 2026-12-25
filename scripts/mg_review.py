#!/usr/bin/env python3
"""Batch review list for pending proposals (v0.38.4).

Human-in-the-loop, never silent: groups pending proposals by target/source,
shows risk hints (taint / claim_type / protected / sensitive / derived), and
approves a selected set with one EXPLICIT approver identity.

    python mg_review.py list [--group target|source] [--json]
    python mg_review.py approve --ids 1,2,3 --by reviewer --confirm "I reviewed these"
    python mg_review.py reject --ids 4,5 --by reviewer --reason "..." --confirm "..."

Approvals go through the normal memory.approve tool (gate, signature, chain).
No auto-approve, no wildcard, no `yes`; --confirm is mandatory text.
"""
import argparse
import datetime
import hashlib
import json
import os
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
SERVER = os.path.join(HERE, "memory_gate_server.py")
DB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")
LOG = os.path.join(SKILL, "REVIEW_LOG.jsonl")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def risk(p):
    flags = []
    if p.get("claim_type") == "third_party_claim": flags.append("THIRD_PARTY")
    if p.get("untrusted"): flags.append("UNTRUSTED_SOURCE")
    if p.get("suspicious"): flags.append("SUSPICIOUS")
    if p.get("protected"): flags.append("PROTECTED_NEEDS_ACK")
    if p.get("sensitivity") in ("confidential", "restricted"): flags.append("SENSITIVE:" + p["sensitivity"])
    if p.get("derived_from"): flags.append("HAS_DERIVATION")
    if (p.get("source") or "").startswith("auto-capture:"): flags.append("AUTO_CAPTURED")
    return flags


def fetch(group):
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    rows = [dict(r) for r in c.execute(
        "select id,target,source,proposed_by,claim_type,claimant,sensitivity,protected,"
        "suspicious,untrusted,derived_from,substr(content,1,160) as preview,ts "
        "from proposals where status='pending' and tenant='default' order by id")]
    groups = {}
    for r in rows:
        key = r.get(group) or "(none)"
        groups.setdefault(key, []).append({**r, "risk": risk(r)})
    return rows, groups


def call(tool, args, tenant="default"):
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("MEMORY_GATE_"): del env[k]
    env.update({
        "MEMORY_GATE_DATA_DIR": os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data"),
        "MEMORY_GATE_TENANT": tenant,
        "MEMORY_GATE_POLICY": os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "policy.json"),
        "MEMORY_GATE_KEY_PATH": os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed"),
    })
    p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", env=env)
    reqs = [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":args}}]
    p.stdin.write("\n".join(json.dumps(r, ensure_ascii=False) for r in reqs)+"\n")
    p.stdin.flush(); p.stdin.close()
    out,_ = p.communicate(timeout=120)
    for line in out.splitlines():
        try: r = json.loads(line)
        except Exception: continue
        if r.get("id") == 2:
            res = r.get("result", {})
            txt = res.get("content",[{}])[0].get("text","{}")
            try: return json.loads(txt)
            except Exception: return {"error": txt[:200]}
    return {"error":"no response"}


def decide(ids, by, confirm, reject=False, reason=""):
    if not confirm or len(confirm) < 6:
        print("E_CONFIRM_REQUIRED: --confirm must state what you reviewed (>=6 chars)")
        return 2
    results = []
    for pid in ids:
        args = {"proposal_id": pid, "approved_by": by if not reject else by}
        if reject:
            args["reason"] = reason or confirm
        else:
            args["note"] = confirm
        r = call("memory.admin" if reject else "memory.approve",
                 {"action":"reject", **args} if reject else args)
        results.append({"id": pid, "status": r.get("status") or ("rejected" if "error" not in r else "error"),
                        "error": r.get("error"), "memory_id": r.get("memory_id")})
    entry = {"ts": now(), "action": "reject" if reject else "approve", "by": by,
             "confirm": confirm, "ids": ids, "results": results,
             "note": "batch decision via mg_review; each call still went through the gate"}
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=True)+"\n")
    print(json.dumps(entry, ensure_ascii=True, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("list"); l.add_argument("--group", choices=("target","source"), default="target")
    l.add_argument("--json", action="store_true")
    a = sub.add_parser("approve"); a.add_argument("--ids", required=True); a.add_argument("--by", required=True)
    a.add_argument("--confirm", required=True)
    r = sub.add_parser("reject"); r.add_argument("--ids", required=True); r.add_argument("--by", required=True)
    r.add_argument("--reason", required=True); r.add_argument("--confirm", required=True)
    ns = ap.parse_args()
    if ns.cmd == "list":
        rows, groups = fetch(ns.group)
        if ns.json:
            print(json.dumps({"pending": len(rows), "groups": groups}, ensure_ascii=True, indent=2))
        else:
            print("PENDING %d groups=%d" % (len(rows), len(groups)))
            for key, items in groups.items():
                print("\n[%s] %d" % (key, len(items)))
                for p in items:
                    print("  #%-4d %-7s risk=%-45s %s" %
                          (p["id"], p["claim_type"][:7], ",".join(p["risk"]) or "-", p["preview"][:60]))
            print("\nAPPROVE: python mg_review.py approve --ids 1,2 --by <name> --confirm '...'")
        return 0
    ids = [int(x) for x in ns.ids.split(",") if x.strip()]
    if ns.cmd == "approve": return decide(ids, ns.by, ns.confirm)
    return decide(ids, ns.by, ns.confirm, reject=True, reason=ns.reason)


if __name__ == "__main__":
    sys.exit(main())
