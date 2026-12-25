#!/usr/bin/env python3
"""Documented audit-chain incident checker (never rewrites history).

    python scripts/mg_chain_incident.py check
    python scripts/mg_chain_incident.py attest --reason "..." --evidence "..."

Runs `memory.admin(action=chain_verify)` and compares the exact set of broken
rows against a documented incident manifest (~/.ai-memory-gate/chain_incidents.json).

Policy:
  - Known, documented breaks are reported as CHAIN_INCIDENT_DOCUMENTED (verdict
    stays `broken`; never silently accepted).
  - Any NEW break is reported as CHAIN_UNEXPECTED_BROKEN (rc=1) and must be
    investigated immediately.
  - This tool NEVER modifies memory_changes or any chained table: rewriting a
    chain to "fix" a hash destroys tamper evidence.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_cli

HOME = os.path.expanduser("~")
MANIFEST = os.path.join(HOME, ".ai-memory-gate", "chain_incidents.json")


def _broken_set():
    r = mg_cli.call("memory.admin", {"action": "chain_verify"})
    out = []
    for table, v in (r.get("tables") or {}).items():
        for b in (v.get("broken") or []):
            out.append({"table": table, "id": b.get("id"), "reason": b.get("reason")})
    return sorted(out, key=lambda x: (x["table"], str(x["id"]))), r.get("verdict")


def check():
    broken, verdict = _broken_set()
    man = {}
    try:
        man = json.load(open(MANIFEST, encoding="utf-8"))
    except Exception:
        pass
    known = {(str(k["table"]), str(k["id"])) for k in (man.get("incidents") or [])}
    current = {(b["table"], str(b["id"])) for b in broken}
    new = sorted(current - known)
    known_hit = sorted(current & known)
    ok = (not new) and (verdict == "intact" or bool(known_hit))
    result = {"chain_verdict": verdict, "broken_rows": broken,
              "documented": known_hit, "new_breaks": new,
              "status": ("CHAIN_UNEXPECTED_BROKEN" if new else
                         "CHAIN_INCIDENT_DOCUMENTED" if known_hit else "CHAIN_INTACT"),
              "note": "Documented breaks remain flagged; history is never rewritten."}
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if ok else 1


def attest(reason, evidence):
    broken, verdict = _broken_set()
    if not broken:
        print("CHAIN_INTACT nothing to attest")
        return 0
    try:
        man = json.load(open(MANIFEST, encoding="utf-8"))
    except Exception:
        man = {"version": 1, "incidents": []}
    known = {(str(k["table"]), str(k["id"])) for k in man.get("incidents") or []}
    added = 0
    for b in broken:
        key = (str(b["table"]), str(b["id"]))
        if key in known:
            continue
        man["incidents"].append({
            "table": b["table"], "id": b["id"], "reason": b["reason"],
            "attested_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "explanation": reason, "evidence": evidence,
            "policy": "preserve_tamper_evidence_no_rewrite"})
        added += 1
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    with open(MANIFEST + ".tmp", "w", encoding="utf-8") as f:
        json.dump(man, f, ensure_ascii=False, indent=1)
    os.replace(MANIFEST + ".tmp", MANIFEST)
    print("CHAIN_INCIDENT_ATTESTED added=%d manifest=%s" % (added, MANIFEST))
    return check()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    a = sub.add_parser("attest")
    a.add_argument("--reason", required=True)
    a.add_argument("--evidence", required=True)
    ns = ap.parse_args()
    return check() if ns.cmd == "check" else attest(ns.reason, ns.evidence)


if __name__ == "__main__":
    sys.exit(main())
