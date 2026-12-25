#!/usr/bin/env python3
"""SUPERSEDE helper (2026-12-21): replace an old memory with a corrected statement.

Uses the existing bitemporal correction path: memory.propose(corrects=<old id>)
-> memory.approve -> old.valid_to=now, old.superseded_by=<new id>.

  python mg_supersede.py --old 1 --statement "new corrected text" [--dry-run]
  python mg_supersede.py --claim L2X-... --old 1     # use claim.statement

--dry-run only prints what it would do (no MCP call).
"""
import os
import argparse
import sys

sys.path.insert(0, os.path.join(os.path.expanduser("~"), ".workbuddy", "skills", "memory-gate", "scripts"))
import mg_cli

TARGET = "notes/kollab-extracted"


def supersede(old_id, statement, source="kollab-extracted", approved_by="reviewer", dry=False):
    print("propose corrects=%s: %s" % (old_id, statement[:100]))
    if dry:
        return {"dry": True}
    presp = mg_cli.call("memory.propose", {"target": TARGET, "content": statement, "source": source,
                                           "proposed_by": "workbuddy", "corrects": int(old_id),
                                           "reason": "SUPERSEDE: corrected statement"})
    print("  propose ->", str(presp)[:300])
    pid = presp.get("proposal_id")
    if not pid:
        return {"error": "no proposal_id", "resp": presp}
    aresp = mg_cli.call("memory.approve", {"proposal_id": int(pid), "approved_by": approved_by})
    print("  approve ->", str(aresp)[:300])
    print("  supersedes(old) ->", aresp.get("supersedes"))
    return {"proposal_id": pid, "memory_id": aresp.get("memory_id"), "supersedes": aresp.get("supersedes")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", type=int, required=True)
    ap.add_argument("--statement", default="")
    ap.add_argument("--claim", default="")
    ap.add_argument("--dry-run", action="store_true")
    ns = ap.parse_args()
    st = ns.statement
    if ns.claim and not st:
        import sqlite3
        k = sqlite3.connect(os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db"))
        r = k.execute("select statement from knowledge_claim where claim_uid=?", (ns.claim,)).fetchone()
        st = r[0] if r else ""
    if not st:
        print("need --statement or --claim"); return 2
    supersede(ns.old, st, dry=ns.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
