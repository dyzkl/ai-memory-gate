#!/usr/bin/env python3
"""Three-store trust-gradient status & rebuild (R1 两真一派生).

    python scripts/mg_store.py status [--json]
    python scripts/mg_store.py rebuild [--l1-limit 500] [--l2-limit 200] [--l3] [--yes]

Logical three stores / physical two truths + one derived:
  conversation.db  RAW    (irreplaceable, cold, backup)  ~/.conv-db/
  knowledge.db     DERIVED(rebuildable from conversation.event via mg_build)
  memory.db        TRUTH  (single writer, governance, backup) ~/.ai-memory-gate/data/

`rebuild` ONLY touches knowledge.db; never writes conversation.db or memory.db.
"""
import argparse
import json
import os
import sqlite3
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
HERE = os.path.dirname(os.path.abspath(__file__))
CONV = os.path.join(HOME, ".conv-db", "conversation.db")
KNOW = os.path.join(HOME, ".conv-db", "knowledge.db")
MEM = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")


def _stat(path, queries):
    out = {"path": path, "exists": os.path.isfile(path),
           "mb": round(os.path.getsize(path) / 1048576.0, 2) if os.path.isfile(path) else 0,
           "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(path)))
           if os.path.isfile(path) else None}
    if out["exists"]:
        try:
            con = sqlite3.connect(path)
            for k, q in queries.items():
                try:
                    out[k] = con.execute(q).fetchone()[0]
                except Exception:
                    out[k] = None
            con.close()
        except Exception as e:
            out["error"] = str(e)[:120]
    return out


def status():
    return {
        "model": "logical 3 stores / physical 2 truths + 1 rebuildable derived",
        "backup_policy": ["conversation.db (raw truth, cold)", "memory.db (governed truth, hot)"],
        "rebuildable": ["knowledge.db (from conversation.event via mg_build l1/l2/l3)"],
        "stores": {
            "conversation": {"tier": "RAW / irreplaceable", **_stat(CONV, {
                "events": "select count(*) from event",
                "sessions": "select count(*) from session"})},
            "knowledge": {"tier": "DERIVED / rebuildable", **_stat(KNOW, {
                "items": "select count(*) from knowledge_item",
                "claims": "select count(*) from knowledge_claim",
                "evidence": "select count(*) from item_evidence"})},
            "memory": {"tier": "GOVERNED TRUTH / single writer", **_stat(MEM, {
                "memories": "select count(*) from memories",
                "proposals": "select count(*) from proposals",
                "approvals": "select count(*) from approvals",
                "erasures": "select count(*) from erasures"})},
        },
    }


def rebuild(l1_limit=500, l2_limit=200, l3=False, yes=False, full=False):
    print("REBUILD PLAN (derived layer only: knowledge.db)")
    print("  l1: conversation.event -> knowledge_item (limit=%s)" % ("auto-batch 5000" if full else l1_limit))
    print("  l2: knowledge_item -> knowledge_claim candidates (limit=%s)" % ("auto-batch 2000" if full else l2_limit))
    if l3:
        print("  l3: accepted claims -> item_tag topics")
    print("  NEVER writes conversation.db or memory.db")
    if not yes:
        print("REBUILD_DRY_RUN pass --yes to execute")
        return 0
    if full:
        # P1: isolated audit showed ~77k missing L1 items (~72s full rebuild).
        # Batch in 5000-row chunks to keep each transaction small and progress visible.
        for i in range(1, 61):
            r = subprocess.run([sys.executable, os.path.join(HERE, "mg_build.py"), "l1", "--limit", "5000"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
            out = (r.stdout or r.stderr).strip()
            print("  l1 batch %02d: %s" % (i, out[:140]))
            if r.returncode != 0:
                print("REBUILD_FAILED at l1 batch %d" % i)
                return 1
            if "inserted=0" in out:
                break
        for i in range(1, 31):
            r = subprocess.run([sys.executable, os.path.join(HERE, "mg_build.py"), "l2", "--limit", "2000"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
            out = (r.stdout or r.stderr).strip()
            print("  l2 batch %02d: %s" % (i, out[:140]))
            if r.returncode != 0:
                print("REBUILD_FAILED at l2 batch %d" % i)
                return 1
            if "new_candidates=0" in out:
                break
        if l3:
            subprocess.run([sys.executable, os.path.join(HERE, "mg_build.py"), "l3"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
        print("REBUILD_OK (full derived knowledge.db refreshed)")
        return 0
    steps = [("l1", ["l1", "--limit", str(l1_limit)]),
             ("l2", ["l2", "--limit", str(l2_limit)])]
    if l3:
        steps.append(("l3", ["l3"]))
    for label, args in steps:
        r = subprocess.run([sys.executable, os.path.join(HERE, "mg_build.py")] + args,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
        print("  %s: %s" % (label, (r.stdout or r.stderr).strip()[:200]))
        if r.returncode != 0:
            print("REBUILD_FAILED at " + label)
            return 1
    print("REBUILD_OK (derived knowledge.db refreshed)")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status"); s.add_argument("--json", action="store_true")
    r = sub.add_parser("rebuild")
    r.add_argument("--l1-limit", type=int, default=500)
    r.add_argument("--l2-limit", type=int, default=200)
    r.add_argument("--l3", action="store_true")
    r.add_argument("--yes", action="store_true")
    r.add_argument("--full", action="store_true", help="auto-batch until L1/L2 coverage is complete")
    ns = ap.parse_args()
    if ns.cmd == "status":
        d = status()
        if ns.json:
            print(json.dumps(d, ensure_ascii=False, indent=1))
        else:
            print("three-store model: " + d["model"])
            for k, v in d["stores"].items():
                extra = " ".join("%s=%s" % (kk, v.get(kk)) for kk in v if kk not in
                                 ("path", "exists", "mb", "mtime", "tier") and v.get(kk) is not None)
                print("  %-13s %-32s %8.2fMB  mtime=%s  %s" % (
                    k, v["tier"], v["mb"], v["mtime"] or "-", extra))
            print("  backup: " + ", ".join(d["backup_policy"]))
            print("  rebuildable: " + ", ".join(d["rebuildable"]))
            try:
                from mgops.backup import cold_status
                cs = cold_status()
                if cs.get("ok"):
                    print("  raw_cold:  OK age=%s days latest=%s" % (
                        cs.get("age_days"), (cs.get("latest") or {}).get("name")))
                else:
                    print("  raw_cold:  MISSING -> run: mg backup cold")
            except Exception:
                pass
        return 0
    return rebuild(ns.l1_limit, ns.l2_limit, ns.l3, ns.yes, ns.full)


if __name__ == "__main__":
    sys.exit(main())
