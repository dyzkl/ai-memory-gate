#!/usr/bin/env python3
"""Docs truth check / auto-fix (Phase5d, 2026-12-23).

The README carried "38 条治理记忆" and "GOVERNANCE.md 297+ 行" long after the
real numbers became 407 / 855+. This script derives those numbers from the
live store + files and either reports drift or writes a snapshot.

    python scripts/mg_docs_check.py           # exit 0 DOCS_OK, 1 DOCS_DRIFT
    python scripts/mg_docs_check.py --fix     # rewrite README from live state
"""
import argparse
import json
import os
import re
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _data_dir():
    return (os.environ.get("MEMORY_GATE_DATA_DIR")
            or os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data"))


def snapshot():
    dd = _data_dir()
    con = sqlite3.connect(os.path.join(dd, "memory.db"))
    try:
        def one(sql):
            return con.execute(sql).fetchone()[0]
        snap = {
            "memory_total": one("select count(*) from memories"),
            "memory_live": one("select count(*) from memories where deleted_at is null and erased_at is null"),
            "proposals_total": one("select count(*) from proposals"),
            "proposals_approved": one("select count(*) from proposals where status='approved'"),
            "injections": one("select count(*) from injections"),
            "erasures": one("select count(*) from erasures"),
        }
    finally:
        con.close()
    # three-store numbers (R1): conversation raw + knowledge derived
    snap["conv_events"] = snap["conv_sessions"] = None
    snap["know_items"] = snap["know_claims"] = snap["know_evidence"] = None
    try:
        cc = sqlite3.connect(os.path.join(os.path.expanduser("~"), ".conv-db", "conversation.db"))
        snap["conv_events"] = cc.execute("select count(*) from event").fetchone()[0]
        snap["conv_sessions"] = cc.execute("select count(*) from session").fetchone()[0]
        cc.close()
    except Exception:
        pass
    try:
        kc = sqlite3.connect(os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db"))
        snap["know_items"] = kc.execute("select count(*) from knowledge_item").fetchone()[0]
        snap["know_claims"] = kc.execute("select count(*) from knowledge_claim").fetchone()[0]
        snap["know_evidence"] = kc.execute("select count(*) from item_evidence").fetchone()[0]
        kc.close()
    except Exception:
        pass
    gov = os.path.join(ROOT, "GOVERNANCE.md")
    snap["governance_lines"] = len(open(gov, encoding="utf-8").read().splitlines())
    snap["data_dir"] = dd
    return snap


def apply_fix(snap):
    p = os.path.join(ROOT, "README.md")
    s = open(p, encoding="utf-8").read()
    s = re.sub(r"\d+ 条治理记忆(?:（\d+ live）)?",
               "%d 条治理记忆（%d live）" % (snap["memory_total"], snap["memory_live"]), s)
    s = re.sub(r"(GOVERNANCE\.md`?\s*—\s*治理规程（)\d+\+?\s*行",
               r"\g<1>%d 行" % snap["governance_lines"], s)
    if snap.get("conv_events") is not None:
        s = re.sub(r"AUTO_STORE_NUMBERS:.*",
                   "AUTO_STORE_NUMBERS: events=%d sessions=%d items=%d claims=%d evidence=%d" % (
                       snap["conv_events"], snap["conv_sessions"], snap["know_items"],
                       snap["know_claims"], snap["know_evidence"]), s)
    open(p, "w", encoding="utf-8").write(s)
    open(os.path.join(ROOT, "DOC_STATE.json"), "w", encoding="utf-8").write(
        json.dumps(snap, ensure_ascii=True, indent=1))
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fix", action="store_true")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args()
    snap = snapshot()
    if ns.fix:
        apply_fix(snap)
        print("DOCS_FIXED memory_total=%d live=%d governance_lines=%d" % (
            snap["memory_total"], snap["memory_live"], snap["governance_lines"]))
        return 0
    s = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    issues = []
    m = re.search(r"(\d+) 条治理记忆(?:（(\d+) live）)?", s)
    if not m:
        issues.append("README 缺 `N 条治理记忆` 声明")
    else:
        if int(m.group(1)) != snap["memory_total"]:
            issues.append("README 治理记忆 %s != live %d" % (m.group(1), snap["memory_total"]))
        if m.group(2) is not None and int(m.group(2)) != snap["memory_live"]:
            issues.append("README live %s != %d" % (m.group(2), snap["memory_live"]))
    m2 = re.search(r"GOVERNANCE\.md`?\s*—\s*治理规程（(\d+)\+?\s*行", s)
    if m2 and int(m2.group(1)) != snap["governance_lines"]:
        issues.append("README GOVERNANCE 行数 %s != %d" % (m2.group(1), snap["governance_lines"]))
    m3 = re.search(r"AUTO_STORE_NUMBERS:\s*events=(\d+)\s+sessions=(\d+)\s+items=(\d+)\s+claims=(\d+)\s+evidence=(\d+)", s)
    if not m3:
        issues.append("README 缺 AUTO_STORE_NUMBERS: 三库数字锚点")
    elif snap.get("conv_events") is not None:
        for i, key in enumerate(("conv_events", "conv_sessions", "know_items", "know_claims", "know_evidence")):
            if int(m3.group(i + 1)) != snap[key]:
                issues.append("README %s %s != %d" % (key, m3.group(i + 1), snap[key]))
    if ns.json:
        print(json.dumps({"snapshot": snap, "issues": issues}, ensure_ascii=True))
    else:
        print("docs memory=%d live=%d governance_lines=%d conv_events=%s know_items=%s" % (
            snap["memory_total"], snap["memory_live"], snap["governance_lines"],
            snap.get("conv_events"), snap.get("know_items")))
        for i in issues:
            print("  DRIFT:", i)
    if issues:
        print("DOCS_DRIFT (%d) — run: python scripts/mg_docs_check.py --fix" % len(issues))
        return 1
    print("DOCS_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
