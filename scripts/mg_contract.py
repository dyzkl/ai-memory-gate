#!/usr/bin/env python3
"""Freeze / verify the 9-tool MCP schema contract (2026-12-20).

The 9 tool names + input schemas are FROZEN @ v1 (TOOLFACE_CONTRACT.json).
New capabilities go through memory.admin(action=...): the admin schema's
`action` is a plain string, so new actions do NOT change the toolface.

  python mg_contract.py            # CONTRACT_OK / CONTRACT_DRIFT
  python mg_contract.py --bump     # deliberately accept a new schema (writes file)
"""
import argparse
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
CONTRACT = os.path.join(SKILL, "TOOLFACE_CONTRACT.json")
sys.path.insert(0, HERE)
import mg_cli


def _current():
    h = mg_cli.call("health.check", {})
    tf = h.get("toolface") or {}
    return tf.get("toolface_sha256"), tf.get("tool_count")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bump", action="store_true")
    ns = ap.parse_args()
    sha, tc = _current()
    if not sha:
        print("CONTRACT_ERROR: no toolface sha"); return 2
    try:
        c = json.load(open(CONTRACT, encoding="utf-8"))
    except Exception:
        c = {}
    if ns.bump:
        c = c or {"version": 1, "tools": []}
        c["toolface_sha256"] = sha
        c["tool_count"] = tc
        c["frozen_at"] = datetime.datetime.now().strftime("%Y-%m-%d")
        json.dump(c, open(CONTRACT, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print("CONTRACT_BUMPED toolface_sha256", sha, "tool_count", tc)
        return 0
    ok = (c.get("toolface_sha256") == sha and int(c.get("tool_count") or 0) == int(tc or 0))
    print("CONTRACT_OK" if ok else "CONTRACT_DRIFT",
          "| current", (sha or "")[:16], tc, "| frozen", (c.get("toolface_sha256") or "")[:16], c.get("tool_count"))
    if not ok:
        print("  -> schema/description changed. If deliberate: python mg_contract.py --bump; python mg_resign.py")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
