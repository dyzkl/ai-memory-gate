#!/usr/bin/env python3
"""Verify the eval dataset/result manifest (Backlog #11, 2026-12-23).

Checks:
  - evals/EVAL_MANIFEST.json datasets (review_tmp/, not copied): exists, bytes, sha256
  - evals/results/* bundled results: exists, bytes, sha256

    python scripts/mg_eval_manifest.py
    EVAL_MANIFEST_OK n=20   (16 datasets + 4 bundled results)

Override the workspace root with $MG_EVAL_ROOT (default ~/Documents/deepseek-harness/default-workspace).
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MAN = os.path.join(ROOT, "evals", "EVAL_MANIFEST.json")


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    if not os.path.isfile(MAN):
        print("EVAL_MANIFEST_FAILED missing " + MAN)
        return 1
    m = json.load(open(MAN, encoding="utf-8"))
    ws = os.environ.get("MG_EVAL_ROOT") or os.path.join(
        os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace")
    bad = []
    n = 0
    for e in m.get("datasets") or []:
        p = os.path.join(ws, e["path"])
        n += 1
        if not os.path.isfile(p):
            bad.append("missing " + e["name"]); continue
        if os.path.getsize(p) != e["bytes"]:
            bad.append("bytes " + e["name"])
        elif _sha(p) != e["sha256"]:
            bad.append("sha256 " + e["name"])
    for e in m.get("bundled_results") or []:
        p = os.path.join(ROOT, e["path"])
        n += 1
        if not os.path.isfile(p):
            bad.append("missing bundled " + e["name"]); continue
        if os.path.getsize(p) != e["bytes"] or _sha(p) != e["sha256"]:
            bad.append("bundled mismatch " + e["name"])
    if bad:
        print("EVAL_MANIFEST_FAILED n=%d bad=%s" % (n, "; ".join(bad)[:300]))
        return 1
    print("EVAL_MANIFEST_OK n=%d (datasets=%d bundled=%d)" % (
        n, len(m.get("datasets") or []), len(m.get("bundled_results") or [])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
