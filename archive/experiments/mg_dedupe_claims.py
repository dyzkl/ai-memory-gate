#!/usr/bin/env python3
"""Dedupe candidate knowledge claims (2026-12-21).

Canonical hash + char-bigram Jaccard >= .85 (same rule as mg_extract / mg_build).
Dry-run by default.  --apply marks the redundant rows:

    status = 'rejected_duplicate'
    review_status = 'duplicate'

The keeper of a group: accepted / pending_review first, then earliest created_at,
then lowest claim_uid.  Rows are never deleted.

Usage:
  python mg_dedupe_claims.py                 # dry-run report
  python mg_dedupe_claims.py --apply
  python mg_dedupe_claims.py --threshold 0.85
"""
import os
import argparse
import itertools
import json
import re
import sqlite3
import sys

KNOW = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")
PREFIXES = ("L2CK-", "L2X-", "L2C-")


def _norm(s):
    return re.sub(r"[\s，。、；：,.!?;:\"'()（）\[\]【】\-]+", "", (s or "")).lower()


def _grams(s):
    n = _norm(s)
    return {n[i:i + 2] for i in range(len(n) - 1)} if len(n) > 1 else set()


def _jacc(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _rank(r):
    st = r["status"] or ""
    pri = 0 if st in ("accepted", "pending_review", "draft") else 1
    return (pri, r["created_at"] or "", r["claim_uid"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--knowledge-db", default=KNOW)
    ap.add_argument("--threshold", type=float, default=0.85)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--out", default="")
    ns = ap.parse_args()

    k = sqlite3.connect(ns.knowledge_db)
    k.row_factory = sqlite3.Row
    rows = k.execute("select claim_uid, claim_type, statement, status, created_at from knowledge_claim "
                     "where statement is not null").fetchall()
    cand = [r for r in rows if str(r["claim_uid"]).startswith(PREFIXES)]
    g = {r["claim_uid"]: _grams(r["statement"]) for r in cand}

    parent = {r["claim_uid"]: r["claim_uid"] for r in cand}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    pairs = []
    for (a, b) in itertools.combinations(cand, 2):
        ua, ub = a["claim_uid"], b["claim_uid"]
        j = _jacc(g[ua], g[ub])
        if j >= ns.threshold:
            pairs.append((round(j, 3), ua, ub))
            ra, rb = find(ua), find(ub)
            if ra != rb:
                parent[rb] = ra

    groups = {}
    for r in cand:
        groups.setdefault(find(r["claim_uid"]), []).append(r)

    by_uid = {r["claim_uid"]: r for r in cand}
    to_mark = []
    report = []
    for grp in groups.values():
        if len(grp) < 2:
            continue
        grp = sorted(grp, key=_rank)
        keeper = grp[0]
        for r in grp[1:]:
            to_mark.append(r["claim_uid"])
            report.append({"keep": keeper["claim_uid"], "dup": r["claim_uid"],
                           "statement": (r["statement"] or "")[:120]})

    print("candidates=%d pairs>=%.2f=%d groups=%d -> to_mark=%d" % (
        len(cand), ns.threshold, len(pairs), sum(1 for x in groups.values() if len(x) > 1), len(to_mark)))
    for p in pairs[:10]:
        print("  pair", p)

    if to_mark:
        print("marked:", to_mark[:20])
        if ns.apply:
            now = "2026-12-21T13:50:00+00:00"
            for u in to_mark:
                k.execute("update knowledge_claim set status='rejected_duplicate', review_status='duplicate' where claim_uid=?", (u,))
            k.commit()
            print("APPLIED %d -> rejected_duplicate" % len(to_mark))

    if ns.out:
        json.dump({"candidates": len(cand), "pairs": pairs, "marked": to_mark, "detail": report},
                  open(ns.out, "w", encoding="utf-8"), ensure_ascii=False)
    k.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
