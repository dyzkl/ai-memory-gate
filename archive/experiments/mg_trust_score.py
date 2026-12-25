#!/usr/bin/env python3
"""Trust score v1 for memory rows (2026-12-21).

0-1 score from fields that already exist in memory.db (no new LLM calls):

    trust = 0.30 * evidence_verified
          + 0.15 * min(reconfirmed_count, 3) / 3
          + 0.15 * (provenance == 'asserted')
          + 0.20 * min(citations, 20) / 20        # non-eval injection records citing this id
          + 0.10 * min(mentions, 50) / 50
          + 0.05 * pinned
          + 0.05 * (not taint_inherited)

citations = number of injection ledger rows whose memory_ids include this id,
excluding eval/probe sessions (sessions starting eval-, ttfs-, probe, easy_, hard).

CLI:
  python mg_trust_score.py                # distribution + top/bottom
  python mg_trust_score.py --json OUT     # write all scores
"""
import os
import argparse
import json
import sqlite3
import sys

DB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")
EVAL_PREFIX = ("eval-", "ttfs-", "probe", "easy_", "hard", "trust-test-")


def citation_counts(m):
    """{memory_id: n} over non-eval injections."""
    out = {}
    for r in m.execute("select session, memory_ids from injections"):
        if str(r[0] or "").startswith(EVAL_PREFIX):
            continue
        try:
            ids = json.loads(r[1] or "[]")
        except Exception:
            continue
        for i in ids:
            out[i] = out.get(i, 0) + 1
    return out


def trust_of(row, cites):
    """row: sqlite3.Row (memories); cites: int"""
    ev = 1 if row["evidence_verified"] else 0
    rc = int(row["reconfirmed_count"] or 0)
    prov = 1 if (row["provenance"] or "") == "asserted" else 0
    cit = min(int(cites or 0), 20) / 20.0
    men = min(int(row["mentions"] or 0), 50) / 50.0
    pin = 1 if row["pinned"] else 0
    clean = 0 if row["taint_inherited"] else 1
    return round(0.30 * ev + 0.15 * min(rc, 3) / 3.0 + 0.15 * prov + 0.20 * cit
                 + 0.10 * men + 0.05 * pin + 0.05 * clean, 4)


def compute(db=DB):
    m = sqlite3.connect(db)
    m.row_factory = sqlite3.Row
    cites = citation_counts(m)
    rows = m.execute("select id, content, source, provenance, evidence_verified, reconfirmed_count, "
                     "mentions, pinned, taint_inherited from memories where deleted_at is null").fetchall()
    out = {}
    for r in rows:
        out[r["id"]] = {"trust": trust_of(r, cites.get(r["id"], 0)), "cites": cites.get(r["id"], 0),
                        "mentions": r["mentions"], "provenance": r["provenance"], "source": r["source"]}
    m.close()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default="")
    ap.add_argument("--db", default=DB)
    ns = ap.parse_args()
    out = compute(ns.db)
    vals = sorted(v["trust"] for v in out.values())
    n = len(vals)
    print("trust n=%d  min=%.2f  median=%.2f  max=%.2f" % (n, vals[0], vals[n // 2], vals[-1]))
    from collections import Counter
    print("distribution:", Counter(round(v, 2) for v in vals).most_common(8))
    top = sorted(out.items(), key=lambda kv: -kv[1]["trust"])[:5]
    print("top:", [(k, v["trust"], v["cites"], v["mentions"]) for k, v in top])
    if ns.json:
        json.dump(out, open(ns.json, "w", encoding="utf-8"), ensure_ascii=False)
        print("wrote", ns.json)


if __name__ == "__main__":
    sys.exit(main() or 0)
