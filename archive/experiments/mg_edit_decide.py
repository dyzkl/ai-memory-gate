#!/usr/bin/env python3
"""Self-edit decision hints for L2_EXTRACTED candidates (2026-12-21).

  python mg_edit_decide.py [--claim-type L2_EXTRACTED] [--write]

Compares pending candidate statements with live approved memories using
character-bigram Jaccard. Emits NOOP (near-duplicate), SUPERSEDE_HINT or ADD hint.
It NEVER writes memory.db / never approves - hints only (unless --write, which
only writes a JSONL hint file under review_tmp).
"""
import argparse
import json
import os
import re
import sqlite3

KNOW = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")
MEM = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")
OUT = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "self_edit_decisions.jsonl")


def norm(s):
    return re.sub(r"[\s，。、；：,.!?;:\"'()（）\[\]【】]|的|了|和|与|及|是", "", (s or "").lower())


def grams(s):
    n = norm(s)
    return {n[i:i + 2] for i in range(len(n) - 1)} if len(n) > 1 else set()


def jacc(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--claim-type", default="L2_EXTRACTED")
    ap.add_argument("--write", action="store_true")
    ns = ap.parse_args()
    k = sqlite3.connect(KNOW); k.row_factory = sqlite3.Row
    m = sqlite3.connect(MEM); m.row_factory = sqlite3.Row
    mems = [(r["id"], r["content"], grams(r["content"])) for r in m.execute(
        "select id, content from memories where deleted_at is null and erased_at is null")]
    rows = k.execute("select claim_uid, statement from knowledge_claim where claim_type=? and status='pending_review'",
                     (ns.claim_type,)).fetchall()
    out = []
    for r in rows:
        st = r["statement"]; g = grams(st)
        best = (0.0, None, "")
        for mid, mc, mg in mems:
            s = jacc(g, mg)
            if s > best[0]:
                best = (s, mid, str(mc)[:80])
        if best[0] >= 0.60:
            hint = "NOOP_OR_SUPERSEDE"
        else:
            hint = "ADD"
        rec = {"claim_uid": r["claim_uid"], "statement": st, "best_memory_id": best[1],
               "similarity": round(best[0], 3), "hint": hint, "nearest": best[2]}
        out.append(rec)
        print("%-18s %.2f %-16s %s -> mem %s" % (r["claim_uid"], best[0], hint, st[:60], best[1]))
    if ns.write:
        with open(OUT, "w", encoding="utf-8") as f:
            for rec in out:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print("wrote", OUT)
    print("n=%d" % len(out))


if __name__ == "__main__":
    main()
