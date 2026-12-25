#!/usr/bin/env python3
"""Retrieval evaluation for memory.search (v1, 2026-12-21).

  python mg_retrieval_eval.py [--set FILE] [--tag baseline] [--limit 10]

Reads a JSON eval set {name, queries:[{q, expected:[ids], origin}]}, calls
memory.search for each query through mg_cli (same MCP path as other clients),
computes hit@1, recall@5/10, MRR and latency, prints a table and appends one
summary line to review_tmp/retrieval_eval_history.jsonl.

NOTE: the set is a small regression set (expected = union of historical
injection memory_ids and hand labels from content), not a public benchmark.
"""
import argparse
import datetime
import json
import os
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mg_cli

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))  # not used robustly
DEF_SET = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "retrieval_eval_set.json")
HISTORY = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "retrieval_eval_history.jsonl")


def evaluate(set_path, tag, limit):
    doc = json.load(open(set_path, encoding="utf-8"))
    per = []
    for it in doc["queries"]:
        t = time.time()
        try:
            r = mg_cli.call("memory.search", {"query": it["q"], "limit": limit,
                                              "session": "eval-" + tag, "agent": "workbuddy"})
        except Exception as e:
            r = {"error": str(e)}
        dt = (time.time() - t) * 1000.0
        ids = [h.get("id") for h in (r.get("hits") or [])]
        exp = [int(x) for x in it["expected"]]
        exp_set = set(exp)
        hits = [x for x in ids if x in exp_set]
        rank = next((i + 1 for i, x in enumerate(ids) if x in exp_set), 0)
        rec = {k: (len(set(ids[:k]) & exp_set) / len(exp_set) if exp_set else 0.0) for k in (1, 3, 5, 10)}
        per.append({"q": it["q"], "expected": exp, "got": ids[:limit], "rank": rank, "ms": round(dt),
                    "recall1": rec[1], "recall3": rec[3], "recall5": rec[5], "recall10": rec[10],
                    "mrr": (1.0 / rank) if rank else 0.0})

    n = len(per)
    agg = {k: round(sum(x[k] for x in per) / n, 4) for k in ("recall1", "recall3", "recall5", "recall10", "mrr")}
    lat = sorted(x["ms"] for x in per)
    p50 = lat[len(lat) // 2] if lat else 0
    p95 = lat[min(len(lat) - 1, int(len(lat) * 0.95))] if lat else 0
    hit1 = sum(1 for x in per if x["rank"] == 1)
    print("== eval %s (%s) n=%d limit=%d ==" % (doc.get("name"), tag, n, limit))
    print("  hit@1 %.4f | recall@5 %.4f | recall@10 %.4f | MRR %.4f" % (hit1 / n, agg["recall5"], agg["recall10"], agg["mrr"]))
    print("  latency ms: p50 %d p95 %d max %d" % (p50, p95, max(lat) if lat else 0))
    bad = [x for x in per if x["rank"] != 1]
    print("  not-top1 (%d):" % len(bad))
    for x in bad[:12]:
        print("    %-38s rank=%-3s got=%s exp=%s" % (x["q"][:38], x["rank"], x["got"][:5], x["expected"][:5]))
    summary = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "tag": tag, "set": doc.get("name"),
               "n": n, "limit": limit, "hit@1": round(hit1 / n, 4), **agg,
               "latency_p50_ms": p50, "latency_p95_ms": p95, "latency_max_ms": max(lat) if lat else 0}
    os.makedirs(os.path.dirname(HISTORY), exist_ok=True)
    with open(HISTORY, "a", encoding="utf-8") as f:
        f.write(json.dumps(summary, ensure_ascii=False) + "\n")
    print("  appended ->", HISTORY)
    return summary, per


def warmup(timeout=180):
    """Warm the embedding model before timing (2026-12-21).

    After idle Ollama can unload bge-m3 (OLLAMA_KEEP_ALIVE=1h) -> the first
    memory.search takes 8-60s just to load the model. Warm up and keep_alive
    so the eval measures query time, not model load time. This call does NOT
    go through memory.search, so it adds no injection ledger row.
    """
    import urllib.request
    url = os.environ.get("MG_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/") + "/api/embed"
    body = json.dumps({"model": os.environ.get("MG_EMBED_MODEL", "bge-m3"), "input": ["warmup"],
                       "keep_alive": os.environ.get("MG_EMBED_KEEP_ALIVE", "24h")}).encode("utf-8")
    t = time.time()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read()
        print("warmup %.0fms (embed model loaded; not timed)" % ((time.time() - t) * 1000))
        return True
    except Exception as e:
        print("warmup skipped:", str(e)[:120])
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default=DEF_SET)
    ap.add_argument("--tag", default="baseline")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--no-warmup", action="store_true")
    ns = ap.parse_args()
    if not ns.no_warmup:
        warmup()
    evaluate(ns.set, ns.tag, ns.limit)


if __name__ == "__main__":
    main()
