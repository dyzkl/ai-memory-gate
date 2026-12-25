#!/usr/bin/env python3
"""TTFS clean-environment test (2026-12-21).

Time-To-First-Search on a fresh copy of DATA_DIR with an EMPTY embedding cache:
  1. copy data dir -> review_tmp/ttfs_clean_tmp/trialN/data   (delete embed_cache.json)
  2. unload the embedding model (ollama stop bge-m3) -> model load is included
  3. spawn memory_gate_server.py (stdio MCP): initialize -> tools/call memory.search
  4. report t_init / t_first_search / total TTFS / a second (warm) search

Usage:
  python mg_ttfs_test.py                  # 3 trials, median
  python mg_ttfs_test.py --trials 1
  python mg_ttfs_test.py --query 治理 --limit 5

Note: TTFS here = process start + MCP initialize + first memory.search result,
with an empty embedding cache and an unloaded embedding model. First-time
model download is NOT included (the model is already on disk).
"""
import argparse
import json
import os
import queue
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
DATA = os.environ.get("MEMORY_GATE_DATA_DIR", os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data"))
BASE = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "ttfs_clean_tmp")
OLLAMA = os.environ.get("MG_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")


def unload_model():
    """Ask Ollama to unload bge-m3 (keep_alive=0)."""
    try:
        body = json.dumps({"model": os.environ.get("MG_EMBED_MODEL", "bge-m3"), "keep_alive": 0}).encode()
        req = urllib.request.Request(OLLAMA + "/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()
        return True
    except Exception as e:
        print("  unload_model warn:", str(e)[:120])
        return False


def build_env(datadir):
    env = dict(os.environ)
    env["MEMORY_GATE_DATA_DIR"] = datadir
    env.setdefault("MEMORY_GATE_TENANT", "default")
    env.setdefault("MEMORY_GATE_KEY_PATH", os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed"))
    env["MEMORY_GATE_POLICY"] = os.path.join(datadir, "policy.json")
    env.setdefault("MEMORY_GATE_HYBRID", "1")
    env.setdefault("MEMORY_GATE_EMBED_CMD",
                   "python C:/Users/dengy/.workbuddy/skills/memory-gate/scripts/embed_ollama.py")
    env.setdefault("MG_EMBED_MODEL", "bge-m3")
    env.setdefault("MG_OLLAMA_URL", OLLAMA)
    rc = os.path.join(os.path.dirname(HERE), "RETRIEVAL.json")
    if os.path.isfile(rc):
        try:
            r = json.load(open(rc, encoding="utf-8"))
            for k in ("MEMORY_GATE_EMBED_MIN_COS", "MEMORY_GATE_EMBED_MARGIN"):
                if k in r:
                    env.setdefault(k, str(r[k]))
        except Exception:
            pass
    return env


def one_trial(i, query, limit, fresh_model=True):
    trial_dir = os.path.join(BASE, "trial%d" % i)
    dd = os.path.join(trial_dir, "data")
    if os.path.isdir(trial_dir):
        shutil.rmtree(trial_dir)
    os.makedirs(trial_dir)
    shutil.copytree(DATA, dd, ignore=shutil.ignore_patterns("embed_cache.json", "*.bak-*", "*.bak-*.*"))
    # make sure the embedding cache is empty
    for fn in ("embed_cache.json",):
        p = os.path.join(dd, fn)
        if os.path.exists(p):
            os.remove(p)

    if fresh_model:
        unload_model()
        time.sleep(1)

    env = build_env(dd)
    t0 = time.time()
    p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", env=env)
    q = queue.Queue()
    threading.Thread(target=lambda: [q.put(l) for l in p.stdout], daemon=True).start()
    threading.Thread(target=lambda: [None for _ in p.stderr], daemon=True).start()

    def send(o):
        p.stdin.write(json.dumps(o) + "\n"); p.stdin.flush()

    def wait_id(i, timeout):
        dl = time.time() + timeout
        while time.time() < dl:
            try:
                line = q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                j = json.loads(line)
            except Exception:
                continue
            if j.get("id") == i:
                return j
        return None

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    g1 = wait_id(1, 120)
    t_init = time.time() - t0

    send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
          "params": {"name": "memory.search",
                     "arguments": {"query": query, "limit": limit,
                                   "session": "ttfs-clean-%d" % i, "agent": "workbuddy"}}})
    g2 = wait_id(2, 400)
    t_first = time.time() - t0

    hits = 0
    if g2:
        try:
            d = json.loads(g2["result"]["content"][0]["text"])
            hits = d.get("returned", len(d.get("hits", [])))
            sem = (d.get("match_mode") or {}).get("hybrid") or {}
            sem_ok = sem.get("semantic")
        except Exception:
            sem_ok = None
    else:
        sem_ok = None

    # warm: second search in the same process
    send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
          "params": {"name": "memory.search",
                     "arguments": {"query": query + " 治理", "limit": limit,
                                   "session": "ttfs-clean-warm-%d" % i, "agent": "workbuddy"}}})
    g3 = wait_id(3, 200)
    t_second = time.time() - t0

    try:
        p.terminate()
    except Exception:
        pass

    rec = {"trial": i, "init_s": round(t_init, 2), "first_search_s": round(t_first, 2),
           "total_ttfs_s": round(t_first, 2), "warm_search_s": round(t_second - t_first, 2),
           "hits": hits, "semantic": sem_ok}
    print(json.dumps(rec, ensure_ascii=False), flush=True)
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--query", default="治理")
    ap.add_argument("--limit", type=int, default=5)
    ns = ap.parse_args()
    recs = []
    for i in range(ns.trials):
        try:
            recs.append(one_trial(i, ns.query, ns.limit))
        except Exception as e:
            print("trial %d err %s" % (i, str(e)[:200]))
    if recs:
        tot = sorted(r["total_ttfs_s"] for r in recs)
        print("TTFS median=%.1fs min=%.1fs max=%.1fs (n=%d)" % (
            statistics.median(tot), tot[0], tot[-1], len(tot)))
        print("TTFS_TARGET_%s" % ("OK" if statistics.median(tot) < 300 else "OVER_5MIN"))


if __name__ == "__main__":
    sys.exit(main() or 0)
