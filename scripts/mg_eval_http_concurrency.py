#!/usr/bin/env python3
"""Phase A concurrency & governance-equivalence stress test for stateless HTTP.

    python scripts/mg_eval_http_concurrency.py [--port 8766]

阶梯 20 / 50 / 100 并发 POST /mcp（读混合：80% memory.search + 20% tools/list），
每线程 2 次请求；统计成功率、p50/p95、HTTP/锁错误、进程数变化、离线审计链校验。
只读负载，绝不写生产 memory.db；结果入 evals/results/http_concurrency_results.json。
"""
import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_http
from mgops.release import _build_id

OUT = os.path.join(ROOT, "evals", "results", "http_concurrency_results.json")
PROD_DB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")
KEY = os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed")
STAGES = (20, 50, 100)
PER_THREAD = 2


def _chain_breaks():
    """Return sorted list of broken table/seq pairs from chain_verify (read-only)."""
    import mg_cli
    r = mg_cli.call("memory.admin", {"action": "chain_verify"})
    breaks = []
    for t, v in (r.get("tables") or {}).items():
        for b in (v.get("broken") or []):
            breaks.append("%s:%s" % (t, b.get("id") or b.get("seq") or "?"))
    return sorted(breaks), r.get("verdict")


def _proc_count():
    try:
        r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq python.exe", "/FO", "CSV", "/NH"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
        return len([l for l in r.stdout.splitlines() if "python.exe" in l.lower()])
    except Exception:
        return -1


def _one(req, port, headers):
    payload = json.dumps(req).encode("utf-8")
    r = urllib.request.Request("http://127.0.0.1:%d/mcp" % port, data=payload,
                               headers=dict(headers, **{"Mcp-Method": req["method"]}), method="POST")
    t = time.time()
    try:
        with urllib.request.urlopen(r, timeout=180) as resp:
            body = resp.read().decode("utf-8")
            code = resp.status
        d = json.loads(body)
        ok = code == 200 and ("result" in d) and ("error" not in d)
        return {"ok": ok, "ms": round((time.time() - t) * 1000, 1), "code": code,
                "err": "" if ok else str(d.get("error", ""))[:120]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "ms": round((time.time() - t) * 1000, 1),
                "code": e.code, "err": e.read().decode("utf-8", "replace")[:120]}
    except Exception as e:
        return {"ok": False, "ms": round((time.time() - t) * 1000, 1),
                "code": 0, "err": str(e)[:120]}


def _pct(vals, p):
    if not vals:
        return 0
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(len(s) * p))], 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8766)
    ns = ap.parse_args()
    tok = mg_http._issue_token()
    if not tok:
        print("E_CONCURRENCY no trusted identity token")
        return 1
    headers = {"Content-Type": "application/json", "MCP-Protocol-Version": mg_http.PROTO,
               "Authorization": "Bearer " + tok}
    p_before = _proc_count()
    breaks_before, verdict_before = _chain_breaks()
    out = {"metric_kind": "stateless HTTP concurrency stress test (read-only mixed workload)",
           "protocol": mg_http.PROTO, "build_id": _build_id(), "port": ns.port,
           "workload": "80% memory.search + 20% tools/list, 2 requests per thread, read-only",
           "stages": [], "proc_before": p_before,
           "chain_before": {"verdict": verdict_before, "breaks": breaks_before}}
    all_ok = True
    for n in STAGES:
        tok = mg_http._issue_token()  # fresh token each stage (300s window)
        headers["Authorization"] = "Bearer " + tok
        reqs = []
        for i in range(n * PER_THREAD):
            if i % 5 == 4:
                reqs.append({"jsonrpc": "2.0", "id": i, "method": "tools/list", "params": {}})
            else:
                reqs.append({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                             "params": {"name": "memory.search",
                                        "arguments": {"query": "治理", "limit": 2,
                                                      "session": "conc-%d" % n, "agent": "workbuddy"}}})
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            res = list(ex.map(lambda q: _one(q, ns.port, headers), reqs))
        elapsed = round(time.time() - t0, 1)
        ms = [r["ms"] for r in res]
        ok = sum(1 for r in res if r["ok"])
        fails = [r["err"] for r in res if not r["ok"]]
        locked = sum(1 for e in fails if "database is locked" in e.lower())
        rate = round(ok / float(len(res)), 4)
        st = {"concurrency": n, "requests": len(res), "passed": ok, "pass_rate": rate,
              "elapsed_sec": elapsed, "p50_ms": _pct(ms, .50), "p95_ms": _pct(ms, .95),
              "lock_errors": locked, "sample_errors": fails[:3]}
        out["stages"].append(st)
        all_ok = all_ok and rate >= 0.99 and locked == 0
        print("STAGE %3d: %d/%d (%.4f) p50=%.0fms p95=%.0fms elapsed=%.1fs locked=%d" % (
            n, ok, len(res), rate, st["p50_ms"], st["p95_ms"], elapsed, locked))
        if fails:
            print("  errors:", fails[:2])
    out["proc_after"] = _proc_count()
    breaks_after, verdict_after = _chain_breaks()
    out["chain_after"] = {"verdict": verdict_after, "breaks": breaks_after}
    out["chain_no_new_breaks"] = (breaks_after == breaks_before)
    out["verdict"] = "CONCURRENCY_OK" if (all_ok and out["chain_no_new_breaks"]) else "CONCURRENCY_FAIL"
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("CONCURRENCY %s chain_no_new_breaks=%s (pre-existing=%s) proc=%s->%s" % (
        out["verdict"], out["chain_no_new_breaks"], ",".join(breaks_before) or "none",
        out["proc_before"], out["proc_after"]))
    return 0 if out["verdict"] == "CONCURRENCY_OK" else 1


if __name__ == "__main__":
    sys.exit(main())
