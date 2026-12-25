#!/usr/bin/env python3
"""100k-scale latency gate (Backlog #6, 2026-12-23).

Runs a small (10-query) live search sample against review_tmp/scale_100000/data
(a 100k scale test store, not production) and asserts:
    p50 <= 1200 ms and p95 <= 2000 ms   (observed ~555-714 ms after Phase2)

This is intentionally a *gate* not a benchmark report: acceptance just needs a
cheap live signal that the p50/p95 thresholds still hold. Override the data
directory with $MG_LATENCY_DATA, thresholds with $MG_LAT_P50_MAX /
$MG_LAT_P95_MAX. Missing 100k data => LATENCY_SKIP (exit 0), not a silent pass.
"""
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness",
                       "default-workspace", "review_tmp", "scale_100000", "data")


def pct(vals, p):
    v = sorted(vals)
    return v[min(len(v) - 1, int(len(v) * p))]


def main():
    data = os.environ.get("MG_LATENCY_DATA") or DEFAULT
    if not os.path.isfile(os.path.join(data, "memory.db")):
        print("LATENCY_SKIP (100k data not found: %s)" % data)
        return 0
    os.environ["MEMORY_GATE_DATA_DIR"] = data
    os.environ["MEMORY_GATE_POLICY"] = os.path.join(data, "policy.json")
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import mg_cli

    rng = random.Random(20261221)
    ids = sorted(rng.sample(range(1, 100001), 30))
    qs = ["scale token s%d" % i for i in ids[:10]]

    try:
        mg_cli.call("memory.search", {"query": qs[0], "limit": 10, "session": "scale-lat-gate-warm",
                                      "agent": "workbuddy"})
    except Exception:
        pass
    lats = []
    for q in qs:
        t = time.time()
        try:
            mg_cli.call("memory.search", {"query": q, "limit": 10, "session": "scale-lat-gate",
                                          "agent": "workbuddy"})
        except Exception as e:
            print("LATENCY_100K_FAIL error:", str(e)[:120])
            return 1
        lats.append((time.time() - t) * 1000.0)
    p50 = pct(lats, .5)
    p95 = pct(lats, .95)
    try:
        g50 = float(os.environ.get("MG_LAT_P50_MAX") or 1200)
        g95 = float(os.environ.get("MG_LAT_P95_MAX") or 2000)
    except Exception:
        g50, g95 = 1200.0, 2000.0
    ok = p50 <= g50 and p95 <= g95
    print("LATENCY_100K_%s n=%d p50=%.0fms p95=%.0fms max=%.0fms gates p50<=%.0f p95<=%.0f" % (
        "OK" if ok else "FAIL", len(lats), p50, p95, max(lats), g50, g95))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
