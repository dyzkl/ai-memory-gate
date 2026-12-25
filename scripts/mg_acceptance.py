#!/usr/bin/env python3
"""Repeatable acceptance check for the single-machine multi-agent setup (2026-12-20).

  python mg_acceptance.py            # fast static + evidence checks
  python mg_acceptance.py --full     # also runs selftest_all (5 checks)

Checks: contract, config, sync, mode (solo|multi), model present, agent tools count,
evidence ledger (injections 400/401 etc), memory 76 present,
plus dynamic regression (Backlog #6): 5-client schema handshake, eval contract,
eval thresholds, 100k latency gate.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SK = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
AGENT = os.path.join(HOME, ".kollab", "agents", "default", "agent.json")
CFG = os.path.join(HOME, ".kollab", "config.json")
MEMDB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")


def run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true")
    ns = ap.parse_args()
    results = []

    def rec(name, ok, detail):
        results.append((name, ok, detail))
        print("%-14s %s  %s" % (name, "PASS" if ok else "FAIL", str(detail)[:140]))

    rc, out, err = run("mg_contract.py")
    rec("contract", rc == 0 and "CONTRACT_OK" in out, out.splitlines()[0] if out else err[:120])
    rc, out, err = run("mg_config.py", "check")
    rec("config", rc == 0 and "CONFIG_OK" in out, out.splitlines()[0] if out else err[:120])
    rc, out, err = run("mg_sync.py", "check")
    rec("sync", rc == 0 and "SYNC_OK" in out, out.splitlines()[0] if out else err[:120])

    try:
        c = json.load(open(CFG, encoding="utf-8"))
        a = json.load(open(AGENT, encoding="utf-8"))
        tools = a.get("tools") or []
        hub = c.get("plugins", {}).get("hub", {}).get("enabled")
        model = c.get("kollabor", {}).get("llm", {}).get("profiles", {}).get("ollama", {}).get("model")
        mode = "solo" if len(tools) == 11 and hub is False else ("multi" if len(tools) == 28 and hub is True else "unknown")
        rec("mode", mode in ("solo", "multi"), mode + " tools=%d hub=%s" % (len(tools), hub))
        rec("model-cfg", model == "qwen3-8b-16k", model)
    except Exception as exc:
        rec("mode", False, str(exc)[:120])

    try:
        d = json.loads(urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=3).read())
        names = [m.get("name", "") for m in d.get("models", [])]
        rec("ollama", any("qwen3-8b-16k" in n for n in names), "models=%d" % len(names))
    except Exception as exc:
        rec("ollama", False, "not reachable: %s" % str(exc)[:80])

    try:
        import sqlite3
        m = sqlite3.connect(MEMDB)
        inj = set(r[0] for r in m.execute("select session from injections"))
        need = {"s1-combined-v1", "s4-demo"}
        rec("evidence-inj", need <= inj, "s1-combined=%s s4-demo=%s" % ("s1-combined-v1" in inj, "s4-demo" in inj))
        mem = m.execute("select count(*) from memories where id=76").fetchone()[0]
        rec("memory76", mem == 1, "exists=%s" % bool(mem))
    except Exception as exc:
        rec("evidence", False, str(exc)[:120])

    # ---- dynamic regression (Backlog #6, 2026-12-23) ----
    rc, out, err = run("mg_verify_clients.py")
    rec("clients-dyn", rc == 0 and "CLIENTS_NEW_OK" in out,
        (out.splitlines()[-1] if out else err[:120]))
    rc, out, err = run("mg_eval_judge.py")
    rec("eval-contract", rc == 0,
        (out.splitlines()[-1] if out else err[:120]))
    rc, out, err = run("mg_eval_gate.py")
    rec("eval-thresholds", rc == 0, (out.splitlines()[-1] if out else err[:120]))
    rc, out, err = run("mg_eval_manifest.py")
    rec("eval-manifest", rc == 0, (out.splitlines()[-1] if out else err[:120]))
    rc, out, err = run("mg_latency_gate.py")
    rec("latency100k", rc == 0, (out.splitlines()[-1] if out else err[:120]))

    if ns.full:
        rc, out, err = run("selftest_all.py")
        rec("selftest_all", rc == 0, out.splitlines()[-1] if out else err[:120])

    ok = sum(1 for _, o, _ in results if o)
    print("ACCEPTANCE_%s (%d/%d)" % ("OK" if ok == len(results) else "FAILED", ok, len(results)))
    # Phase0 W3: persist summary metrics for `mg status` (status snapshot only).
    try:
        import re as _re
        mp = os.path.join(HOME, ".ai-memory-gate", "metrics.json")
        os.makedirs(os.path.dirname(mp), exist_ok=True)
        prev = {}
        if os.path.isfile(mp):
            prev = json.load(open(mp, encoding="utf-8"))
        rd = {n: str(d) for n, _, d in results}
        lat = str(rd.get("latency100k") or "")
        m50 = _re.search(r"p50=(\d+)", lat)
        m95 = _re.search(r"p95=(\d+)", lat)
        lg = os.path.join(HOME, ".ai-memory-gate", "llm_guard.log")
        try:
            restarts = open(lg, encoding="utf-8", errors="replace").read().count("OLLAMA_DOWN -> starting")
        except Exception:
            restarts = 0
        prev.update({"acceptance": "%d/%d" % (ok, len(results)),
                     "client_verify": "CLIENTS_NEW_OK" if "CLIENTS_NEW_OK" in str(rd.get("clients-dyn") or "") else "FAIL",
                     "eval_gate": "OK" if "EVAL_GATE_OK" in str(rd.get("eval-thresholds") or "") else "FAIL",
                     "latency100k_p50_ms": int(m50.group(1)) if m50 else None,
                     "latency100k_p95_ms": int(m95.group(1)) if m95 else None,
                     "ollama_restarts": restarts,
                     "acceptance_ts": time.strftime("%Y-%m-%d %H:%M:%S")})
        with open(mp + ".tmp", "w", encoding="utf-8") as f:
            json.dump(prev, f, ensure_ascii=False, indent=1)
        os.replace(mp + ".tmp", mp)
    except Exception as _me:
        print("metrics_write_warn:", str(_me)[:120])
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
