#!/usr/bin/env python3
"""B3 MCP Governance Conformance Kit (profile MCP-GOV-1, v0.1).

    python scripts/mg_conformance.py run [--no-stop]
    python scripts/mg_conformance.py spec

Runs the AAIF-style governance conformance checks against the reference
implementation (mg_middleware in front of mg_http), emits:
  evals/results/conformance_results.json
  compat/mcp-gov-badge.json (shields.io endpoint format)
and prints CONFORMANCE CONFORMANT n/7 (or NON_CONFORMANT).

Profile: GOVERNANCE_CONFORMANCE.md (7 controls: trace context, trace
propagation, auth fail-closed, header-body guard, edge PDP default-deny,
downstream-agnostic, audit hash chain).
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

OUT = os.path.join(ROOT, "evals", "results", "conformance_results.json")
BADGE = os.path.join(ROOT, "compat", "mcp-gov-badge.json")
MW_PORT = 8767

CHECKS = [
    ("G1", "allow_and_trace_context", "authenticated tools/call -> 200 + valid W3C traceparent"),
    ("G2", "traceparent_propagation", "caller-supplied traceparent is preserved (SEP-414)"),
    ("G3", "auth_fail_closed", "forged and missing Bearer -> 401"),
    ("G4", "header_body_guard", "Mcp-Name / Mcp-Method mismatch -> 400 security_event (SEP-2243)"),
    ("G5", "edge_pdp_default_deny", "write tool not whitelisted -> 403 E_POLICY_DENY"),
    ("G6", "downstream_agnostic", "mock downstream allowed + denied; trace propagated"),
    ("G7", "audit_hash_chain", "append-only hash chain intact"),
]


def _alive(port):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=1)
        s.close()
        return True
    except Exception:
        return False


def spec():
    p = os.path.join(ROOT, "GOVERNANCE_CONFORMANCE.md")
    print(open(p, encoding="utf-8").read() if os.path.isfile(p) else "spec file missing: " + p)
    return 0


def run(no_stop=False):
    started = False
    if not _alive(MW_PORT):
        r = subprocess.run([sys.executable, os.path.join(HERE, "mg_middleware.py"), "start",
                            "--port", str(MW_PORT), "--daemon"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        started = r.returncode == 0
        time.sleep(2)
        if not _alive(MW_PORT):
            print("CONFORMANCE NON_CONFORMANT midleware not running")
            return 1
    import mg_eval_middleware as EV
    rc = EV.main()
    try:
        res = json.load(open(EV.OUT, encoding="utf-8"))
    except Exception as e:
        print("CONFORMANCE ERROR cannot read eval results: %s" % str(e)[:120])
        return 1
    rows = res.get("rows") or []
    by_name = {r.get("name"): r for r in rows}
    checks = []
    for cid, name, desc in CHECKS:
        r = by_name.get(name) or {}
        checks.append({"id": cid, "name": name, "description": desc,
                       "pass": bool(r.get("pass")), "detail": r.get("detail", "")})
    passed = sum(1 for c in checks if c["pass"])
    total = len(checks)
    conformant = passed == total
    report = {"profile": "MCP-GOV-1", "version": "0.1", "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
              "verdict": "CONFORMANT" if conformant else "NON_CONFORMANT",
              "passed": passed, "total": total, "checks": checks}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    badge = {"schemaVersion": 1, "label": "MCP-GOV-1 governance",
             "message": ("%d/%d conformant" % (passed, total)), "color": "brightgreen" if conformant else "red"}
    os.makedirs(os.path.dirname(BADGE), exist_ok=True)
    with open(BADGE, "w", encoding="utf-8") as f:
        json.dump(badge, f, ensure_ascii=False)
    print("CONFORMANCE %s %d/%d" % (report["verdict"], passed, total))
    if started and not no_stop:
        subprocess.run([sys.executable, os.path.join(HERE, "mg_middleware.py"), "stop"],
                       capture_output=True, text=True, timeout=60)
    return 0 if conformant else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--no-stop", action="store_true")
    sub.add_parser("spec")
    ns = ap.parse_args()
    if ns.cmd == "spec":
        return spec()
    return run(ns.no_stop)


if __name__ == "__main__":
    sys.exit(main())
