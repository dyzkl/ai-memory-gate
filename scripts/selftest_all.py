#!/usr/bin/env python3
"""Aggregated quick regression (2026-12-20).

Replaces remembering to run ~20 historical selftests one by one: the five
checks that matter now — sync, config, frozen tool contract, mg_cli regression
and the MCP diagnostic.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS = [
    ("sync", "mg_sync.py", ["check"]),
    ("config", "mg_config.py", ["check"]),
    ("contract", "mg_contract.py", []),
    ("mgcli", "selftest_v38_mgcli.py", []),
    ("mcp_diagnostic", "selftest_v38_mcp_diagnostic.py", []),
    ("docs_truth", "mg_docs_check.py", []),
    ("eval_contract", "mg_eval_judge.py", []),
]


def main():
    failed = 0
    for label, script, args in CHECKS:
        r = subprocess.run([sys.executable, os.path.join(HERE, script)] + args,
                           capture_output=True, text=True, encoding="utf-8", timeout=300)
        first = (r.stdout or "").strip().splitlines()
        msg = first[0] if first else ((r.stderr or "").strip().splitlines()[:1] or ["(no output)"])[0]
        ok = r.returncode == 0
        if not ok:
            failed += 1
        print("%-16s %s  %s" % (label, "PASS" if ok else "FAIL", msg[:110]))
    print("SELFTEST_ALL %s (%d checks)" % ("OK" if not failed else "FAILED(%d)" % failed, len(CHECKS)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
