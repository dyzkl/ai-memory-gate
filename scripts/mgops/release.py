#!/usr/bin/env python3
"""One-command release (Phase1 W5, 2026-12-23).

    python scripts/mg_release.py --note "..." [--no-restart]

Pipeline (aborts on first failure):
  1. snapshot current state (mg_snapshot.py create)
  2. mg_docs_check.py --fix
  3. mg.py maintain --note "..." (auto memory.db backup)
  4. selftest_all.py
  5. mg_acceptance.py
  6. restart gateway if running & build changed
  7. mg status
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.basename(HERE) == "mgops":
    HERE = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")


def _run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def _build_id():
    h = __import__("hashlib").sha256()
    for n in ("memory_gate_server.py", "mg_search.py", "mg_write_gate.py",
              "mg_admin.py", "mg_receipts.py", "mg_llm_assist.py",
              "mg_checkpoint.py", "retrieval_sidecar.py", "ed25519_mini.py", "mg_server_ext_tools.py"):
        try:
            with open(os.path.join(HERE, n), "rb") as f:
                h.update(n.encode("utf-8")); h.update(f.read().replace(b"\r\n", b"\n"))
        except Exception:
            pass
    return h.hexdigest()[:12]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--note", default="release")
    ap.add_argument("--no-restart", action="store_true")
    ns = ap.parse_args()
    steps = [
        ("snapshot", "mg_ops.py", ["checkpoint", "create", "--name", "pre-release-" + time.strftime("%Y%m%d-%H%M%S")]),
        ("docs_fix", "mg_docs_check.py", ["--fix"]),
        ("maintain", "mg.py", ["maintain", "--note", ns.note]),
        ("selftest", "selftest_all.py", []),
        ("acceptance", "mg_acceptance.py", []),
    ]
    before = _build_id()
    for label, script, args in steps:
        rc, out, err = _run(script, *args)
        line = (out.splitlines()[-1] if out else (err.splitlines()[:1] or ["(no output)"])[0])
        print("%-12s %s  %s" % (label, "PASS" if rc == 0 else "FAIL", line[:140]))
        if rc != 0:
            print("RELEASE_FAILED at " + label)
            return rc
    after = _build_id()
    if not ns.no_restart and before != after:
        rc, out, _ = _run("mg_gateway.py", "stop")
        rc, out, _ = _run("mg_gateway.py", "start")
        print("%-12s %s  build %s -> %s" % ("gateway", "PASS" if rc == 0 else "FAIL", before, after))
        if rc != 0:
            print("RELEASE_FAILED at gateway restart")
            return rc
    rc, out, err = _run("mg_ops.py", "status")
    print(out or err[:300])
    ok = rc == 0 and "STATUS_OK" in out
    # R7: self-evolution scan (read-only, appends proposals; never changes verdict)
    erc, eout, eerr = _run("mg_evolve.py", "scan")
    print("%-12s %s  %s" % ("evolve", "PASS" if erc == 0 else "WARN",
                            (eout or eerr).splitlines()[-1] if (eout or eerr) else "(no findings)"))
    print("RELEASE_%s build=%s" % ("OK" if ok else "FAILED", after))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
