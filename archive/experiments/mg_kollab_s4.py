#!/usr/bin/env python3
"""Kollab -> three stores periodic runner (2026-12-20).

  python mg_kollab_s4.py [--limit-l1 1000] [--limit-l2 200]

Runs the S4 chain in order:
  mg_kollab_ingest.py  ->  mg_build.py l1 --source kollab --limit N
                        ->  mg_build.py l2 --limit N
                        ->  mg_build.py l3
Each step is idempotent. Intended to run from Windows Task Scheduler
(MemoryGate-KollabS4, every 30 min).
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    line = (r.stdout or r.stderr or "").strip().splitlines()
    print("%-20s rc=%d %s" % (script, r.returncode, line[0][:140] if line else ""), flush=True)
    return r.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit-l1", type=int, default=1000)
    ap.add_argument("--limit-l2", type=int, default=200)
    ns = ap.parse_args()
    rcs = [
        run("mg_kollab_ingest.py"),
        run("mg_build.py", "l1", "--source", "kollab", "--limit", str(ns.limit_l1)),
        run("mg_build.py", "l2", "--limit", str(ns.limit_l2), "--relaxed"),
        run("mg_build.py", "l3"),
    ]
    ok = all(x == 0 for x in rcs)
    print("KOLLAB_S4_%s" % ("OK" if ok else "FAILED"), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
