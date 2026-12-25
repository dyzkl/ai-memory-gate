#!/usr/bin/env python3
"""Hub state cleanup for the default-workspace project (2026-12-20).

  python mg_hub_cleanup.py status
  python mg_hub_cleanup.py reset [--yes]

status: count task cards by status, work-queue slots, pending replies.
reset : archive hub/tasks/*.json and hub/work-queue.json into
        hub/archive/clean-<ts>/ (nothing is deleted).
Stop the agents first (kollab --hub stop all) — reset does not touch
vaults/ / presence/ / conversations.
"""
import argparse
import datetime
import glob
import json
import os
import shutil
import sys

WORKSPACE = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace")


def hub_dir():
    enc = WORKSPACE.replace(":", "").replace("\\", "_").replace("/", "_")
    return os.path.join(os.path.expanduser("~"), ".kollab", "projects", enc, "hub")


def _tasks():
    h = hub_dir()
    out = []
    for p in glob.glob(os.path.join(h, "tasks", "*.json")):
        name = os.path.basename(p)
        if name.startswith("_"):
            continue
        try:
            out.append((name, json.load(open(p, encoding="utf-8"))))
        except Exception:
            pass
    return out


def status():
    h = hub_dir()
    print("hub:", h)
    tasks = _tasks()
    from collections import Counter
    c = Counter((t.get("status") or "?") for _, t in tasks)
    print("task cards:", len(tasks), dict(c))
    for name, t in tasks[-8:]:
        print("  %s %-10s assignee=%-8s %s" % (name, t.get("status"), t.get("assignee"), str(t.get("directive"))[:60]))
    wq = os.path.join(h, "work-queue.json")
    if os.path.isfile(wq):
        try:
            d = json.load(open(wq, encoding="utf-8"))
            print("work-queue slots:", [(s.get("id"), s.get("status"), s.get("assigned_to")) for s in d.get("slots", [])])
        except Exception as exc:
            print("work-queue unreadable", exc)
    pr = os.path.join(h, "tasks", "_pending_replies.json")
    if os.path.isfile(pr):
        try:
            d = json.load(open(pr, encoding="utf-8"))
            er = d.get("expected_replies", [])
            print("pending replies:", len(er), "unresolved:", sum(1 for x in er if x.get("status") != "resolved"))
        except Exception:
            pass
    return 0


def reset(yes):
    h = hub_dir()
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    arch = os.path.join(h, "archive", "clean-" + ts)
    os.makedirs(arch, exist_ok=True)
    files = glob.glob(os.path.join(h, "tasks", "*.json")) + [os.path.join(h, "work-queue.json")]
    files = [f for f in files if os.path.isfile(f)]
    if not files:
        print("nothing to archive")
        return 0
    print("would archive %d files -> %s" % (len(files), arch))
    if not yes:
        print("add --yes to do it")
        return 0
    for f in files:
        rel = os.path.relpath(f, h)
        dst = os.path.join(arch, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(f, dst)
        print("  moved", rel)
    print("HUB_RESET_OK archived=%d -> %s" % (len(files), arch))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["status", "reset"])
    ap.add_argument("--yes", action="store_true")
    ns = ap.parse_args()
    return status() if ns.cmd == "status" else reset(ns.yes)


if __name__ == "__main__":
    sys.exit(main())
