#!/usr/bin/env python3
"""Kollab mode switch (2026-12-20): solo (S1) <-> multi (S2).

  python mg_kollab_mode.py status
  python mg_kollab_mode.py solo
  python mg_kollab_mode.py multi

solo  : agent tools = base 11 (file-*, terminal*, git, mcp, mcp-tool) ; hub plugin off
        (use kollab-mg.cmd which sets KOLLAB_HUB_DISABLED=1 + v2 prompt)
multi : tools = base + hub/task 17 = 28 ; hub plugin on
        (do NOT set KOLLAB_HUB_DISABLED)

State is recorded in ~/.kollab/memory-gate-prompts/mode.json (with backups .bak-mode-*).
"""
import argparse
import datetime
import json
import os
import shutil
import sys

HOME = os.path.expanduser("~")
CFG = os.path.join(HOME, ".kollab", "config.json")
AGENT = os.path.join(HOME, ".kollab", "agents", "default", "agent.json")
STATE_DIR = os.path.join(HOME, ".kollab", "memory-gate-prompts")
STATE = os.path.join(STATE_DIR, "mode.json")

BASE = ["file-read", "file-edit", "file-append", "file-create", "file-grep", "file-find",
        "terminal", "terminal-output", "git", "mcp", "mcp-tool"]
HUB = ["hub-agents", "hub-broadcast", "hub-capture", "hub-claim", "hub-msg", "hub-queue",
       "hub-status", "hub-work", "task-approve", "task-checkpoint", "task-complete",
       "task-reject", "state-update", "lane-claim", "lane-release", "hub-spawn", "hub-stop"]


def _read(path):
    return json.load(open(path, encoding="utf-8"))


def _write(path, data):
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    if os.path.isfile(path):
        shutil.copy2(path, path + ".bak-mode-" + ts)
    json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


def status():
    c = _read(CFG)
    a = _read(AGENT)
    tools = a.get("tools") or []
    hub = (c.get("plugins") or {}).get("hub", {}).get("enabled")
    model = c.get("kollabor", {}).get("llm", {}).get("profiles", {}).get("ollama", {}).get("model")
    mode = "unknown"
    if tools == BASE:
        mode = "solo"
    elif tools == BASE + HUB:
        mode = "multi"
    print("kollab mode:", mode)
    print("  hub.enabled:", hub, "| tools:", len(tools), "(base %d + hub %d)" % (len(BASE), len(HUB)))
    print("  model:", model, "| active_profile:", c.get("kollabor", {}).get("llm", {}).get("active_profile"))
    if os.path.isfile(STATE):
        print("  state:", json.load(open(STATE, encoding="utf-8")))
    print("  solo  -> kollab-mg.cmd -p \"...\" (sets KOLLAB_HUB_DISABLED=1 + v2 prompt)")
    print("  multi -> kollab --as NAME -d  (hub on; do NOT set KOLLAB_HUB_DISABLED)")
    return mode


def set_mode(mode):
    c = _read(CFG)
    a = _read(AGENT)
    if mode == "solo":
        a["tools"] = list(BASE)
        c.setdefault("plugins", {}).setdefault("hub", {})["enabled"] = False
    elif mode == "multi":
        a["tools"] = list(BASE) + list(HUB)
        c.setdefault("plugins", {}).setdefault("hub", {})["enabled"] = True
    else:
        print("unknown mode", mode); return 2
    _write(AGENT, a)
    _write(CFG, c)
    os.makedirs(STATE_DIR, exist_ok=True)
    json.dump({"mode": mode, "updated": datetime.datetime.now().isoformat(timespec="seconds"),
               "tools": len(a["tools"]), "hub_enabled": c["plugins"]["hub"]["enabled"]},
              open(STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("MODE_SET", mode, "| tools:", len(a["tools"]), "| hub.enabled:", c["plugins"]["hub"]["enabled"])
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["status", "solo", "multi"])
    ns = ap.parse_args()
    if ns.mode == "status":
        status(); return 0
    return set_mode(ns.mode)


if __name__ == "__main__":
    sys.exit(main())
