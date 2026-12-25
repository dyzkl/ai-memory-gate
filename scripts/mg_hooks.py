#!/usr/bin/env python3
"""Session-end auto-proposal hook (v0.38.4) — proposes ONLY, never approves.

Wires a session summary/transcript file to mg_capture.py at session end.
Designed to be called by an agent (or a scheduled task) with:

    python mg_hooks.py --transcript <file> --agent workbuddy

Safety properties:
  * NEVER calls memory.approve — the write gate stays intact.
  * Idempotent: each transcript is hashed; a hash already captured is skipped
    unless --force. State lives in HOOK_STATE.json.
  * Explicit opt-in: hooks are OFF unless --enable is run once. The state file
    records who enabled it and when (auditability of the automation itself).
  * Bounded: --max limits proposals per call; --max-bytes guards huge files.

This script does NOT install any OS hook or edit any agent preset. It is a
callable endpoint; wiring it into a specific client's session-end event is a
separate, explicit step by the operator of that client.
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
CAPTURE = os.path.join(HERE, "mg_capture.py")
STATE = os.path.join(SKILL, "HOOK_STATE.json")
LOG = os.path.join(SKILL, "HOOK_LOG.jsonl")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def load_state():
    if os.path.isfile(STATE):
        return json.load(open(STATE, encoding="utf-8"))
    return {"enabled": False, "captured": {}, "history": []}


def save_state(s):
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=True, indent=2)


def log(entry):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=True) + "\n")


def cmd_enable(by):
    s = load_state()
    s["enabled"] = True
    s["enabled_by"] = by
    s["enabled_at"] = now()
    save_state(s)
    print("HOOK_ENABLED by=%s" % by)
    return 0


def cmd_disable():
    s = load_state()
    s["enabled"] = False
    s["disabled_at"] = now()
    save_state(s)
    print("HOOK_DISABLED")
    return 0


def cmd_status():
    s = load_state()
    print("HOOK enabled=%s by=%s captured=%d history=%d" %
          (s.get("enabled"), s.get("enabled_by"), len(s.get("captured", {})), len(s.get("history", []))))
    return 0


def run_hook(transcript, agent, max_claims, force=False):
    s = load_state()
    if not s.get("enabled"):
        print("HOOK_DISABLED run `mg_hooks.py --enable --by <name>` first")
        return 2
    raw = open(transcript, "rb").read()
    if len(raw) > 2_000_000:
        print("E_TOO_LARGE transcript >2MB")
        return 2
    digest = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    if digest in s.get("captured", {}) and not force:
        print("HOOK_SKIP already_captured=%s" % digest[:12])
        return 0
    # write a normalized utf-8 copy for capture
    tmp = os.path.join(SKILL, ".hook-transcript.tmp")
    open(tmp, "wb").write(raw.replace(b"\r\n", b"\n"))
    cmd = [sys.executable, CAPTURE, "--summary-file", tmp, "--agent", agent,
           "--max", str(max_claims), "--log"]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=180)
    try:
        out = json.loads(p.stdout)
    except Exception:
        out = {"error": (p.stderr or p.stdout)[:300]}
    entry = {"ts": now(), "transcript": os.path.basename(transcript), "sha256": digest,
             "agent": agent, "claims": out.get("claims"), "dry_run": False,
             "statuses": [r.get("status") for r in out.get("results", [])],
             "error": out.get("error"),
             "note": "proposals only; no approval performed by this hook"}
    s.setdefault("captured", {})[digest] = entry
    s.setdefault("history", []).append(entry)
    save_state(s)
    log(entry)
    try: os.remove(tmp)
    except Exception: pass
    print("HOOK_CAPTURED sha=%s claims=%s statuses=%s" %
          (digest[:12], entry["claims"], entry["statuses"]))
    return 0 if not entry["error"] else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--transcript")
    ap.add_argument("--agent", default="workbuddy")
    ap.add_argument("--max", type=int, default=5)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--enable", action="store_true")
    ap.add_argument("--disable", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--by", default="operator")
    ns = ap.parse_args()
    if ns.enable: return cmd_enable(ns.by)
    if ns.disable: return cmd_disable()
    if ns.status: return cmd_status()
    if not ns.transcript:
        print("E_NO_TRANSCRIPT"); return 2
    return run_hook(ns.transcript, ns.agent, ns.max, ns.force)


if __name__ == "__main__":
    sys.exit(main())
