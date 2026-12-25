#!/usr/bin/env python3
"""One-command toolface PIN re-sign — single source (2026-12-20).

Since P1 the expected pin lives in ONE place: DATA_DIR/toolface_pin.json.
(env MEMORY_GATE_TOOLFACE_PIN is a per-process test override only and is no
longer set by any client config.)

  python mg_resign.py --dry-run    # show what would change
  python mg_resign.py              # write + read back + confirm

Steps: ask a fresh server for toolface_sha256 (health.check) -> read the pin
file -> if different: backup, write {"toolface_sha256","tool_count","updated"}
-> read back and confirm RESIGN_OK.
"""
import argparse
import datetime
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mg_cli

PIN_FILE = os.path.join(os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data"),
                        "toolface_pin.json")


def _current():
    h = mg_cli.call("health.check", {})
    tf = h.get("toolface") or {}
    return tf.get("toolface_sha256"), tf.get("tool_count")


def _stored():
    try:
        d = json.load(open(PIN_FILE, encoding="utf-8"))
        return str(d.get("toolface_sha256", "") or ""), d.get("tool_count")
    except Exception:
        return "", None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true")
    ns = ap.parse_args()
    sha, tc = _current()
    if not sha:
        print("E_NO_TOOLFACE: health.check returned no toolface sha")
        return 2
    old, old_tc = _stored()
    print("toolface_sha256", sha, "tool_count", tc)
    print("stored pin:", (old[:12] + "…" if old else "(unset)"), "tool_count", old_tc)
    if old == sha:
        print("PIN_ALREADY_CURRENT")
        return 0
    if ns.dry_run:
        print("DRY would write", PIN_FILE)
        return 0
    os.makedirs(os.path.dirname(PIN_FILE), exist_ok=True)
    if os.path.isfile(PIN_FILE):
        shutil.copy2(PIN_FILE, PIN_FILE + ".bak-resign-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    with open(PIN_FILE, "w", encoding="utf-8") as f:
        json.dump({"toolface_sha256": sha, "tool_count": tc,
                   "updated": datetime.datetime.now().isoformat(timespec="seconds"),
                   "note": "single source of truth for toolface pin (2026-12-20)"},
                  f, ensure_ascii=False, indent=2)
    after, _ = _stored()
    ok = after == sha
    print("RESIGN_OK" if ok else "RESIGN_FAILED", "->", PIN_FILE)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
