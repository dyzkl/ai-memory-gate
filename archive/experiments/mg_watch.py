#!/usr/bin/env python3
"""Safe watch auto-sync for the multi-agent memory-gate scheme (v0.38.2).

Watch MANIFEST.json and propagate authoritative files to consumer copies.

SAFETY RULES (all enforced; never silently overwrite):
  1. WHITELIST only: only files listed in MANIFEST["watch_whitelist"] are synced.
     Default whitelist is empty -> watch does nothing until an operator opts in.
  2. NO OVERWRITE of private edits: a consumer file is only replaced when its
     current hash equals either the previous manifest hash for that consumer
     (respecting variants) or the file is absent. If the consumer changed it
     locally, sync SKIPS it, writes a WARN to the log, and leaves it untouched.
  3. LEGITIMATE VARIANTS are respected (e.g. Marvis bridge SKILL.md).
  4. Every applied sync writes WATCHLOG.jsonl and announces via S.announce(),
     which appends to the hash-chained BROADCASTS.jsonl (append-only: no TTL, no
     approval gate). Broadcasts are NOT recall rows -- memory.search only reports
     broadcasts.head_seq, and the text is pulled with `mg_cli.py broadcast --since N`.
  5. A backup of any overwritten file is kept under WATCH_BACKUP_DIR.

Modes:
  python mg_watch.py --once          # one pass then exit (best for scheduled task)
  python mg_watch.py --daemon        # poll every --interval seconds
  python mg_watch.py --status        # show whitelist/last state
"""
import argparse
import datetime
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mg_sync as S

WATCHLOG = os.path.join(S.SKILL, "WATCHLOG.jsonl")
BACKUP = os.path.join(S.SKILL, ".watch-backups")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def log(entry):
    with open(WATCHLOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=True) + "\n")


def announce(files):
    """Reuse mg_sync's announce path but with a watch-specific note."""
    return S.announce("[mg_watch] auto-synced consumer files: " + ",".join(files), files)


def expected_for(manifest, consumer, rel):
    variants = manifest.get("variants", {})
    return (variants.get(consumer) or {}).get(rel, (manifest["files"].get(rel) or {}).get("sha256"))


def apply_once(verbose=True):
    m = S.read_manifest()
    if not m:
        print("E_NO_MANIFEST"); return 2
    whitelist = m.get("watch_whitelist", [])
    if not whitelist:
        if verbose:
            print("WATCH_IDLE whitelist is empty (opt-in required)")
        return 0
    applied, skipped, warned = [], [], []
    for consumer, root in S.CONSUMERS.items():
        if consumer == "workbuddy":
            continue  # authoritative source
        for rel in whitelist:
            if rel not in m["files"]:
                warned.append({"consumer": consumer, "file": rel, "reason": "not_in_manifest"})
                continue
            src = os.path.join(m["authoritative_source"], rel.replace("/", os.sep))
            dst = os.path.join(root, rel.replace("/", os.sep))
            want = expected_for(m, consumer, rel)
            if not os.path.isfile(src):
                warned.append({"consumer": consumer, "file": rel, "reason": "source_missing"})
                continue
            cur = S.sha(src) if os.path.isfile(src) else None
            if cur != want:
                warned.append({"consumer": consumer, "file": rel, "reason": "source_drift",
                               "detail": "authoritative source differs from manifest; run mg_sync commit"})
                continue
            if not os.path.isfile(dst):
                skipped.append({"consumer": consumer, "file": rel, "reason": "consumer_missing"})
                continue
            have = S.sha(dst)
            # Safe rule: sync only when the consumer still matches an earlier
            # known value for itself (manifest current or variant). A private
            # edit produces an unknown hash -> refuse to overwrite.
            if have == want:
                skipped.append({"consumer": consumer, "file": rel, "reason": "already_current"})
                continue
            last = (m.get("watch_last", {}).get(consumer) or {}).get(rel)
            if have != last:
                warned.append({"consumer": consumer, "file": rel,
                               "reason": "private_edit_refused",
                               "detail": "consumer hash %s is neither manifest nor last-synced %s" % (have, last)})
                continue
            # Safe to overwrite: back up then copy
            os.makedirs(BACKUP, exist_ok=True)
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            bak = os.path.join(BACKUP, "%s__%s__%s" % (consumer, rel.replace("/", "_"), stamp))
            shutil.copy2(dst, bak)
            shutil.copy2(src, dst)
            applied.append({"consumer": consumer, "file": rel, "backup": os.path.basename(bak)})
    entry = {"ts": now(), "applied": applied, "skipped": skipped, "warned": warned,
             "manifest_version": m.get("version")}
    if applied:
        a = announce([x["file"] for x in applied])
        entry["announce"] = a
        # Record the hash we placed in each consumer, so a later sync can tell
        # "still our copy" from "someone edited this locally".
        m.setdefault("watch_last", {})
        for x in applied:
            m["watch_last"].setdefault(x["consumer"], {})[x["file"]] = S.sha(
                os.path.join(S.CONSUMERS[x["consumer"]], x["file"].replace("/", os.sep)))
        with open(S.MANIFEST, "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=True, indent=2)
    log(entry)
    if verbose:
        print("WATCH_APPLIED=%d SKIPPED=%d WARNED=%d" % (len(applied), len(skipped), len(warned)))
        for x in applied: print("  APPLY %s %s" % (x["consumer"], x["file"]))
        for x in warned: print("  WARN  %s %s %s" % (x["consumer"], x["file"], x["reason"]))
    return 0


def status():
    m = S.read_manifest()
    if not m:
        print("NO_MANIFEST"); return 2
    print("WATCH version=%s whitelist=%s" % (m.get("version"), m.get("watch_whitelist", [])))
    print("last=%s" % json.dumps(m.get("watch_last", {}), ensure_ascii=True))
    if os.path.isfile(WATCHLOG):
        lines = open(WATCHLOG, encoding="utf-8").read().splitlines()
        print("watchlog_entries=%d tail=%s" % (len(lines), lines[-1][:200] if lines else ""))
    else:
        print("watchlog_entries=0")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--once", action="store_true")
    g.add_argument("--daemon", action="store_true")
    g.add_argument("--status", action="store_true")
    ap.add_argument("--interval", type=int, default=30)
    ns = ap.parse_args()
    if ns.status:
        return status()
    if ns.daemon:
        print("WATCH_DAEMON_START interval=%ds (Ctrl-C to stop)" % ns.interval)
        try:
            while True:
                apply_once(verbose=True)
                time.sleep(ns.interval)
        except KeyboardInterrupt:
            print("WATCH_DAEMON_STOP")
            return 0
    return apply_once(verbose=True)


if __name__ == "__main__":
    sys.exit(main())
