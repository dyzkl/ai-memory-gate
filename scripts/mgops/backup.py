#!/usr/bin/env python3
"""memory.db online backup with retention (Phase1 W4, 2026-12-23).

    python scripts/mg_backup.py create [--note text] [--keep 14]
    python scripts/mg_backup.py list
    python scripts/mg_backup.py restore <name>

Backups live in ~/.ai-memory-gate/backups/ as:
  <name>/memory.db        (sqlite3 online backup API - safe while running)
  <name>/policy.json      (if present)
  <name>/META.json        (ts, note, source, size)
Retention keeps the newest --keep backups (default 14).
Called automatically by `mg.py maintain` (--auto).
"""
import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time

HOME = os.path.expanduser("~")
BASE = os.path.join(HOME, ".ai-memory-gate")
DATA = os.path.join(BASE, "data")
BDIR = os.path.join(BASE, "backups")
CBDIR = os.path.join(BASE, "backups-cold")  # P0: raw conversation.db cold backups
RAW_DB = os.path.join(HOME, ".conv-db", "conversation.db")


def _name(ts):
    return "backup-" + ts


def create(note="", keep=14, auto=False):
    src = os.path.join(DATA, "memory.db")
    if not os.path.isfile(src):
        if auto:
            return 0
        print("BACKUP_FAILED missing " + src)
        return 1
    os.makedirs(BDIR, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    name = _name(ts)
    dst = os.path.join(BDIR, name)
    os.makedirs(dst, exist_ok=True)
    try:
        con = sqlite3.connect("file:%s?mode=ro" % src.replace("?", "%3f"), uri=True, timeout=30)
        out = sqlite3.connect(os.path.join(dst, "memory.db"))
        with out:
            con.backup(out)
        out.close()
        con.close()
    except Exception as e:
        print("BACKUP_FAILED sqlite:", str(e)[:200])
        return 1
    pol = os.path.join(DATA, "policy.json")
    if os.path.isfile(pol):
        shutil.copy2(pol, os.path.join(dst, "policy.json"))
    meta = {"name": name, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "note": note or ("auto" if auto else ""),
            "bytes": os.path.getsize(os.path.join(dst, "memory.db"))}
    with open(os.path.join(dst, "META.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    # retention
    try:
        all_b = sorted([d for d in os.listdir(BDIR)
                        if d.startswith("backup-") and os.path.isdir(os.path.join(BDIR, d))],
                       reverse=True)
        for old in all_b[keep:]:
            shutil.rmtree(os.path.join(BDIR, old))
    except Exception:
        pass
    print("BACKUP_OK %s bytes=%s" % (name, meta["bytes"]))
    return 0


def list_backups():
    if not os.path.isdir(BDIR):
        print("(no backups)")
        return 0
    rows = []
    for d in sorted(os.listdir(BDIR), reverse=True):
        mp = os.path.join(BDIR, d, "META.json")
        if os.path.isfile(mp):
            m = json.load(open(mp, encoding="utf-8"))
            rows.append((m["name"], m["ts"], m.get("note", ""), m.get("bytes", 0)))
    for n, ts, note, sz in rows:
        print("%-26s %-20s %10d B  %s" % (n, ts, sz, note))
    if not rows:
        print("(no backups)")
    return 0


def restore(name):
    if not name or "/" in name or "\\" in name or ".." in name:
        print("RESTORE_FAILED invalid name")
        return 2
    src = os.path.join(BDIR, name, "memory.db")
    if not os.path.isfile(src):
        print("RESTORE_FAILED not found: " + name)
        return 1
    dst = os.path.join(DATA, "memory.db")
    # safety backup of the current DB first
    create(note="pre-restore", keep=14)
    shutil.copy2(src, dst)
    pol = os.path.join(BDIR, name, "policy.json")
    if os.path.isfile(pol):
        shutil.copy2(pol, os.path.join(DATA, "policy.json"))
    print("RESTORE_OK <- %s ; restart gateway (mg.py gateway stop && mg.py gateway start) to reload" % name)
    return 0


def cold_backup(keep=4, note=""):
    """P0: online sqlite3 backup of irreplaceable conversation.db (raw truth).

    Stored separately from the 14-slot memory.db rotation so a 2.2GB cold copy
    never fills the hot backup quota. Uses a temp dir + atomic rename, sha256
    verification, and a separate retention window (default 4).
    """
    if not os.path.isfile(RAW_DB):
        print("COLD_BACKUP_FAILED missing " + RAW_DB)
        return 1
    os.makedirs(CBDIR, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    name = "cold-" + ts
    tmp = os.path.join(CBDIR, name + ".tmp")
    dst = os.path.join(CBDIR, name)
    if os.path.exists(tmp):
        shutil.rmtree(tmp)
    os.makedirs(tmp, exist_ok=True)
    try:
        con = sqlite3.connect("file:%s?mode=ro" % RAW_DB.replace("?", "%3f"), uri=True, timeout=60)
        out = sqlite3.connect(os.path.join(tmp, "conversation.db"))
        with out:
            con.backup(out)
        out.close()
        con.close()
        # integrity check on the freshly written copy
        chk = sqlite3.connect(os.path.join(tmp, "conversation.db"))
        integrity = chk.execute("PRAGMA integrity_check").fetchone()[0]
        events = chk.execute("select count(*) from event").fetchone()[0]
        chk.close()
        if integrity != "ok":
            raise RuntimeError("integrity_check=" + integrity)
        h = hashlib.sha256()
        with open(os.path.join(tmp, "conversation.db"), "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        meta = {"name": name, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "note": note or "raw truth cold backup", "source": RAW_DB,
                "bytes": os.path.getsize(os.path.join(tmp, "conversation.db")),
                "events": events, "sha256": h.hexdigest(), "integrity": integrity}
        with open(os.path.join(tmp, "META.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=1)
        os.rename(tmp, dst)
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        print("COLD_BACKUP_FAILED", str(e)[:200])
        return 1
    try:
        all_c = sorted([d for d in os.listdir(CBDIR)
                        if d.startswith("cold-") and os.path.isdir(os.path.join(CBDIR, d))],
                       reverse=True)
        for old in all_c[keep:]:
            shutil.rmtree(os.path.join(CBDIR, old))
    except Exception:
        pass
    print("COLD_BACKUP_OK %s bytes=%s events=%s sha256=%s" % (
        name, meta["bytes"], events, h.hexdigest()[:16]))
    return 0


def cold_status():
    """Return latest cold backup metadata + age in days (read-only)."""
    if not os.path.isdir(CBDIR):
        return {"ok": False, "age_days": None, "latest": None}
    dirs = sorted([d for d in os.listdir(CBDIR)
                   if d.startswith("cold-") and os.path.isdir(os.path.join(CBDIR, d))], reverse=True)
    if not dirs:
        return {"ok": False, "age_days": None, "latest": None}
    mp = os.path.join(CBDIR, dirs[0], "META.json")
    if not os.path.isfile(mp):
        return {"ok": False, "age_days": None, "latest": dirs[0]}
    m = json.load(open(mp, encoding="utf-8"))
    try:
        age = (time.time() - time.mktime(time.strptime(m["ts"], "%Y-%m-%d %H:%M:%S"))) / 86400.0
    except Exception:
        age = None
    return {"ok": True, "age_days": round(age, 2) if age is not None else None, "latest": m}


def cold_list():
    if not os.path.isdir(CBDIR) or not os.listdir(CBDIR):
        print("(no cold backups)")
        return 0
    for d in sorted(os.listdir(CBDIR), reverse=True):
        mp = os.path.join(CBDIR, d, "META.json")
        if os.path.isfile(mp):
            m = json.load(open(mp, encoding="utf-8"))
            print("%-24s %-20s %12d B  events=%-8s sha256=%s" % (
                m["name"], m["ts"], m.get("bytes", 0), m.get("events", "?"),
                str(m.get("sha256", ""))[:16]))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--note", default="")
    c.add_argument("--keep", type=int, default=14)
    c.add_argument("--auto", action="store_true")
    sub.add_parser("list")
    r = sub.add_parser("restore"); r.add_argument("name")
    cb = sub.add_parser("cold"); cb.add_argument("--keep", type=int, default=4)
    cb.add_argument("--note", default="")
    sub.add_parser("cold-list")
    sub.add_parser("cold-status")
    a = sub.add_parser("all"); a.add_argument("--keep-cold", type=int, default=4)
    ns = ap.parse_args()
    if ns.cmd == "create":
        return create(ns.note, ns.keep, ns.auto)
    if ns.cmd == "list":
        return list_backups()
    if ns.cmd == "restore":
        return restore(ns.name)
    if ns.cmd == "cold":
        return cold_backup(ns.keep, ns.note)
    if ns.cmd == "cold-list":
        return cold_list()
    if ns.cmd == "cold-status":
        print(json.dumps(cold_status(), ensure_ascii=False))
        return 0
    if ns.cmd == "all":
        rc1 = create()
        rc2 = cold_backup(ns.keep_cold)
        return rc1 or rc2
    return 2


if __name__ == "__main__":
    sys.exit(main())
