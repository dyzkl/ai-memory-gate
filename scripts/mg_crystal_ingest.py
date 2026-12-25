#!/usr/bin/env python3
"""Channel: Kollab crystallized insights -> knowledge.db (NOT memory.db), 2026-12-20.

Kollab's hub vault writes crystallized.md entries (front-matter: id/date/
keywords/summary + body) via dreaming. Those are agent self-statements: they
must never become shared facts by themselves.

This script ingests them into knowledge.db as **candidates needing review**:

  knowledge_claim.claim_type      = 'KCRYSTAL'
  knowledge_claim.status          = 'pending_review'   (not accepted -> hidden
                                                       from default claim_search)
  knowledge_claim.confidence      = 'derived'
  knowledge_claim.review_status   = 'needs_review'
  knowledge_claim.provenance      = 'derived'
  knowledge_claim.taint           = 'untrusted'
  knowledge_claim.project         = encoded project dir (when derivable)

After a human review, a person / second identity may `memory.propose` the
text through the normal gate (memory.db).  This script never writes memory.db.

Usage:
  python mg_crystal_ingest.py scan [--root C:\\Users\\dengy\\.kollab] [--db <knowledge.db>] [--dry-run]
  python mg_crystal_ingest.py list [--db <knowledge.db>]
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import sqlite3
import sys

DEFAULT_ROOT = os.path.join(os.path.expanduser("~"), ".kollab")
DEFAULT_DB = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")


def _add_columns(db):
    cols = [r[1] for r in db.execute("pragma table_info(knowledge_claim)")]
    for c in ("provenance", "taint"):
        if c not in cols:
            db.execute("alter table knowledge_claim add column %s text default ''" % c)


def _parse(path):
    """Parse a crystallized.md into [{id,date,keywords,summary,body,raw}]."""
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except Exception:
        return []
    lines = text.splitlines()
    out = []
    i = 0
    while i < len(lines):
        if lines[i].strip() == "---":
            hdr = {}
            j = i + 1
            while j < len(lines) and lines[j].strip() != "---":
                if ":" in lines[j]:
                    k, v = lines[j].split(":", 1)
                    hdr[k.strip().lower()] = v.strip()
                j += 1
            body, j = [], j + 1
            while j < len(lines) and lines[j].strip() != "---":
                body.append(lines[j]); j += 1
            bodytxt = "\n".join(body).strip()
            if hdr or bodytxt:
                out.append({"id": hdr.get("id", ""), "date": hdr.get("date", ""),
                            "keywords": hdr.get("keywords", ""), "summary": hdr.get("summary", ""),
                            "body": bodytxt, "raw": text[i:sum(len(x) + 1 for x in lines[:j])]})
            i = j
        else:
            i += 1
    if not out and text.strip():
        out.append({"id": "", "date": "", "keywords": "", "summary": "",
                    "body": text.strip()[:2000], "raw": text})
    return out


def _project(path):
    parts = path.replace("\\", "/").split("/")
    for k, p in enumerate(parts):
        if p == "projects" and k + 1 < len(parts):
            return parts[k + 1]
    return ""


def scan(root, dbpath, dry):
    files = glob.glob(os.path.join(root, "**", "crystallized.md"), recursive=True)
    db = sqlite3.connect(dbpath)
    _add_columns(db)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    n_new = n_skip = n_ent = 0
    for f in files:
        project = _project(f)
        for e in _parse(f):
            n_ent += 1
            statement = ((e["summary"] + "\n") if e["summary"] else "") + e["body"]
            statement = statement.strip()[:2000]
            if not statement:
                continue
            uid = "CRYS-" + hashlib.sha1((project + "|" + e["raw"]).encode("utf-8")).hexdigest()[:20]
            exists = db.execute("select 1 from knowledge_claim where claim_uid=?", (uid,)).fetchone()
            if exists:
                n_skip += 1
                continue
            if not dry:
                db.execute(
                    "insert into knowledge_claim(claim_uid,claim_type,statement,confidence,derived_from,"
                    "status,created_at,review_status,project,provenance,taint) "
                    "values(?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, "KCRYSTAL", statement, "derived", "", "pending_review", now,
                     "needs_review", project, "derived", "untrusted"))
            n_new += 1
    if not dry:
        db.commit()
    db.close()
    print("CRYSTAL_SCAN files=%d entries=%d new=%d skipped=%d dry=%s" % (len(files), n_ent, n_new, n_skip, dry))
    return 0


def list_candidates(dbpath):
    db = sqlite3.connect(dbpath); db.row_factory = sqlite3.Row
    cols = [r[1] for r in db.execute("pragma table_info(knowledge_claim)")]
    sel = "claim_uid,claim_type,status,review_status,confidence,substr(statement,1,120) st"
    if "provenance" in cols: sel += ",provenance,taint"
    rows = db.execute("select %s from knowledge_claim where claim_type='KCRYSTAL' order by created_at desc limit 50" % sel).fetchall()
    for r in rows:
        print(dict(r))
    print("KCRYSTAL_TOTAL", db.execute("select count(*) from knowledge_claim where claim_type='KCRYSTAL'").fetchone()[0])
    db.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("--root", default=DEFAULT_ROOT)
    s.add_argument("--db", default=DEFAULT_DB); s.add_argument("--dry-run", action="store_true")
    l = sub.add_parser("list"); l.add_argument("--db", default=DEFAULT_DB)
    ns = ap.parse_args()
    if ns.cmd == "scan":
        return scan(ns.root, ns.db, ns.dry_run)
    return list_candidates(ns.db)


if __name__ == "__main__":
    sys.exit(main())
