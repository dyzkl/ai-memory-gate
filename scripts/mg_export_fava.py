#!/usr/bin/env python3
"""R8.2: FAVA-Trails-style Markdown export of approved governed memories.

    python scripts/mg_export_fava.py export [--out DIR] [--limit N]
    python scripts/mg_export_fava.py import-drafts DIR [--agent workbuddy] [--apply]

Exports one Markdown file per approved memory with YAML frontmatter
(id / target / status / date / superseded_by / claim_type / provenance ...)
inside a directory that can be dropped into a FAVA Trails Git repo or
diffed/reviewed by a human. Read-only for memory.db.

`import-drafts` parses exported files and (with --apply) creates pending
memory.propose drafts; without --apply it is a dry run.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

HOME = os.path.expanduser("~")


def _db_path():
    return os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")


def _slug(s):
    return re.sub(r"[^a-zA-Z0-9\u4e00-\u9fff_-]+", "-", str(s or "")).strip("-")[:60] or "memory"


def export(out=None, limit=0):
    db = _db_path()
    if not os.path.isfile(db):
        print("FAVA_EXPORT_FAILED missing " + db)
        return 1
    out = out or os.path.join(HOME, ".ai-memory-gate", "fava-export")
    os.makedirs(out, exist_ok=True)
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    q = ("SELECT id,ts,target,content,source,tier,valid_from,valid_to,superseded_by,"
         "claim_type,sensitivity,provenance,value_hash FROM memories "
         "WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL "
         "ORDER BY id")
    rows = con.execute(q).fetchall()
    con.close()
    if limit:
        rows = rows[-int(limit):]
    manifest = {"format": "fava-trails-markdown", "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "count": 0, "files": {}}
    n = 0
    for r in rows:
        name = "%05d-%s.md" % (r["id"], _slug(r["target"]))
        fm = [
            "---",
            "id: %d" % r["id"],
            "target: %s" % (r["target"] or ""),
            "status: approved",
            "date: %s" % (r["ts"] or ""),
            "valid_from: %s" % (r["valid_from"] or ""),
            "valid_to: %s" % (r["valid_to"] if r["valid_to"] else ""),
            "superseded_by: %s" % (r["superseded_by"] if r["superseded_by"] is not None else ""),
            "claim_type: %s" % (r["claim_type"] or ""),
            "sensitivity: %s" % (r["sensitivity"] or ""),
            "provenance: %s" % (r["provenance"] or ""),
            "agent: %s" % (r["source"] or ""),
            "value_hash: %s" % (r["value_hash"] or ""),
            "---",
        ]
        body = (r["content"] or "")
        text = "\n".join(fm) + "\n" + body + "\n"
        p = os.path.join(out, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        manifest["files"][name] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        n += 1
    manifest["count"] = n
    with open(os.path.join(out, "_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    print("FAVA_EXPORT_OK files=%d dir=%s" % (n, out))
    return 0


def _parse(path):
    text = Path(path).read_text(encoding="utf-8")
    if not text.startswith("---"):
        return {}
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}
    fm = {}
    for line in parts[1].strip().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fm[k.strip()] = v.strip()
    fm["body"] = parts[2].strip()
    return fm


def import_drafts(dirpath, agent="workbuddy", apply=False):
    if not os.path.isdir(dirpath):
        print("FAVA_IMPORT_FAILED missing dir")
        return 1
    files = sorted(f for f in os.listdir(dirpath) if f.endswith(".md"))
    print("FAVA_IMPORT_%s files=%d agent=%s" % ("APPLY" if apply else "DRY_RUN", len(files), agent))
    if not apply:
        for f in files[:5]:
            fm = _parse(os.path.join(dirpath, f))
            print("  would propose id=%s target=%s status=%s" % (fm.get("id"), fm.get("target"), fm.get("status")))
        return 0
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import mg_cli
    n = 0
    for f in files:
        fm = _parse(os.path.join(dirpath, f))
        if fm.get("status") != "approved" or not fm.get("body"):
            continue
        try:
            r = mg_cli.call("memory.propose", {"target": fm.get("target") or "notes/fava-import/%s" % f,
                                              "content": fm["body"], "source": "fava-import:%s" % f,
                                              "proposed_by": agent,
                                              "reason": "FAVA Trails markdown import (draft; needs approval)"})
            if not str(r.get("raw", "")).startswith("ERROR:"):
                n += 1
        except Exception:
            pass
    print("FAVA_IMPORT_DONE proposed=%d" % n)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export"); e.add_argument("--out", default=None); e.add_argument("--limit", type=int, default=0)
    i = sub.add_parser("import-drafts"); i.add_argument("dir"); i.add_argument("--agent", default="workbuddy")
    i.add_argument("--apply", action="store_true")
    ns = ap.parse_args()
    if ns.cmd == "export":
        return export(ns.out, ns.limit)
    return import_drafts(ns.dir, ns.agent, ns.apply)


if __name__ == "__main__":
    sys.exit(main())
