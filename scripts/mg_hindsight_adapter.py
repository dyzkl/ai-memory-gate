#!/usr/bin/env python3
"""B6: memory-gate -> Hindsight adapter (export governed memories as Hindsight retain payloads).

Hindsight retain (docs):
    POST /v1/default/banks/<bank>/memories
    {"items": [{"content": "...", "context": "...", "metadata": {...}, "timestamp": "..."}]}
    recall `types`: world | experience | observation   (no "opinion")

Mapping:
  memory.content            -> item.content
  target notes/hindsight/<net>/... -> net (world/experience/observation; opinion -> observation)
  else                        -> "world"
  memory.ts                  -> item.timestamp
  source/target/value_hash   -> item.context + item.metadata

    python scripts/mg_hindsight_adapter.py export [--out FILE] [--format jsonl|api] [--bank NAME] [--limit N]
    python scripts/mg_hindsight_adapter.py stats
"""
import argparse
import json
import os
import re
import sqlite3
import sys

HOME = os.path.expanduser("~")
DB = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")
NETS = ("world", "experience", "observation", "opinion")


def _items(limit=0):
    con = sqlite3.connect("file:%s?mode=ro" % DB.replace("?", "%3f"), uri=True)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT id,ts,target,content,source,claim_type,sensitivity,value_hash,provenance "
        "FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL ORDER BY id"
    ).fetchall()
    con.close()
    if limit:
        rows = rows[-int(limit):]
    out = []
    for r in rows:
        net = "world"
        m = re.match(r"notes/hindsight/(world|experience|observation|opinion)/", r["target"] or "")
        if m:
            net = m.group(1)
        htype = "observation" if net == "opinion" else net
        out.append({
            "content": r["content"],
            "context": "memory-gate governed memory: target=%s source=%s claim_type=%s sensitivity=%s" % (
                r["target"], r["source"], r["claim_type"], r["sensitivity"]),
            "timestamp": r["ts"],
            "document_id": "mg-%d" % r["id"],
            "metadata": {"mg_id": r["id"], "target": r["target"], "value_hash": r["value_hash"],
                         "claim_type": r["claim_type"], "sensitivity": r["sensitivity"],
                         "provenance": r["provenance"], "network": net},
            "types": [htype] if False else None,
        })
        out[-1].pop("types", None)
    return out


def export(out=None, fmt="jsonl", bank="memory-gate", limit=0):
    items = _items(limit)
    if out is None:
        out = os.path.join(HOME, ".ai-memory-gate", "hindsight-export.jsonl")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    if fmt == "api":
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"bank": bank, "items": items}, f, ensure_ascii=False, indent=1)
    else:
        with open(out, "w", encoding="utf-8") as f:
            for it in items:
                f.write(json.dumps(it, ensure_ascii=False) + "\n")
    print("HINDSIGHT_ADAPTER_EXPORTED n=%d fmt=%s out=%s bank=%s" % (len(items), fmt, out, bank))
    print("  next: POST /v1/default/banks/%s/memories with body {\"items\": [...]}" % bank)
    return 0


def stats():
    items = _items(0)
    print("HINDSIGHT_ADAPTER_ITEMS %d" % len(items))
    print("  sample keys:", sorted(items[0].keys()) if items else [])
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export"); e.add_argument("--out", default=None)
    e.add_argument("--format", choices=["jsonl", "api"], default="jsonl")
    e.add_argument("--bank", default="memory-gate"); e.add_argument("--limit", type=int, default=0)
    sub.add_parser("stats")
    ns = ap.parse_args()
    if ns.cmd == "export":
        return export(ns.out, ns.format, ns.bank, ns.limit)
    return stats()


if __name__ == "__main__":
    sys.exit(main())
