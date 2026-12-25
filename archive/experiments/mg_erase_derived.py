#!/usr/bin/env python3
"""Erased-memory residue inventory for DERIVED stores (READ-ONLY, 2026-12-20).

Erasure (hard) removes a memory from the governed store, but the same text can
still exist in the derived stores (conversation.db / knowledge.db: L1 items,
claims). This tool LISTS those residues so an operator can decide what to do.

It NEVER deletes or modifies anything. It opens the DBs read-only.

How the original content is identified
--------------------------------------
`erasures.value_hash` equals sha256(original memory content) for the erasure
row that happened while content was still present. We take those hashes and
verify operator-provided needles (`--needle` text) against them. A needle is
accepted only if sha256(needle) == an erasure hash; otherwise it is reported
as UNVERIFIED and skipped (protects against wrong guesses).

Usage
-----
  python mg_erase_derived.py list --needle "..." --needle "..."
  python mg_erase_derived.py list --needles-file needles.json --json-out inv.json

Exit code 0 when the scan ran (regardless of hits); 2 on usage/IO error.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import sys

MEM_DB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")
CONV_DB = os.path.join(os.path.expanduser("~"), ".conv-db", "conversation.db")
KNOW_DB = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")
EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def _ro(path):
    return sqlite3.connect("file:%s?mode=ro" % path.replace("\\", "/"), uri=True)


def erasure_hashes():
    c = _ro(MEM_DB)
    rows = c.execute("select id, memory_id, ts, value_hash, mode, verified from erasures "
                     "order by id").fetchall()
    c.close()
    out = {}
    for eid, mid, ts, vh, mode, verified in rows:
        if vh and vh != EMPTY_SHA:
            out.setdefault(vh, []).append({"erasure_id": eid, "memory_id": mid, "ts": ts,
                                           "mode": mode, "verified": verified})
    return out


def scan_needle(needle):
    """Return hits by store/table for one verified needle (read-only LIKE)."""
    hits = {}
    like = "%" + needle + "%"
    try:
        c = _ro(CONV_DB)
        rows = c.execute("select event_uid, session_uid, role, event_time from event "
                         "where content like ? limit 50", (like,)).fetchall()
        hist = {}
        for eu, su, role, et in rows:
            hist[role or "?"] = hist.get(role or "?", 0) + 1
        hits["conversation.event"] = {
            "count": c.execute("select count(*) from event where content like ?", (like,)).fetchone()[0],
            "by_role": hist,
            "event_uids": [r[0] for r in rows[:20]],
            "sessions": sorted({r[1] for r in rows[:20]}),
        }
        # FTS shadow is derived from the same content; report whether it also matches
        try:
            hits["conversation.event_fts_shadow"] = c.execute(
                "select count(*) from event_fts where event_fts match ?",
                ('"' + needle.replace('"', '""') + '"',)).fetchone()[0]
        except Exception:
            pass
        c.close()
    except Exception as exc:
        hits["conversation.error"] = str(exc)[:200]
    try:
        c = _ro(KNOW_DB)
        rows = c.execute("select item_uid, item_layer, source from knowledge_item "
                         "where content like ? limit 50", (like,)).fetchall()
        hits["knowledge.knowledge_item"] = {
            "count": c.execute("select count(*) from knowledge_item where content like ?", (like,)).fetchone()[0],
            "uids": [r[0] for r in rows[:20]],
            "layers": sorted({r[1] for r in rows[:20]}),
        }
        try:
            hits["knowledge.knowledge_claim"] = c.execute(
                "select count(*) from knowledge_claim where statement like ?", (like,)).fetchone()[0]
            hits["knowledge.item_fts_shadow"] = c.execute(
                "select count(*) from item_fts where item_fts match ?",
                ('"' + needle.replace('"', '""') + '"',)).fetchone()[0]
        except Exception:
            pass
        c.close()
    except Exception as exc:
        hits["knowledge.error"] = str(exc)[:200]
    try:
        c = _ro(MEM_DB)
        hits["memory.memories"] = c.execute(
            "select count(*) from memories where content like ?", (like,)).fetchone()[0]
        c.close()
    except Exception as exc:
        hits["memory.error"] = str(exc)[:200]
    return hits


def cmd_list(needles, json_out):
    eh = erasure_hashes()
    print("ERASE_DERIVED_INVENTORY (read-only; no deletion)")
    print("erasure content hashes: %d" % len(eh))
    verified = []
    for n in needles:
        h = hashlib.sha256(n.encode("utf-8")).hexdigest()
        if h in eh:
            verified.append((h, n))
            print("needle verified by value_hash %s -> erased memory ids %s" %
                  (h[:12], [x["memory_id"] for x in eh[h]]))
        else:
            print("NEEDLE_UNVERIFIED sha256=%s (not an erasure value_hash) — skipped" % h[:12])
    inv = {"scanned_at": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
           "erasure_hashes": eh, "needles": [], "totals": {}}
    grand = 0
    for h, n in verified:
        hits = scan_needle(n)
        inv["needles"].append({"sha256": h, "memory_ids": [x["memory_id"] for x in eh[h]],
                                "needle_len": len(n), "hits": hits})
        ce = hits.get("conversation.event", {}).get("count", 0)
        ki = hits.get("knowledge.knowledge_item", {}).get("count", 0)
        kc = hits.get("knowledge.knowledge_claim", 0) if isinstance(hits.get("knowledge.knowledge_claim"), int) else 0
        mm = hits.get("memory.memories", 0) if isinstance(hits.get("memory.memories"), int) else 0
        grand += ce + ki + kc + mm
        print("  mem %s: conversation.event=%d knowledge_item=%d claim=%d memory=%d" %
              ([x["memory_id"] for x in eh[h]], ce, ki, kc, mm))
        if ki:
            print("    knowledge_item uids:", hits["knowledge.knowledge_item"].get("uids"))
        if ce:
            print("    event_uids:", hits["conversation.event"].get("event_uids")[:5],
                  "sessions:", hits["conversation.event"].get("sessions"))
    inv["totals"] = {"derived_hits": grand, "verified_needles": len(verified)}
    print("TOTAL_DERIVED_HITS=%d (verified_needles=%d)" % (grand, len(verified)))
    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(inv, f, ensure_ascii=False, indent=2)
        print("inventory_json=%s" % json_out)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    lst = sub.add_parser("list")
    lst.add_argument("--needle", action="append", default=[])
    lst.add_argument("--needles-file")
    lst.add_argument("--json-out")
    ns = ap.parse_args()
    needles = list(ns.needle)
    if ns.needles_file:
        d = json.load(open(ns.needles_file, encoding="utf-8"))
        needles += (d if isinstance(d, list) else [d.get("needle", "")])
    if ns.cmd == "list":
        return cmd_list([n for n in needles if n], ns.json_out)


if __name__ == "__main__":
    sys.exit(main())
