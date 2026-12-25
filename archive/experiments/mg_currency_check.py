#!/usr/bin/env python3
"""Derivation-currency / stale check for memories (2026-12-21, Planfence-style).

Before acting on a memory, ask: is this still current?
Uses the bitemporal fields already written by memory.approve(corrects=old):
  valid_from, valid_to, superseded_by

Status:
  current        valid_to is null and no superseded_by and valid_from <= now
  superseded     superseded_by set -> follows the chain to the final row
  expired        valid_to <= now
  not_yet_valid  valid_from > now
  erased         deleted_at / erased_at set
  missing        no such row

CLI:
  python mg_currency_check.py --id 1
  python mg_currency_check.py --stale                 # all stale in this db
  python mg_currency_check.py --stale --db <other memory.db>
  python mg_currency_check.py --stale --json
"""
import os
import argparse
import json
import sys
from datetime import datetime, timezone


def _dt(s):
    if not s:
        return None
    try:
        x = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        if x.tzinfo is None:
            x = x.replace(tzinfo=timezone.utc)
        return x
    except Exception:
        return None


def check(con, mid, now=None):
    """Return a small dict describing whether memory `mid` is current."""
    con.row_factory = None
    now = now or datetime.now(timezone.utc)
    cur = int(mid)
    chain = [cur]
    seen = set()
    while True:
        row = con.execute("select id, valid_from, valid_to, superseded_by, deleted_at, erased_at, "
                          "substr(content,1,80) from memories where id=?", (cur,)).fetchone()
        if not row:
            return {"id": int(mid), "status": "missing", "chain": chain}
        if row[4] or row[5]:
            return {"id": int(mid), "status": "erased", "chain": chain}
        sb = row[3]
        if sb:
            if cur in seen or len(chain) > 50:
                return {"id": int(mid), "status": "superseded_circular", "chain": chain}
            seen.add(cur)
            try:
                nxt = int(sb)
            except Exception:
                return {"id": int(mid), "status": "superseded", "chain": chain, "successor": str(sb)}
            chain.append(nxt)
            cur = nxt
            continue
        vt = _dt(row[2])
        vf = _dt(row[1])
        if vt and vt <= now:
            return {"id": int(mid), "status": "expired", "chain": chain, "valid_to": str(row[2])}
        if vf and vf > now:
            return {"id": int(mid), "status": "not_yet_valid", "chain": chain, "valid_from": str(row[1])}
        if len(chain) > 1:
            return {"id": int(mid), "status": "superseded", "chain": chain,
                    "successor": chain[1], "current_id": cur, "content": row[6]}
        return {"id": int(mid), "status": "current", "chain": chain,
                "current_id": cur, "content": row[6]}


def stale_ids(con, now=None):
    con.row_factory = None
    out = []
    for (mid,) in con.execute("select id from memories").fetchall():
        c = check(con, mid, now)
        if c.get("status") != "current":
            out.append(c)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db"))
    ap.add_argument("--id", type=int, action="append", default=[])
    ap.add_argument("--stale", action="store_true")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args()
    import sqlite3
    con = sqlite3.connect(ns.db)
    if ns.stale:
        rows = stale_ids(con)
        print("stale=%d" % len(rows))
        for r in rows:
            print(" ", json.dumps(r, ensure_ascii=False)[:300])
        return 0
    if not ns.id:
        print("usage: --id N [--id N ...] or --stale"); return 2
    for i in ns.id:
        r = check(con, i)
        print(json.dumps(r, ensure_ascii=False)[:500])
    return 0


if __name__ == "__main__":
    sys.exit(main())
