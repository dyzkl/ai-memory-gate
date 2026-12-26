#!/usr/bin/env python3
"""Evidence anchor backfill: attach governed memories to RAW conversation events.

    python scripts/mg_evidence_anchor.py scan [--limit N] [--dry-run] [--workers 6]
    python scripts/mg_evidence_anchor.py rerank [--workers 6]
    python scripts/mg_evidence_anchor.py stats
    python scripts/mg_evidence_anchor.py show <memory_id>

Writes a side table `evidence_anchors` in memory.db (does NOT mutate existing
memory rows): one anchor per memory chosen by QUALITY:
  rank 1: user/assistant message (not a <cb_summary>)
  rank 2: reasoning
  rank 3: function_call / tool call
  rank 4: tool/result / function_call_result
  rank 5: system
  rank 6: other
within the same rank, earliest event_time wins. `rerank` deletes existing
anchors and rescores every live memory with the quality ordering.
"""
import argparse
import hashlib
import os
import re
import sqlite3
import sys
import time

HOME = os.path.expanduser("~")
MEMDB = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")
CONV = os.path.join(HOME, ".conv-db", "conversation.db")

DDL = ("CREATE TABLE IF NOT EXISTS evidence_anchors("
       "memory_id INTEGER, event_uid TEXT, conv_source TEXT, session_uid TEXT, "
       "event_time TEXT, matched_len INTEGER, snippet TEXT, content_sha256 TEXT, "
       "anchor_ts TEXT, anchor_role TEXT, anchor_event_type TEXT, quality_rank INTEGER, "
       "PRIMARY KEY(memory_id, event_uid))")

_SCORE_SQL = (
    "SELECT event_uid, source, session_uid, event_time, content, role, event_type, "
    "CASE WHEN role IN ('user','assistant') AND event_type='message' "
    "      AND content NOT LIKE '<cb_summary>%' THEN 1 "
    "     WHEN event_type='reasoning' THEN 2 "
    "     WHEN event_type IN ('function_call','tool/call') THEN 3 "
    "     WHEN event_type IN ('tool/result','function_call_result') THEN 4 "
    "     WHEN role='system' THEN 5 ELSE 6 END AS qr "
    "FROM event WHERE content LIKE ? ESCAPE '\\' ORDER BY qr ASC, event_time ASC LIMIT 3"
)


def _norm(s):
    return re.sub(r"\s+", " ", s or "").strip()


def _esc(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _ensure_cols(con, commit=True):
    have = {r[1] for r in con.execute("pragma table_info(evidence_anchors)")}
    for c, t in (("anchor_role", "TEXT"), ("anchor_event_type", "TEXT"), ("quality_rank", "INTEGER")):
        if c not in have:
            con.execute("ALTER TABLE evidence_anchors ADD COLUMN %s %s" % (c, t))
    if commit:
        con.commit()


def _one(args):
    mid, content = args
    q = _norm(content)[:24]
    if len(q) < 4:
        return (mid, None, 0, 9, "", "")
    c = sqlite3.connect("file:%s?mode=ro" % CONV.replace("?", "%3f"), uri=True, timeout=60)
    try:
        r = c.execute(_SCORE_SQL, ("%" + _esc(q) + "%",)).fetchone()
        if not r:
            return (mid, None, 0, 9, "", "")
        qr = int(r[7] or 6)
        snippet = _norm(r[4])[:200]
        return (mid, {"event_uid": r[0], "conv_source": r[1], "session_uid": r[2],
                      "event_time": r[3], "matched_len": len(q), "snippet": snippet,
                      "anchor_role": r[5] or "", "anchor_event_type": r[6] or "",
                      "quality_rank": qr}, len(q), qr, r[5] or "", r[6] or "")
    finally:
        c.close()


def _insert(con, mid, hv):
    con.execute(
        "INSERT OR REPLACE INTO evidence_anchors(memory_id,event_uid,conv_source,session_uid,"
        "event_time,matched_len,snippet,content_sha256,anchor_ts,anchor_role,anchor_event_type,"
        "quality_rank) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (mid, hv["event_uid"], hv["conv_source"], hv["session_uid"], hv["event_time"],
         hv["matched_len"], hv["snippet"],
         hashlib.sha256(hv["snippet"].encode("utf-8")).hexdigest()[:32],
         time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
         hv.get("anchor_role", ""), hv.get("anchor_event_type", ""), hv.get("quality_rank")))


def normalize_ref(ref):
    """evt:<event_uid> (or bare event_uid / event:<uid>) -> bare event_uid."""
    s = str(ref or "").strip()
    low = s.lower()
    if low.startswith("evt:"):
        s = s[4:].strip()
    elif low.startswith("event:"):
        s = s[6:].strip()
    return s


def _qr_for(role, event_type, content):
    """Same quality ordering as the backfill SQL (1 is best)."""
    if role in ("user", "assistant") and event_type == "message" and not str(content or "").startswith("<cb_summary>"):
        return 1
    if event_type == "reasoning":
        return 2
    if event_type in ("function_call", "tool/call"):
        return 3
    if event_type in ("tool/result", "function_call_result"):
        return 4
    if role == "system":
        return 5
    return 6


def find_event(ref):
    """Explicit evidence_ref -> the RAW conversation event (or None)."""
    uid = normalize_ref(ref)
    if not uid:
        return None
    c = sqlite3.connect("file:%s?mode=ro" % CONV.replace("?", "%3f"), uri=True, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        r = c.execute("SELECT event_uid, source, session_uid, event_time, content, role, event_type "
                      "FROM event WHERE event_uid=?", (uid,)).fetchone()
        return dict(r) if r else None
    finally:
        c.close()


def anchor_event(mid, ref, con=None):
    """RFC-1: attach an explicitly cited conversation event to memory `mid`.

    Called from memory.approve after the memory row exists (same transaction),
    or from `mg_evidence_graph.py anchor` for backfill. Raises LookupError when
    the event_uid is unknown. Uses the same evidence_anchors table as backfill.
    """
    ev = find_event(ref)
    if not ev:
        raise LookupError("evidence_ref not found in conversation.db: %s" % normalize_ref(ref))
    own = con is None
    if own:
        con = sqlite3.connect(MEMDB, timeout=60)
    con.execute(DDL)
    _ensure_cols(con, commit=own)
    row = con.execute("SELECT content FROM memories WHERE id=?", (mid,)).fetchone()
    q = _norm(row[0] if row else "")[:24]
    content = ev.get("content") or ""
    snippet = _norm(content)[:200]
    hv = {"event_uid": ev["event_uid"], "conv_source": ev.get("source") or "",
          "session_uid": ev.get("session_uid") or "", "event_time": ev.get("event_time"),
          "matched_len": len(q) if q and q in _norm(content) else 0,
          "snippet": snippet, "anchor_role": ev.get("role") or "",
          "anchor_event_type": ev.get("event_type") or "",
          "quality_rank": _qr_for(ev.get("role"), ev.get("event_type"), content)}
    _insert(con, mid, hv)
    if own:
        con.commit()
        con.close()
    return dict(memory_id=mid, **hv)


def scan(limit=0, dry=False, workers=6):
    from concurrent.futures import ThreadPoolExecutor
    m = sqlite3.connect(MEMDB, timeout=60)
    m.execute(DDL)
    _ensure_cols(m)
    rows = m.execute("SELECT id, content FROM memories WHERE tenant='default' AND deleted_at IS NULL "
                     "AND erased_at IS NULL ORDER BY id").fetchall()
    have = set(r[0] for r in m.execute("SELECT DISTINCT memory_id FROM evidence_anchors"))
    rows = [r for r in rows if r[0] not in have]
    if limit:
        rows = rows[:int(limit)]
    t0 = time.time()
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for mid, hv, mlen, qr, role, etype in ex.map(_one, rows):
            done += 1
            if hv and not dry:
                _insert(m, mid, hv)
    if not dry:
        m.commit()
    n_anchor = m.execute("SELECT COUNT(DISTINCT memory_id) FROM evidence_anchors").fetchone()[0]
    m.close()
    print("EVIDENCE_ANCHOR %s scanned=%d total_anchored=%d elapsed=%.1fs" % (
        "DRY" if dry else "OK", done, n_anchor, time.time() - t0))
    return 0


def rerank(workers=6):
    m = sqlite3.connect(MEMDB, timeout=60)
    m.execute(DDL)
    _ensure_cols(m)
    m.execute("DELETE FROM evidence_anchors")
    m.commit()
    m.close()
    print("EVIDENCE_ANCHOR rerank: cleared anchors; rescanning with quality order ...")
    rc = scan(0, False, workers)
    return rc


def stats():
    m = sqlite3.connect(MEMDB)
    m.row_factory = sqlite3.Row
    live = m.execute("SELECT COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL").fetchone()[0]
    a = m.execute("SELECT COUNT(DISTINCT memory_id) FROM evidence_anchors").fetchone()[0]
    print("EVIDENCE_ANCHOR_STATS live=%d anchored=%d (%.1f%%)" % (live, a, 100.0 * a / live if live else 0))
    for r in m.execute("SELECT quality_rank, COUNT(*) n FROM evidence_anchors GROUP BY 1 ORDER BY 1"):
        print("  grade_rank", r["quality_rank"], r["n"])
    for r in m.execute("SELECT anchor_event_type, COUNT(*) n FROM evidence_anchors GROUP BY 1 ORDER BY n DESC LIMIT 8"):
        print("  by_event_type", r["anchor_event_type"], r["n"])
    m.close()
    return 0


def show(mid):
    m = sqlite3.connect(MEMDB)
    m.row_factory = sqlite3.Row
    rows = [dict(r) for r in m.execute("SELECT * FROM evidence_anchors WHERE memory_id=?", (mid,))]
    m.close()
    if not rows:
        print("EVIDENCE_ANCHOR none for memory", mid)
        return 1
    for r in rows:
        print("  event_uid=%s source=%s time=%s matched=%s rank=%s role=%s type=%s" % (
            r["event_uid"], r["conv_source"], r["event_time"], r["matched_len"],
            r.get("quality_rank"), r.get("anchor_role"), r.get("anchor_event_type")))
        print("    snippet: %s" % (r["snippet"] or "")[:160])
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("--limit", type=int, default=0)
    s.add_argument("--dry-run", action="store_true"); s.add_argument("--workers", type=int, default=6)
    rr = sub.add_parser("rerank"); rr.add_argument("--workers", type=int, default=6)
    sub.add_parser("stats")
    sh = sub.add_parser("show"); sh.add_argument("memory_id", type=int)
    ns = ap.parse_args()
    if ns.cmd == "scan": return scan(ns.limit, ns.dry_run, ns.workers)
    if ns.cmd == "rerank": return rerank(ns.workers)
    if ns.cmd == "stats": return stats()
    return show(ns.memory_id)


if __name__ == "__main__":
    sys.exit(main())
