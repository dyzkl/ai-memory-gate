#!/usr/bin/env python3
"""Kollab conversation connector (2026-12-20).

Reads Kollab session transcripts:
  ~/.kollab/projects/<encoded>/conversations/*.jsonl
and imports them into conversation.db as source='kollab' (db_id='kollab-main').

Idempotent: session_uid = sha1("kollab|" + sessionId)[:16];
skips a session if (source='kollab', db_id, src_session_id) already exists.

Usage:
  python mg_kollab_ingest.py [--limit N] [--dry-run] [--root PATH]
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import sqlite3
import sys

CONV_DB = os.path.join(os.path.expanduser("~"), ".conv-db", "conversation.db")
ROOT = os.path.join(os.path.expanduser("~"), ".kollab", "projects")
DB_ID = "kollab-main"
SRC = "kollab"


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def ts_ms(v):
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return int(v)
    s = str(v).strip()
    if not s:
        return None
    try:
        return int(s)
    except Exception:
        pass
    try:
        s = s.replace("Z", "+00:00")
        return int(datetime.datetime.fromisoformat(s).timestamp() * 1000)
    except Exception:
        return None


def text_content(c):
    if c is None:
        return ""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        parts = []
        for x in c:
            if isinstance(x, str):
                parts.append(x)
            elif isinstance(x, dict):
                t = x.get("type")
                if t == "text" or ("text" in x and t in (None, "text")):
                    parts.append(str(x.get("text") or ""))
                elif t == "tool_use":
                    parts.append("[tool_use %s] %s" % (x.get("name"), json.dumps(x.get("input", {}), ensure_ascii=False)[:2000]))
                elif t == "tool_result":
                    parts.append("[tool_result] " + text_content(x.get("content")))
                elif "text" in x:
                    parts.append(str(x.get("text") or ""))
        return "\n".join(p for p in parts if p)
    if isinstance(c, dict):
        return json.dumps(c, ensure_ascii=False)[:2000]
    return str(c)


def content_of(j):
    t = j.get("type")
    if t in ("user", "assistant"):
        return text_content((j.get("message") or {}).get("content"))
    if t == "system":
        for k in ("content", "tool_result", "display_content"):
            if j.get(k) is not None:
                return text_content(j.get(k))
        return str(j.get("subtype") or "")
    # metadata / conversation_end / others: compact JSON
    return json.dumps({k: v for k, v in j.items() if k != "message"}, ensure_ascii=False)[:2000]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    ns = ap.parse_args()

    files = glob.glob(os.path.join(ns.root, "*", "conversations", "*.jsonl"))
    files = sorted(files, key=os.path.getmtime, reverse=True)
    if ns.limit:
        files = files[:ns.limit]
    db = sqlite3.connect(CONV_DB)
    done_sessions = set(r[0] for r in db.execute(
        "select src_session_id from session where source='kollab' and db_id=?", (DB_ID,)))
    n_sess = n_ev = skipped = 0
    t0 = now_iso()

    for path in files:
        recs = []
        for i, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
            try:
                recs.append((i, json.loads(line)))
            except Exception:
                continue
        if not recs:
            continue
        meta = next((j for _, j in recs if j.get("type") == "conversation_metadata"), None) or {}
        sid = str(meta.get("sessionId") or recs[0][1].get("sessionId") or
                  os.path.splitext(os.path.basename(path))[0])
        if sid in done_sessions:
            skipped += 1
            continue
        su = hashlib.sha1(("kollab|" + sid).encode("utf-8")).hexdigest()[:16]

        # derive session metadata
        first_line = ""
        for _, j in recs:
            if j.get("type") == "user":
                c = text_content((j.get("message") or {}).get("content")).strip()
                if c and not c.startswith("kollabor system prompt"):
                    first_line = c.splitlines()[0][:100]
                    break
        cwd = next((j.get("cwd") for _, j in recs if j.get("cwd")), None)
        ev_times = [ts_ms(j.get("timestamp")) for _, j in recs if j.get("timestamp")]
        ev_times = [x for x in ev_times if x]
        created = min(ev_times) if ev_times else ts_ms(meta.get("startTime"))
        started = ts_ms(meta.get("startTime")) or created
        ended = ts_ms(meta.get("endTime")) or (max(ev_times) if ev_times else None)
        ver = meta.get("version") or next((j.get("version") for _, j in recs if j.get("version")), None)

        if ns.dry_run:
            print("DRY", sid, len(recs), "events |", (first_line or "(no user text)")[:60])
            n_sess += 1
            continue

        db.execute(
            "insert into session(session_uid,source,db_id,src_session_id,product,title,cwd,created_at,started_at,"
            "ended_at,parent_session_uid,delegation_depth,agent_preset,session_version,event_count,source_ref,"
            "ingested_at,project) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (su, SRC, DB_ID, sid, "Kollab", first_line, cwd, created, started, ended, None, None, None,
             ver, len(recs), path, now_iso(), (cwd or "").replace("\\", "/").lower() or None))
        for i, j in recs:
            t = str(j.get("type") or "unknown")
            if t in ("user", "assistant"):
                layer = "message"
            elif t == "system":
                layer = "system"
            else:
                layer = "meta"
            role = t if t in ("user", "assistant", "system") else None
            content = content_of(j)
            euid = hashlib.sha1(("kollab|%s|%s|%d|" % (DB_ID, sid, i)).encode("utf-8")).hexdigest()[:20]
            raw = json.dumps(j, ensure_ascii=False)
            if len(raw) > 200000:
                raw = raw[:200000]
            db.execute(
                "insert or ignore into event(event_uid,source,db_id,session_uid,src_session_id,seq,seq_sub,"
                "event_type,event_layer,role,turn,step,call_id,tool_name,parent_uid,ref_uids,content,content_len,"
                "event_time,payload,source_ref,src_line,ingested_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (euid, SRC, DB_ID, su, sid, i, "", t, layer, role, None, None, None, None,
                 j.get("parentUuid"), None, content, len(content or ""), ts_ms(j.get("timestamp")), raw,
                 path, i, now_iso()))
        n_sess += 1
        n_ev += len(recs)
        db.commit()

    db.commit()
    print("KOLLAB_INGEST sessions=%d events=%d skipped=%d files=%d dry=%s" % (n_sess, n_ev, skipped, len(files), ns.dry_run))
    if not ns.dry_run:
        print("total kollab sessions:", db.execute("select count(*) from session where source='kollab'").fetchone()[0],
              "| events:", db.execute("select count(*) from event where source='kollab'").fetchone()[0])
    db.close()


if __name__ == "__main__":
    sys.exit(main())
