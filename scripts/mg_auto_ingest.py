#!/usr/bin/env python3
"""Auto-ingest COMPLETED sessions into the shared proposal queue (v0.39.2).

This is the missing "automatic trigger" for session content -> shared memory:
  - scans the three local session sources (harness zstd / workbuddy jsonl /
    marvis data.db) for sessions whose source file has been stable for
    --settle-minutes (i.e. the session is finished);
  - extracts only CONCLUSION lines (deterministic markers, no LLM) as a
    bounded summary;
  - calls mg_hooks (which enforces opt-in, idempotence, propose-only);
  - never approves, never writes to the trusted memory store directly.

Safety (all enforced):
  * OFF by default: --enable must be run once; state records who/when.
  * propose-only: mg_capture marks every claim third_party_claim + taint.
  * bounded: --max-sessions and --max-claims per run.
  * idempotent: per-session hash in AUTO_INGEST_STATE.json; re-run is a no-op.
  * no deletion: source sessions are read-only.

Usage:
  python mg_auto_ingest.py --status
  python mg_auto_ingest.py --enable --by lead
  python mg_auto_ingest.py --run --dry-run
  python mg_auto_ingest.py --run
"""
import argparse
import glob
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
HOOKS = os.path.join(HERE, "mg_hooks.py")
STATE = os.path.join(SKILL, "AUTO_INGEST_STATE.json")
LOG = os.path.join(SKILL, "AUTO_INGEST_LOG.jsonl")
TMP = os.path.join(SKILL, ".auto-ingest.tmp")

SOURCES = {
    "harness": os.path.join(os.path.expanduser("~"), ".dsh", "sessions"),
    "workbuddy": os.path.join(os.path.expanduser("~"), ".workbuddy", "projects"),
    "marvis": os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "Tencent", "Marvis", "User", "oAN1i2d4j1Wb4cp4wQm6DEq83q0g", "database", "data.db"),
}
MARK = re.compile(
    r'结论[先行]*[:：]|根因[:：]|关键发现[:：]|已确认[:：]|判定[:：]|建议[:：]|必须[:：]'
    r'| conclusion[s]?\s*[:：]|root cause\s*[:：]|key finding[s]?\s*[:：]'
    r'| decision\s*[:：]|verified\s*[:：]|important\s*[:：]', re.I)


def now():
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def load_state():
    if os.path.isfile(STATE):
        return json.load(open(STATE, encoding="utf-8"))
    return {"enabled": False, "sessions": {}, "history": []}


def save_state(s):
    json.dump(s, open(STATE, "w", encoding="utf-8"), ensure_ascii=True, indent=2)


def write_log(entry):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=True) + "\n")


def cmd_enable(by):
    s = load_state()
    s["enabled"] = True
    s["enabled_by"] = by
    s["enabled_at"] = now()
    save_state(s)
    # The downstream hook must be enabled too, otherwise --run silently
    # "captures" nothing (HOOK_DISABLED) and reports false success.
    import mg_hooks  # noqa: E402
    hs = mg_hooks.load_state()
    if not hs.get("enabled"):
        mg_hooks.cmd_enable(by)
        print("DOWNSTREAM_HOOK_ENABLED by=%s" % by)
    print("AUTO_INGEST_ENABLED by=%s" % by)


def cmd_disable():
    s = load_state()
    s["enabled"] = False
    s["disabled_at"] = now()
    save_state(s)
    print("AUTO_INGEST_DISABLED")


def cmd_status():
    s = load_state()
    print("AUTO_INGEST enabled=%s by=%s sessions=%d history=%d" %
          (s.get("enabled"), s.get("enabled_by"), len(s.get("sessions", {})), len(s.get("history", []))))


def discover(settle_minutes):
    """Yield (session_id, agent, source_path, mtime) for settled session files."""
    cutoff = time.time() - settle_minutes * 60
    out = []
    for agent, root in (("harness", SOURCES["harness"]), ("workbuddy", SOURCES["workbuddy"])):
        if not os.path.isdir(root):
            continue
        pat = os.path.join(root, "**", "*.jsonl.zstd" if agent == "harness" else "*.jsonl")
        for f in glob.glob(pat, recursive=True):
            try:
                mt = os.path.getmtime(f)
                if mt > cutoff:
                    continue  # still being written
                out.append((hashlib.sha256(f.encode()).hexdigest()[:16], agent, f, mt))
            except Exception:
                pass
    return out


def extract_summary(path, agent, max_claims, with_refs=False):
    """Read a session file and return conclusion lines only (bounded)."""
    lines = []
    refs = {}
    if path.endswith(".zstd"):
        try:
            import zstandard
            with open(path, "rb") as fh:
                data = zstandard.ZstdDecompressor().stream_reader(fh).read()
            text = data.decode("utf-8", errors="replace")
        except Exception:
            return []
    else:
        text = open(path, encoding="utf-8", errors="replace").read(4_000_000)
    def consider(raw, seq=None):
        if not MARK.search(raw):
            return
        # keep the sentence around the marker, not the whole JSON line
        m = MARK.search(raw)
        seg = raw[max(0, m.start()-60):m.start()+200]
        s = re.sub(r'\\n|\s+', ' ', seg).strip()
        if len(s) < 20:
            return
        # Quality gate (2026-12-20): pending auto-captures were full of
        # separators/ANSI/JSON debris. Reject candidates that look like
        # terminal output or serialized payloads rather than prose.
        import re as _re
        if "\x1b" in s or _re.fullmatch(r'[=\-*#_~ .]+', s or "x"):
            return
        if _re.search(r'[{}]|\\"|chatcmpl|"type"\s*:|"text"\s*:|\\u[0-9a-fA-F]{4}', s):
            return
        if "\\" in s:   # escaped newlines / code debris -> not prose
            return
        # 2026-12-20: drop task/assignment/reminder traffic (instruction poisoning).
        try:
            from mg_sanitize import looks_like_instruction as _li
            if _li(s):
                return
        except Exception:
            pass
        s = s[:240]
        if s not in lines:
            lines.append(s)
            refs[s] = seq

    for ln in text.splitlines():
        raw = ln
        seq = None
        # JSONL sources (DSH v4 / workbuddy): the human text is nested in
        # data/text/payload fields; match on the decoded payload too.
        try:
            o = json.loads(ln)
            if isinstance(o, dict):
                seq = o.get("seq")
                for key in ("text", "content", "data", "payload"):
                    v = o.get(key)
                    if isinstance(v, str):
                        consider(v, seq)
                    elif v is not None:
                        consider(json.dumps(v, ensure_ascii=False), seq)
            consider(raw, seq)
        except Exception:
            consider(raw)
        if len(lines) >= max_claims:
            break
    out = lines[:max_claims]
    if with_refs:
        return [(c, refs.get(c)) for c in out]
    return out


def _event_uid(source, db_id, sid, seq, seq_sub=""):
    """Same formula as ~/.conv-db/cdb_ingest_ref.py: uid_event()."""
    import hashlib
    return hashlib.sha1(("%s|%s|%s|%s|%s" % (source, db_id, sid, seq, seq_sub)).encode("utf-8")).hexdigest()[:20]


def _evidence_map(path, agent, pairs):
    """claim -> evt:<event_uid> for harness sessions (seq is in the session line)."""
    if agent != "harness":
        return {}
    try:
        sid = None
        try:
            import zstandard
            with open(path, "rb") as fh:
                head = zstandard.ZstdDecompressor().stream_reader(fh).read(4096)
            for ln in head.decode("utf-8", "replace").splitlines():
                try:
                    o = json.loads(ln)
                except Exception:
                    continue
                if isinstance(o, dict) and o.get("id"):
                    sid = str(o["id"])
                    break
        except Exception:
            sid = None
        sid = sid or os.path.basename(os.path.dirname(path))
        out = {}
        for c, seq in pairs:
            if seq is None:
                continue
            out[c] = "evt:" + _event_uid("harness", "hns-dsh", sid, seq, "")
        return out
    except Exception:
        return {}


def _pending_contents():
    """Contents of pending auto-capture proposals (for cross-run dedupe)."""
    try:
        import sqlite3
        root = os.environ.get("MEMORY_GATE_DATA_DIR")
        db = os.path.join(root, "memory.db") if root else os.path.expanduser(r"~\.ai-memory-gate\data\memory.db")
        c = sqlite3.connect(db)
        rows = {r[0] for r in c.execute("select content from proposals where source like 'auto-capture:%' and status='pending'")}
        c.close()
        return rows
    except Exception:
        return set()


def _pending_ids():
    try:
        root = os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
        c = sqlite3.connect(os.path.join(root, "memory.db"))
        ids = [r[0] for r in c.execute("select id from proposals where status='pending' and source like 'auto-capture:%'")]
        c.close()
        return ids
    except Exception:
        return []


def _to_auto_session(ids):
    """B1: if the auto_session switch is on, move these pending proposals there."""
    try:
        import mg_auto_session as _as
        if not _as.load_state().get("enabled"):
            return None
        batch = "auto-" + datetime_now_tag()
        r = _as.write_ids(ids, batch)
        print("  AUTO_SESSION %s" % {k: r[k] for k in ("attempted", "written", "errors", "batch")})
        return r
    except Exception as exc:
        print("  AUTO_SESSION_ERR %s" % str(exc)[:160])
        return None


def datetime_now_tag():
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")


def cmd_run(settle, dry, max_sessions, max_claims):
    s = load_state()
    if not s.get("enabled"):
        print("AUTO_INGEST_DISABLED run --enable first")
        return 2
    found = discover(settle)
    fresh = [x for x in found if x[0] not in s.get("sessions", {})][:max_sessions]
    print("DISCOVERED=%d FRESH=%d settle=%dmin" % (len(found), len(fresh), settle))
    if dry:
        for sid, agent, path, mt in fresh:
            print("  DRY %s %s claims=%d" % (sid, agent, len(extract_summary(path, agent, max_claims))))
        return 0
    made = 0
    _seen_pending = _pending_contents()
    for sid, agent, path, mt in fresh:
        pairs = extract_summary(path, agent, max_claims, with_refs=True)
        claims = [c for c, _ in pairs]
        claims = [c for c in claims if c not in _seen_pending]
        if not claims:
            s["sessions"][sid] = {"status": "no_conclusions", "agent": agent, "path": path}
            continue
        # write a temporary summary file for mg_hooks -> mg_capture
        _before_ids = set(_pending_ids())
        with open(TMP, "w", encoding="utf-8") as f:
            f.write("\n".join(claims) + "\n")
        _env = dict(os.environ)
        _evmap = _evidence_map(path, agent, pairs)
        if _evmap:
            _env["MG_CAPTURE_EVIDENCE_MAP"] = json.dumps(_evmap, ensure_ascii=False)
        print("  EVIDENCE_MAP=%d env=%s" % (len(_evmap), "MG_CAPTURE_EVIDENCE_MAP" in _env))
        r = subprocess.run([sys.executable, HOOKS, "--transcript", TMP, "--agent", agent],
                           capture_output=True, text=True, encoding="utf-8", timeout=300, env=_env)
        out = (r.stdout or "").strip().splitlines()
        last = out[-1] if out else "(no output)"
        # Fail loudly: a disabled downstream hook used to look like success.
        if r.returncode != 0 or "HOOK_CAPTURED" not in last:
            s["sessions"][sid] = {"status": "hook_failed", "agent": agent, "path": path,
                                  "claims": len(claims), "hook": last[:200]}
            print("  HOOK_FAILED %s %s rc=%s out=%s" % (sid, agent, r.returncode, last[:120]))
            continue
        s["sessions"][sid] = {"status": "captured", "agent": agent, "path": path,
                              "claims": len(claims), "hook": last[:200]}
        _seen_pending.update(claims)
        made += 1
        print("  CAPTURED %s %s claims=%d" % (sid, agent, len(claims)))
        _new_ids = [i for i in _pending_ids() if i not in _before_ids]
        if _new_ids:
            _to_auto_session(_new_ids)
    try: os.remove(TMP)
    except Exception: pass
    s["history"].append({"ts": now(), "dry": False, "fresh": len(fresh), "captured": made})
    save_state(s)
    write_log(s["history"][-1])
    print("AUTO_INGEST_DONE captured=%d" % made)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--enable", action="store_true"); ap.add_argument("--by", default="operator")
    ap.add_argument("--disable", action="store_true")
    ap.add_argument("--run", action="store_true"); ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--settle-minutes", type=int, default=10)
    ap.add_argument("--max-sessions", type=int, default=3)
    ap.add_argument("--max-claims", type=int, default=5)
    ns = ap.parse_args()
    if ns.status: return cmd_status()
    if ns.enable: return cmd_enable(ns.by)
    if ns.disable: return cmd_disable()
    if ns.run: return cmd_run(ns.settle_minutes, ns.dry_run, ns.max_sessions, ns.max_claims)
    print("use --status / --enable / --disable / --run [--dry-run]")
    return 2


if __name__ == "__main__":
    sys.exit(main())
