#!/usr/bin/env python3
"""B2 Evidence Graph: 'why do we believe this?' over the three stores.

    python scripts/mg_evidence_graph.py why <memory_id> [--json]
    python scripts/mg_evidence_graph.py impact <memory_id> [--json]
    python scripts/mg_evidence_graph.py stats [--json]
    python scripts/mg_evidence_graph.py anchor <memory_id> --event <event_uid>

why/impact/stats are read-only. Walks memory -> proposal -> approvals -> evidence/derived_from ->
downstream dependents. Reports honestly when links are empty (coverage stats).
anchor writes ONE explicit evidence anchor (RFC-1, 2026-12-26).
"""
import argparse
import json
import os
import re
import sqlite3
import sys

HOME = os.path.expanduser("~")
DB = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")


def _con():
    c = sqlite3.connect("file:%s?mode=ro" % DB.replace("?", "%3f"), uri=True, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def _int_ids(s):
    return [int(x) for x in re.findall(r"\d+", str(s or ""))]


def _mem(c, mid):
    return c.execute("SELECT * FROM memories WHERE id=? AND tenant='default'", (mid,)).fetchone()


def why(mid, as_json=False):
    c = _con()
    m = _mem(c, mid)
    if not m:
        print("EVIDENCE_GRAPH: memory %s not found" % mid)
        return 1
    p = c.execute("SELECT * FROM proposals WHERE id=?", (m["proposal_id"],)).fetchone()
    ap = [dict(r) for r in c.execute(
        "SELECT id,ts,approved_by,payload_version,alg,signer_kid,key_id,signature,"
        "chain_hash,retroactive,principal FROM approvals WHERE memory_id=? ORDER BY id",
        (mid,)).fetchall()]
    events = [dict(r) for r in c.execute(
        "SELECT id,ts,action,actor,reason FROM claim_events WHERE memory_id=?", (mid,)).fetchall()]
    try:
        anchors = [dict(r) for r in c.execute(
            "SELECT event_uid, conv_source, event_time, matched_len, snippet FROM evidence_anchors "
            "WHERE memory_id=?", (mid,)).fetchall()]
    except Exception:
        anchors = []
    parents = _int_ids(m["derived_from"])
    kids = [r["id"] for r in c.execute("SELECT id,derived_from FROM memories WHERE tenant='default'")
            if mid in _int_ids(r["derived_from"]) and r["id"] != mid]
    injection_count = 0
    try:
        for r in c.execute("SELECT memory_ids FROM injections ORDER BY id DESC LIMIT 500"):
            try:
                if mid in json.loads(r["memory_ids"]):
                    injection_count += 1
            except Exception:
                pass
    except Exception:
        pass
    state = "SUPERSEDED" if m["superseded_by"] or m["valid_to"] else "ACTIVE"
    out = {
        "memory_id": mid, "target": m["target"], "state": state,
        "content_preview": (m["content"] or "")[:200],
        "source": m["source"], "provenance": m["provenance"], "claim_type": m["claim_type"],
        "sensitivity": m["sensitivity"], "value_hash": (m["value_hash"] or "")[:16],
        "proposal": ({"id": p["id"], "ts": p["ts"], "proposed_by": p["proposed_by"],
                      "source": p["source"], "reason": (p["reason"] or "")[:200],
                      "decision_note": (p["decision_note"] or "")[:200]} if p else None),
        "approvals": [{"id": a["id"], "ts": a["ts"], "approved_by": a["approved_by"],
                       "signer_kid": a["signer_kid"], "signature": (a["signature"] or "")[:24],
                       "chain_hash": (a["chain_hash"] or "")[:24]} for a in ap],
        "evidence": (m["evidence"] or ""),
        "parents": parents, "children": kids,
        "claim_events": events,
        "anchors": anchors,
        "recall_injections": injection_count,
    }
    c.close()
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0
    print("EVIDENCE_GRAPH memory_id=%s target=%s state=%s" % (mid, out["target"], state))
    print("  content: %s" % out["content_preview"].replace("\n", " "))
    print("  source=%s provenance=%s claim_type=%s sensitivity=%s" % (
        out["source"], out["provenance"], out["claim_type"], out["sensitivity"]))
    if out["proposal"]:
        print("  proposed_by=%s ts=%s reason=%s" % (
            out["proposal"]["proposed_by"], out["proposal"]["ts"], out["proposal"]["reason"]))
    for a in out["approvals"]:
        print("  approved_by=%s signer_kid=%s sig=%s... chain=%s..." % (
            a["approved_by"], a["signer_kid"], a["signature"], a["chain_hash"]))
    print("  evidence=%r  parents=%s  children=%s  claim_events=%d  injections=%d" % (
        out["evidence"], parents, kids, len(events), injection_count))
    for a in anchors:
        print("  anchor event_uid=%s source=%s time=%s matched=%s | %s" % (
            a["event_uid"], a["conv_source"], a["event_time"], a["matched_len"],
            (a.get("snippet") or "")[:120]))
    if not out["evidence"] and not parents and not anchors:
        print("  NOTE: no evidence anchor and no derivation link recorded for this memory.")
    c = _con()
    for pid in parents:
        pm = _mem(c, pid)
        if pm:
            print("    parent #%s: %s | %s" % (pid, pm["target"], (pm["content"] or "")[:80]))
    c.close()
    return 0


def impact(mid, as_json=False):
    c = _con()
    seen, frontier = set(), [mid]
    while frontier:
        cur = frontier.pop()
        for r in c.execute("SELECT id,derived_from FROM memories WHERE tenant='default'"):
            if cur in _int_ids(r["derived_from"]) and r["id"] not in seen and r["id"] != mid:
                seen.add(r["id"]); frontier.append(r["id"])
    c.close()
    if as_json:
        print(json.dumps({"memory_id": mid, "downstream": sorted(seen)}, indent=1))
    else:
        print("EVIDENCE_IMPACT memory_id=%s downstream=%d %s" % (mid, len(seen), sorted(seen)[:50]))
    return 0


def stats(as_json=False):
    c = _con()
    def n(sql): return c.execute(sql).fetchone()[0]
    total = n("SELECT COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL")
    ev = n("SELECT COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL AND coalesce(evidence,'')!=''")
    der = n("SELECT COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL AND coalesce(derived_from,'')!=''")
    appr = n("SELECT COUNT(DISTINCT memory_id) FROM approvals WHERE tenant='default'")
    sk = n("SELECT COUNT(*) FROM approvals WHERE coalesce(signer_kid,'')!=''")
    ce = n("SELECT COUNT(*) FROM claim_events")
    try:
        anc = n("SELECT COUNT(DISTINCT memory_id) FROM evidence_anchors")
    except Exception:
        anc = 0
    prov = {r[0]: r[1] for r in c.execute("SELECT provenance, COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL GROUP BY 1")}
    out = {"live_memories": total, "with_approval": appr, "approvals_with_signer_kid": sk,
           "evidence_nonempty": ev, "derived_from_nonempty": der, "claim_events": ce,
           "anchored_memories": anc,
           "provenance": prov,
           "coverage": {"approval": round(appr / float(total), 3), "evidence": round(ev / float(total), 3),
                        "anchors": round(anc / float(total), 3),
                        "derivation": round(der / float(total), 3)}}
    c.close()
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=1)); return 0
    print("EVIDENCE_GRAPH_STATS live=%d approval=%d(%.1f%%) anchors=%d(%.1f%%) evidence_field=%d(%.1f%%) derived=%d(%.1f%%) claim_events=%d" % (
        total, appr, 100.0 * appr / total, anc, 100.0 * anc / total, ev, 100.0 * ev / total, der, 100.0 * der / total, ce))
    print("  provenance=%s" % prov)
    return 0


def anchor(mid, event):
    """RFC-1: attach an explicit conversation event_uid to a live memory."""
    c = _con()
    m = c.execute("SELECT id FROM memories WHERE id=? AND tenant='default' "
                  "AND deleted_at IS NULL AND erased_at IS NULL", (mid,)).fetchone()
    c.close()
    if not m:
        print("EVIDENCE_GRAPH: live memory %s not found" % mid)
        return 1
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import mg_evidence_anchor as EA
    try:
        a = EA.anchor_event(mid, event)
    except LookupError as e:
        print("E_EVIDENCE_REF_NOT_FOUND: %s" % e)
        return 1
    print("EVIDENCE_ANCHOR_OK memory_id=%s event_uid=%s quality_rank=%s matched_len=%s" % (
        mid, a["event_uid"], a.get("quality_rank"), a.get("matched_len")))
    return 0


def gate(min_cov=0.70):
    """RFC-1 coverage ratchet: exit non-zero when anchors/live falls below floor."""
    c = _con()
    total = c.execute("SELECT COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL").fetchone()[0]
    anc = c.execute("SELECT COUNT(DISTINCT memory_id) FROM evidence_anchors").fetchone()[0]
    c.close()
    cov = (anc / float(total)) if total else 0.0
    ok = cov >= float(min_cov)
    print("EVIDENCE_COVERAGE_%s live=%d anchors=%d coverage=%.1f%% floor=%.0f%%" % (
        "OK" if ok else "BELOW_FLOOR", total, anc, 100.0 * cov, 100.0 * float(min_cov)))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("why"); w.add_argument("memory_id", type=int); w.add_argument("--json", action="store_true")
    i = sub.add_parser("impact"); i.add_argument("memory_id", type=int); i.add_argument("--json", action="store_true")
    s = sub.add_parser("stats"); s.add_argument("--json", action="store_true")
    an = sub.add_parser("anchor"); an.add_argument("memory_id", type=int); an.add_argument("--event", required=True)
    g = sub.add_parser("gate"); g.add_argument("--min", type=float, default=0.70, dest="min_cov")
    ns = ap.parse_args()
    if ns.cmd == "why": return why(ns.memory_id, ns.json)
    if ns.cmd == "impact": return impact(ns.memory_id, ns.json)
    if ns.cmd == "anchor": return anchor(ns.memory_id, ns.event)
    if ns.cmd == "gate": return gate(ns.min_cov)
    return stats(ns.json)


if __name__ == "__main__":
    sys.exit(main())
