#!/usr/bin/env python3
"""Quality gate for knowledge-claim candidates (v1, 2026-12-21).

  python mg_quality_gate.py              # evaluate gate vs labels (no writes)
  python mg_quality_gate.py --apply      # mark DROP candidates as rejected_by_gate
  python mg_quality_gate.py --labels FILE

Rule-based gate for pending claims (L2_EXTRACTED / L2_CANDIDATE_KOLLAB):
reject XML/tool markup, assistant chatter, greetings, status fragments, short text.
No LLM call here (cheap, deterministic, auditable).
Labels: review_tmp/quality_gate_labels.json ({claim_uid: keep|drop}) - a small
hand-labeled set (keep = reusable claim; drop = fragment/chat).
"""
import argparse
import json
import os
import re
import sqlite3

KNOW = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")
LABELS = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "quality_gate_labels.json")
OUT = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "quality_gate_results.jsonl")

JUNK_PREFIX = ("<", "hello!", "hi!", "i received", "the environment", "the work queue", "the message",
               "the reviewer", "the task", "the proposals", "the edit", "the code in", "the `hub_msg`",
               "to proceed", "the agent ", "the current context", "the coder has", "the provided tool",
               "status:", "vault tools unavailable", "the environment event", "the memory gate system has returned",
               "i'll", "i'm", "let me", "would you", "you can", "feel free",
               "the file", "the search results")
CHAT_MARK = ("i'll ", "i'm ", "would you", "let me ", "you can ", "feel free", "let's ")


def decide(st):
    s = (st or "").strip()
    low = s.lower()
    if len(s) < 20:
        return False, "too_short"
    if s.startswith("<"):
        return False, "xml_or_tool_markup"
    for p in JUNK_PREFIX:
        if low.startswith(p):
            return False, "junk_prefix:" + p
    for m in CHAT_MARK:
        if m in low:
            return False, "chat_patterm:" + m.strip()
    if "<hub_msg" in low or "<crystal_" in low or "</" in low:
        return False, "markup_inside"
    if s.endswith("?") or s.endswith("？"):
        return False, "question"
    return True, "ok"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default=LABELS)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--llm", action="store_true", help="second gate: LLM judge (qwen3-8b-16k) for rule-passers")
    ap.add_argument("--include-rejected", action="store_true", help="also evaluate labelled non-pending rows (testing)")
    ap.add_argument("--limit", type=int, default=0)
    ns = ap.parse_args()

    k = sqlite3.connect(KNOW)
    labels = {}
    if os.path.isfile(ns.labels):
        labels = json.load(open(ns.labels, encoding="utf-8"))
    if ns.include_rejected and labels:
        q = "select claim_uid, claim_type, statement from knowledge_claim where claim_uid in (%s) order by claim_type, claim_uid" % ",".join("?" * len(labels))
        rows = k.execute(q, list(labels)).fetchall()
    else:
        rows = k.execute("select claim_uid, claim_type, statement from knowledge_claim "
                         "where status='pending_review' order by claim_type, claim_uid").fetchall()
    if ns.limit:
        rows = rows[:ns.limit]

    res = []
    _judge = None
    for uid, ct, st in rows:
        keep, reason = decide(st)
        if keep and ns.llm:
            try:
                if _judge is None:
                    import mg_llm_judge as _j
                    _judge = _j.judge
                j = _judge(st)
                if str(j.get("verdict")) != "keep":
                    keep = False
                    reason = "llm:" + str(j.get("reason"))[:40]
                else:
                    reason = "ok+llm"
            except Exception as e:
                reason = "llm_error:" + str(e)[:40]
        lab = labels.get(uid)
        res.append({"claim_uid": uid, "claim_type": ct, "keep": keep, "reason": reason, "label": lab,
                    "statement": (st or "")[:200]})

    if labels:
        tp = sum(1 for r in res if r["keep"] and r["label"] == "keep")
        fp = sum(1 for r in res if r["keep"] and r["label"] == "drop")
        fn = sum(1 for r in res if not r["keep"] and r["label"] == "keep")
        tn = sum(1 for r in res if not r["keep"] and r["label"] == "drop")
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        print("labels n=%d | gate keep=%d | TP=%d FP=%d FN=%d TN=%d | precision=%.3f recall=%.3f" % (
            len(labels), sum(1 for r in res if r["keep"]), tp, fp, fn, tn, prec, rec))
    print("pending=%d  keep=%d drop=%d" % (len(res), sum(1 for r in res if r["keep"]), sum(1 for r in res if not r["keep"])))
    for r in res:
        if r["keep"]:
            print("  KEEP", r["claim_uid"], r["claim_type"], "|", r["statement"][:90])
        elif labels and r["label"] == "keep":
            print("  MISS", r["claim_uid"], r["reason"], "|", r["statement"][:90])
    with open(OUT, "w", encoding="utf-8") as f:
        for r in res:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("wrote", OUT)

    if ns.apply:
        drop = [r["claim_uid"] for r in res if not r["keep"]]
        for uid in drop:
            k.execute("update knowledge_claim set status='rejected_by_gate' where claim_uid=? and status='pending_review'", (uid,))
        # also mark review_status
        for uid in drop:
            k.execute("update knowledge_claim set review_status='needs_review' where claim_uid=?", (uid,))
        k.commit()
        print("applied: rejected_by_gate =", len(drop))


if __name__ == "__main__":
    main()
