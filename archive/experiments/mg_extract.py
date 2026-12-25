#!/usr/bin/env python3
"""LLM structured extraction for kollab L1 items (v1, 2026-12-21).

  python mg_extract.py --limit 5 [--dry-run] [--model qwen3-8b-16k]

Turns kollab assistant L1 items into *candidate claims* (claim_type L2_EXTRACTED,
status pending_review, review_status needs_review, taint untrusted) using the local
Ollama model with a strict JSON schema. Nothing is approved and nothing is written
to memory.db — the approval gate (memory.propose/approve) is untouched.

- skips junk prefixes / short / already-derived items
- validates statement length + evidence_quote must be a substring of the source
- canonical-hash + bigram-Jaccard dedupe against existing claim statements
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import urllib.request

KNOW = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")
OLLAMA = os.environ.get("MG_OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = "qwen3-8b-16k"
JUNK = ("<hub_msg", "<thinking", "[tool_use", "The error", "the error", "The message has been successfully",
        "The task has been", "The function", "The system detected", "To assist", "To resolve", "It seems",
        "I don't have access", "the error indicates", "The error indicates", "status: vault search failed",
        "status: checking available memory tools", "<read>", "<crystal_search", "Hello!", "I received a numerical")

PROMPT = """你是记忆抽取器。从下面的对话片段中抽取最多 3 条可复用的事实/结论/做法（中文短句，20-120 字）。
必须能从原文直接得到，不要臆测，不要编造数字。
返回严格 JSON：{{"facts":[{{"statement":"...", "kind":"fact|decision|procedure|preference", "confidence":0.0, "evidence_quote":"原文中的证据（<=60字）"}}]}}
如果没有可抽取的内容，返回 {{"facts":[]}}。
不要输出 JSON 以外的内容。

对话片段：
{content}
"""


def _norm(s):
    return re.sub(r"[\s，。、；：,.!?;:\"'()（）\[\]【】]+", "", (s or "")).lower()


def _grams(s):
    s = _norm(s)
    return {s[i:i + 2] for i in range(len(s) - 1)} if len(s) > 1 else set()


def _jacc(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def chat_ollama(content, model, timeout=240):
    payload = json.dumps({"model": model, "prompt": PROMPT.format(content=content), "stream": False,
                          "format": "json", "options": {"temperature": 0.2, "num_predict": 700}}).encode("utf-8")
    req = urllib.request.Request(OLLAMA + "/api/generate", data=payload,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode("utf-8"))
    return d.get("response", "")


def parse_facts(text):
    try:
        d = json.loads(text)
    except Exception:
        m = re.search(r"\{.*\}", text or "", re.S)
        if not m:
            return []
        try:
            d = json.loads(m.group(0))
        except Exception:
            return []
    f = d.get("facts") if isinstance(d, dict) else None
    return f if isinstance(f, list) else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=5)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--knowledge-db", default=KNOW)
    ns = ap.parse_args()

    k = sqlite3.connect(ns.knowledge_db)
    k.row_factory = sqlite3.Row
    rows = k.execute(
        "select item_uid, content from knowledge_item where source='kollab' and item_layer='L1' and role='assistant' "
        "and length(content) between 80 and 1200 and item_uid not in "
        "(select derived_from from knowledge_claim where derived_from is not null) order by length(content) desc").fetchall()
    picked = []
    for r in rows:
        c = (r["content"] or "").strip()
        if c.startswith(JUNK):
            continue
        picked.append((r["item_uid"], c))
        if len(picked) >= ns.limit:
            break

    existing = [r[0] for r in k.execute("select statement from knowledge_claim where statement is not null")]
    ex_canon = {_norm(s) for s in existing}
    ex_grams = [_grams(s) for s in existing]

    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    stats = {"items": 0, "facts": 0, "inserted": 0, "dup": 0, "invalid": 0, "errors": 0}
    for uid, content in picked:
        stats["items"] += 1
        t = time.time()
        try:
            raw = chat_ollama(content, ns.model)
            facts = parse_facts(raw)
        except Exception as exc:
            stats["errors"] += 1
            print("ERR", uid, str(exc)[:120]); continue
        print("ITEM", uid, "facts", len(facts), "%.0fs" % (time.time() - t), flush=True)
        for f in facts:
            st = str(f.get("statement") or "").strip()
            ev = str(f.get("evidence_quote") or "").strip()
            if not (12 <= len(st) <= 240) or not ev or ev not in content:
                stats["invalid"] += 1
                continue
            stats["facts"] += 1
            canon = _norm(st)
            if canon in ex_canon or any(_jacc(_grams(st), g) >= 0.85 for g in ex_grams):
                stats["dup"] += 1
                continue
            cid = "L2X-" + hashlib.sha256(("llm-extract:" + uid + ":" + canon).encode()).hexdigest()[:16]
            if k.execute("select 1 from knowledge_claim where claim_uid=?", (cid,)).fetchone():
                stats["dup"] += 1; continue
            print("   +", cid, "|", st[:90], flush=True)
            if not ns.dry_run:
                k.execute("insert into knowledge_claim(claim_uid,claim_type,statement,confidence,derived_from,status,"
                          "created_at,review_status,project,provenance,taint) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                          (cid, "L2_EXTRACTED", st, "derived", uid, "pending_review", now, "needs_review",
                           "", "llm:" + ns.model, "untrusted"))
                k.execute("insert into claim_support(claim_uid,item_uid,relation) values(?,?,?)",
                          (cid, uid, "derived_from"))
                ex_canon.add(canon); ex_grams.append(_grams(st))
                stats["inserted"] += 1
    if not ns.dry_run:
        k.commit()
    print("EXTRACT", json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main()
