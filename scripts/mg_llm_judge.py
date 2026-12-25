#!/usr/bin/env python3
"""LLM judge for claim candidates (2026-12-21, v1).

  python mg_llm_judge.py --labels FILE --limit 12
  python mg_llm_judge.py --uids L2X-... L2X-...

A second gate after the rule gate: ask the local qwen3-8b-16k whether a
candidate statement is a reusable fact (keep) or a fragment/chat (drop).
Reports agreement with labels if provided.
"""
import argparse
import json
import os
import sqlite3
import sys
import urllib.request

KNOW = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")
OLLAMA = os.environ.get("MG_OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = "qwen3-8b-16k"

PROMPT = """你是严格的长期记忆质检员。判断下面这条「候选陈述」是否值得进入共享长期记忆（可复用的事实/结论）。
drop：对话过程片段、问候、工具调用/XML、状态汇报、含糊无信息、明显臆测或错误。
只输出 JSON: {{"verdict":"keep"|"drop","score":0.0,"reason":"<=40字"}}
候选陈述:
{statement}
"""


def judge(statement, timeout=240):
    body = json.dumps({"model": MODEL, "prompt": PROMPT.format(statement=statement), "stream": False,
                       "format": "json", "think": False,
                       "options": {"temperature": 0.0, "num_predict": 120}}).encode("utf-8")
    req = urllib.request.Request(OLLAMA + "/api/generate", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode("utf-8"))
    txt = d.get("response", "")
    try:
        j = json.loads(txt)
    except Exception:
        return {"verdict": "?", "score": None, "reason": txt[:80]}
    return j


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--uids", nargs="*")
    ap.add_argument("--out", default="")
    ns = ap.parse_args()
    k = sqlite3.connect(KNOW)
    if ns.uids:
        q = "select claim_uid, statement from knowledge_claim where claim_uid in (%s)" % ",".join("?" * len(ns.uids))
        rows = k.execute(q, ns.uids).fetchall()
    elif ns.labels:
        labels = json.load(open(ns.labels, encoding="utf-8"))
        ids = list(labels)
        # keep all labelled keep first, then some drop
        keep = [i for i in ids if labels[i] == "keep"]; drop = [i for i in ids if labels[i] == "drop"]
        ids = keep + drop[:max(0, ns.limit - len(keep))] if ns.limit else ids
        rows = []
        for i in ids:
            r = k.execute("select claim_uid, statement from knowledge_claim where claim_uid=?", (i,)).fetchone()
            if r: rows.append(r)
    else:
        rows = k.execute("select claim_uid, statement from knowledge_claim where status='pending_review' limit 10").fetchall()

    agree = 0; n = 0
    for uid, st in rows:
        try:
            j = judge(st)
        except Exception as e:
            j = {"verdict": "?", "reason": str(e)[:100]}
        print(uid, "->", j.get("verdict"), "|", st[:60], "|", str(j.get("reason"))[:60])
        n += 1
    print("judged", n)


if __name__ == "__main__":
    main()
