#!/usr/bin/env python3
"""Regression for mg_cli false-green traps (session default, CN knowledge search)."""
import sys, os
HERE=os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0,HERE)
import mg_cli
fails=0
def chk(label,cond):
    global fails
    print(("PASS " if cond else "FAIL ")+label)
    if not cond: fails+=1

# conversation.search: default (no session) must return hits
o=mg_cli.call("conversation.search",{"query":"Ollama","limit":3})
chk("conversation default no-session returns hits", (o.get("count") or 0)>=1)
# explicit wrong label may return 0, but that is an explicit choice, not a default
o2=mg_cli.call("conversation.search",{"query":"Ollama","session":"marvis","limit":3})
chk("conversation explicit wrong session returns 0 (documented)", (o2.get("count") or 0)==0)

# knowledge.search: Chinese must find via fallback; nonsense must stay 0
for q in ("记忆","阈值","审批"):
    r=mg_cli.call("knowledge.search",{"query":q,"mode":"search","limit":3})
    chk("knowledge CN '%s' hits via fallback"%q, (r.get("count") or 0)>=1 and r.get("search_mode")=="like_fallback")
# 2026-12-20: the old fixed sentinel "不存在的xyz" got ingested into the
# knowledge corpus from our own conversation logs, so it is no longer nonsense.
# Use a random sentinel that cannot be in the corpus.
import uuid
_sentinel="zzz_no_such_"+uuid.uuid4().hex
r=mg_cli.call("knowledge.search",{"query":_sentinel,"mode":"search","limit":3})
chk("knowledge nonsense returns 0 (reverse validation, random sentinel)", (r.get("count") or 0)==0)
r=mg_cli.call("knowledge.search",{"query":"memory.db","mode":"search","limit":3})
chk("knowledge English still uses fts5", (r.get("count") or 0)>=1 and r.get("search_mode")=="fts5")

print("RESULT: %s"%("%d failed"%fails if fails else "all passed"))
sys.exit(1 if fails else 0)
