"""Opt-in LLM assist for memory.search (llm_expand rerank / llm_synthesize).

Part of the Phase5 modular split of memory_gate_server.py.
Functions receive the shared state via _bind_module_globals(ns).
"""
import hashlib
import json
import os
import re
import time
import urllib.request


def _bind_module_globals(ns):
    """Receive the shared memory_gate_server namespace (state + helpers)."""
    g = globals()
    for k, v in ns.items():
        if k not in g:
            g[k] = v


def _llm_expand_rerank(query, rows):
    """Opt-in LLM judge: pick which fetched candidates answer a multi-hop query.

    Never a gate: a timeout, malformed JSON or unavailable model returns [] and
    the caller keeps the original ranking. Only called when llm_expand is on.
    """
    if not rows:
        return []
    try:
        cands = "\n".join("[%s] %s" % (r["id"], (r.get("content") or "")[:120])
                          for r in rows[:40])
        body = json.dumps({
            "model": (os.environ.get("MG_LLM_EXPAND_MODEL") or "qwen3-8b-16k").strip(),
            "prompt": _LLM_EXPAND_PROMPT.format(q=query, cands=cands),
            "stream": False, "format": "json", "think": False,
            "options": {"temperature": 0.0, "num_predict": 100}}).encode("utf-8")
        url = (os.environ.get("MG_OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
        req = urllib.request.Request(url + "/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(
                req, timeout=float(os.environ.get("MG_LLM_EXPAND_TIMEOUT", "120"))) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
        ids = json.loads(d.get("response", "")).get("ids", [])
        return [int(x) for x in ids if str(x).isdigit()]
    except Exception:
        return []


def _llm_synthesize_answer(query, rows):
    """Opt-in collective compression: synthesize one answer from the top rows.

    A timeout or unavailable model returns None; the hits are unchanged.
    """
    if not rows:
        return None
    try:
        cands = "\n".join("- " + str(r.get("content") or "")[:250] for r in rows[:10])
        body = json.dumps({
            "model": (os.environ.get("MG_LLM_SYNTH_MODEL") or "qwen3-8b-16k").strip(),
            "prompt": _LLM_SYNTH_PROMPT.format(q=query, cands=cands),
            "stream": False, "think": False,
            "options": {"temperature": 0.0, "num_predict": 80}}).encode("utf-8")
        url = (os.environ.get("MG_OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
        req = urllib.request.Request(url + "/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(
                req, timeout=float(os.environ.get("MG_LLM_SYNTH_TIMEOUT", "120"))) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
        txt = str(d.get("response", "")).strip()
        return txt or None
    except Exception:
        return None


_LLM_EXPAND_PROMPT = """You are finding diary entries relevant to a question. The entries are short chat messages between Caroline and Melanie about their life, family, health, education, career, hobbies and LGBTQ community. The question may use ABSTRACT words while the entries describe CONCRETE events, so match by theme and meaning, not just shared keywords.
Question: {q}
Entries:
{cands}
Return the IDs (numbers) of up to 8 entries most relevant to answering the question. Output ONLY JSON: {{"ids":[123,456]}}
"""


_LLM_SYNTH_PROMPT = """Use ONLY the diary entries below to answer the question. The answer may require combining several entries (for example an old value, its replacement, and the reason). Give one short, direct answer sentence.
Question: {q}
Entries:
{cands}
Answer:"""

