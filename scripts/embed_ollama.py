#!/usr/bin/env python3
"""v0.35 P4-A: stdlib adapter between MEMORY_GATE_EMBED_CMD and Ollama.

The sidecar's embedding contract is a pipe, not a library:

    stdin   {"texts": ["...", "..."]}
    stdout  {"vectors": [[0.1, ...], [0.2, ...]]}

Ollama speaks HTTP on /api/embed with {"model": ..., "input": [...]}, so the
contract could be *described* in v0.34 but never *satisfied* without something
in between. This is that something. It uses urllib only, so the zero-dependency
claim of the gate still holds: no numpy, no requests, no model weights in-tree.

Usage in mcp.json:

    "MEMORY_GATE_EMBED_CMD": "python C:/Users/<you>/.workbuddy/skills/memory-gate/scripts/embed_ollama.py"

Environment:
    MG_EMBED_MODEL   model name (default: nomic-embed-text)
    MG_OLLAMA_URL    base URL   (default: http://127.0.0.1:11434)

Failure is loud and exit-code based. The sidecar records the message and falls
back to lexical scoring, which reports itself as lexical - it never presents a
subword score as a semantic one.
"""
import json
import os
import sys
import urllib.error
import urllib.request

MODEL = (os.environ.get("MG_EMBED_MODEL", "") or "nomic-embed-text").strip()
BASE = (os.environ.get("MG_OLLAMA_URL", "") or "http://127.0.0.1:11434").strip().rstrip("/")
TIMEOUT = float(os.environ.get("MG_EMBED_HTTP_TIMEOUT", "60") or 60)


def fail(msg, code=2):
    sys.stderr.write("embed_ollama: %s\n" % msg)
    sys.exit(code)


def main():
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError as exc:
        fail("stdin is not JSON: %s" % exc)
    texts = payload.get("texts")
    if not isinstance(texts, list) or not texts:
        fail("stdin must carry a non-empty 'texts' array")
    texts = [str(t) for t in texts]

    body = json.dumps({"model": MODEL, "input": texts,
                       "keep_alive": os.environ.get("MG_EMBED_KEEP_ALIVE", "24h")},
                      ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(BASE + "/api/embed", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        if exc.code == 404:
            fail("model %r is not installed (HTTP 404). Run: ollama pull %s"
                 % (MODEL, MODEL))
        fail("HTTP %d from %s: %s" % (exc.code, BASE, detail))
    except urllib.error.URLError as exc:
        fail("cannot reach Ollama at %s: %s (is `ollama serve` running?)"
             % (BASE, exc.reason))
    except Exception as exc:
        fail("%s: %s" % (type(exc).__name__, exc))

    vecs = data.get("embeddings") or data.get("embedding") or []
    if vecs and isinstance(vecs[0], (int, float)):
        vecs = [vecs]
    if not isinstance(vecs, list) or len(vecs) != len(texts):
        fail("Ollama returned %d vectors for %d texts" % (len(vecs) if isinstance(vecs, list) else -1,
                                                          len(texts)))
    out = json.dumps({"vectors": vecs, "model": MODEL}, ensure_ascii=False)
    sys.stdout.buffer.write(out.encode("utf-8"))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
