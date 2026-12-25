#!/usr/bin/env python3
"""Protocol fixture for MEMORY_GATE_EMBED_CMD. NOT a semantic model.

This exists so the embedding *pipe* can be tested without downloading anything
and without pretending a hash is an embedding. It maps text onto a small,
hand-written concept table and returns a bag-of-concepts vector.

What it proves: the sidecar's semantic path is reachable by a command, its
candidate set does not depend on character overlap, vectors of equal width are
consumed correctly, and a broken command is reported rather than papered over.

What it does NOT prove: semantic quality. A hand-written table is a vocabulary,
not a model - the same criticism this project levels at alias tables. Real
quality needs a real model via scripts/embed_ollama.py.
"""
import json
import sys

CONCEPTS = [
    ["省钱", "成本", "费用", "开销", "压缩", "便宜", "抠", "省"],
    ["模型", "llm", "大模型", "倍率"],
    ["技能", "skill"],
    ["冲突", "裁决", "矛盾", "拉扯"],
    ["检索", "召回", "搜索", "查询"],
]
BIAS = 0.15


def vectorize(text):
    low = str(text).lower()
    vec = []
    for words in CONCEPTS:
        hits = sum(1 for w in words if w in low)
        vec.append(1.0 + 0.2 * (hits - 1) if hits else 0.0)
    vec.append(BIAS)
    return vec


def main():
    payload = json.loads(sys.stdin.read() or "{}")
    texts = payload.get("texts") or []
    out = {"vectors": [vectorize(t) for t in texts]}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
