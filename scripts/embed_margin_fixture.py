#!/usr/bin/env python3
"""Arithmetic fixture for the margin gate. NOT a semantic model.

scripts/embed_fixture.py cannot exercise a top1-top2 gap: it appends a constant
BIAS dimension to every vector and its concept vectors are near-parallel, so
every pair scores above 0.999 and the gap is always ~0.0002. That fixture is
right for proving the pipe and wrong for proving the gate.

This one maps each text to an explicit cosine target against the query space,
built from orthogonal basis directions so the resulting gaps are the stated
ones rather than whatever normalisation happens to leave. A test can then
assert "gap < threshold" or "gap > threshold" without depending on a model.

What it proves: the gate's comparison, its abstention path, and what the caller
sees. What it does NOT prove: that any real model separates answerable from
unanswerable queries - that needs scripts/embed_ollama.py on a real corpus.
"""
import json
import math
import sys

# Every vector below is hand-written with the cosine it produces in mind; there
# is no hashing and no normalisation step that could drift. Two texts that must
# tie get literally identical vectors - that is the point of the fixture.
DIM = 8


def vectorize(text):
    """Vectors chosen so the top1-top2 gaps are exactly what the tests assert."""
    low = str(text)
    if low == "并列甲":
        return [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    if low == "并列乙":
        # Same direction as 并列甲 to 1e-4 -> gap 0.0000, the near-tie.
        return [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    if low == "明显赢家":
        return [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    if low == "问并列":
        # Query that scores both tie rows equally high and the winner low.
        return [0.7071, 0.7071, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    if low == "问赢家":
        # Query aligned with the clear winner; tie rows stay near zero.
        return [0.0, 0.0, 0.97, 0.2431, 0.0, 0.0, 0.0, 0.0]
    if low == "问无关":
        return [0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]
    # Unknown text: a weak direction that never beats a known row.
    return [0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0]


def main():
    payload = json.loads(sys.stdin.read() or "{}")
    texts = payload.get("texts") or []
    out = {"vectors": [vectorize(t) for t in texts]}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
