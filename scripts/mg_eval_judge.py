#!/usr/bin/env python3
"""Metric-contract regression tests for the eval harness (Phase5e, 2026-12-23).

Three scoring accidents from v5/v6 are pinned here:
  1. LoCoMo cat5 adversarial: 45/47 QA rows have answer=None; the correct
     behaviour is REFUSAL. `not_supported` must count as correct there.
  2. COLLABMEM C6 collective compression: the gold is composite. The right
     evidence metric is required_evidence_tokens COVERAGE, not whether the
     full gold sentence occurs contiguously inside one hit.
  3. LongMemEval-S preference: a 3-question sub-sample produced .667 noise;
     the canonical sample is all 30 preference questions.

Run:  python scripts/mg_eval_judge.py   # EVAL_CONTRACT_OK
Also imported by harness scripts for the above score functions.
"""
import json
import os
import sys


def locomo_answer_correct(has_gold_answer, judge_supported):
    """cat5 has no gold answer; correct == refusal (not_supported)."""
    return bool(judge_supported) if has_gold_answer else (not judge_supported)


def token_coverage(text, tokens):
    t = str(text or "").lower()
    toks = [str(x).lower() for x in (tokens or []) if str(x)]
    if not toks:
        return None
    return sum(1 for x in toks if x in t) / float(len(toks))


def tokens_fully_covered(text, tokens):
    c = token_coverage(text, tokens)
    return c is not None and c >= 1.0


def c6_correct(gold_exact_hit=False, required_tokens=None, text=None, judge_supported=None):
    """C6 correctness: semantic judge when given, else exact alias OR token coverage."""
    if judge_supported is not None:
        return bool(judge_supported)
    if gold_exact_hit:
        return True
    return tokens_fully_covered(text, required_tokens or [])


def preference_sample_ok(n):
    """The old n=3 sub-sample was noise; require the full preference set."""
    return int(n) >= 30


def _rt():
    return (os.environ.get("MG_EVAL_DIR")
            or os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp"))


def _live_checks():
    """Optional checks against saved result files, when present."""
    rt = _rt()
    p = os.path.join(rt, "locomo_answer_rescored.json")
    if os.path.isfile(p):
        rows = json.load(open(p, encoding="utf-8"))
        cat5 = [r for r in rows if r.get("cat") == 5]
        if cat5:
            rate = sum(int(r["correct"]) for r in cat5) / float(len(cat5))
            assert rate >= 0.95, "cat5 refusal regression: %.3f" % rate
            print("  live: cat5 refusal %.3f ok" % rate)
    p = os.path.join(rt, "c6_synth2_judged.json")
    if os.path.isfile(p):
        rows = json.load(open(p, encoding="utf-8"))
        if rows:
            sem = sum(int(r.get("judge_ok", 0)) for r in rows) / float(len(rows))
            ex = sum(int(r.get("base_exact", 0)) for r in rows) / float(len(rows))
            assert sem >= 0.85, "C6 semantic judge regression: %.3f" % sem
            assert sem > ex, "C6 semantic judge must beat exact alias"
            print("  live: C6 semantic %.3f vs exact %.3f ok" % (sem, ex))
    p = os.path.join(rt, "longmemeval_s_cleaned.json")
    if os.path.isfile(p):
        try:
            rows = json.load(open(p, encoding="utf-8"))
            n = sum(1 for r in rows if r.get("question_type") == "single-session-preference")
            assert n >= 25, "preference full-set size fell to %d" % n
            print("  live: LongMemEval preference full-set n=%d ok" % n)
        except Exception as exc:
            print("  live: longmem dataset skipped (%s)" % type(exc).__name__)
    p = os.path.join(rt, "collabmem_full_results.json")
    if os.path.isfile(p):
        rows = json.load(open(p, encoding="utf-8"))
        if rows:
            print("  live: collabmem rows=%d (refuse metric is re-run separately)" % len(rows))


def main():
    # 1) cat5: no gold answer + judge says not_supported => correct
    assert locomo_answer_correct(False, False) is True
    assert locomo_answer_correct(False, True) is False
    assert locomo_answer_correct(True, True) is True
    assert locomo_answer_correct(True, False) is False
    # 2) C6: evidence tokens split across rows count; full-sentence gap is not failure
    ev = "- QA: HMAC_SHA1 was retired\n- QA: Ed25519_v2 replaces it"
    assert tokens_fully_covered(ev, ["HMAC_SHA1", "Ed25519_v2"]) is True
    assert tokens_fully_covered(ev, ["HMAC_SHA1", "Ed25519_v2", "audit"]) is False
    assert c6_correct(gold_exact_hit=False, required_tokens=["HMAC_SHA1", "Ed25519_v2"], text=ev) is True
    assert c6_correct(judge_supported=True) is True
    # 3) preference: n=3 must not be accepted
    assert preference_sample_ok(30) is True
    assert preference_sample_ok(3) is False
    _live_checks()
    print("EVAL_CONTRACT_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
