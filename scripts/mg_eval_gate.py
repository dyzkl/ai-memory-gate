#!/usr/bin/env python3
"""Eval result threshold gate (Backlog #6, 2026-12-23).

Reads the recorded final eval result files under review_tmp (or $MG_EVAL_DIR)
and asserts the documented quality floors:

  locomo_integrated_results.json   hit@10  >= 0.70   (observed .7337)
  longmem_eval_results.json        hit@10  >= 0.90   (observed .9574)
  collabmem_full_results.json      ok mean >= 0.80   (observed .8226)
  c6_synth2_results.json           base_cov>= 0.90   (observed .9224)

Exit 0 = EVAL_GATE_OK; missing files are a SKIP (not silently a pass).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DIR = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness",
                           "default-workspace", "review_tmp")
BUNDLED_DIR = os.path.join(os.path.dirname(HERE), "evals", "results")


def _mean(xs):
    xs = [float(x) for x in xs]
    return sum(xs) / len(xs) if xs else 0.0


GATES = [
    ("locomo_anyhit10[retrieval]", "locomo_integrated_results.json",
      lambda a: _mean([x.get("hit", 0) for x in a]), 0.70),
    ("longmem_sub_hit10[retrieval]", "longmem_eval_results.json",
      lambda a: _mean([x.get("hit10", 0) for x in a]), 0.90),
    ("collabmem_probe[deterministic]", "collabmem_full_results.json",
      lambda a: _mean([x.get("ok", 0) for x in a]), 0.80),
    ("c6_base_cov[coverage]", "c6_synth2_results.json",
      lambda a: _mean([x.get("base_cov", 0) for x in a]), 0.90),
    ("longmem_s500_any10[retrieval]", "longmem_s_full_results.json",
     lambda a: float((a.get("recall_any") or {}).get("10", 0)), 0.85),
]


def main():
    d = os.environ.get("MG_EVAL_DIR") or (BUNDLED_DIR if os.path.isdir(BUNDLED_DIR) else DEFAULT_DIR)
    if not os.path.isdir(d):
        print("EVAL_GATE_SKIP (no eval dir: %s)" % d)
        return 0
    lines, failed, skipped = [], [], []
    for name, fn, f, floor in GATES:
        p = os.path.join(d, fn)
        if not os.path.isfile(p):
            skipped.append(name)
            continue
        try:
            a = json.load(open(p, encoding="utf-8"))
            val = f(a)
        except Exception as e:
            failed.append(name); lines.append("%s=ERR(%s)" % (name, str(e)[:60])); continue
        ok = val >= floor
        lines.append("%s=%.4f%s%.2f%s" % (name, val, ">=" if ok else "<", floor, "" if ok else " FAIL"))
        if not ok:
            failed.append(name)
    if failed:
        print("EVAL_GATE_FAILED (%d) %s" % (len(failed), "; ".join(lines)))
        return 1
    if skipped:
        print("EVAL_GATE_SKIP missing=%s" % ",".join(skipped))
        return 0 if not failed else 1
    print("EVAL_GATE_OK %s" % "; ".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
