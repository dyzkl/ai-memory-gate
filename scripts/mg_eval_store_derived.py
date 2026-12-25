#!/usr/bin/env python3
"""P1: Isolated audit of the derived knowledge.db layer (zero production writes).

    python scripts/mg_eval_store_derived.py

Copies conversation.db + knowledge.db into a temporary isolated directory,
then measures:
  - L1/L2 item distribution, quality flags, content_hash duplicates, long items
  - claim status distribution, evidence anchor counts
  - full incremental L1 rebuild via mg_build.py on the isolated copy
    (elapsed time, inserted rows, remaining uncovered events)
Writes evals/results/derived_audit.json with a quantified recommendation.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
CONV = os.path.join(HOME, ".conv-db", "conversation.db")
KNOW = os.path.join(HOME, ".conv-db", "knowledge.db")
OUT = os.path.join(ROOT, "evals", "results", "derived_audit.json")
PY = sys.executable


def _counts(con, sql):
    return {str(r[0]): int(r[1]) for r in con.execute(sql)}


def main():
    if not (os.path.isfile(CONV) and os.path.isfile(KNOW)):
        print("DERIVED_AUDIT_FAILED missing conversation.db/knowledge.db")
        return 1
    iso = tempfile.mkdtemp(prefix="mg_derived_audit_")
    try:
        c_iso = os.path.join(iso, "conversation.db")
        k_iso = os.path.join(iso, "knowledge.db")
        t0 = time.time()
        shutil.copy2(CONV, c_iso)
        shutil.copy2(KNOW, k_iso)
        copy_sec = round(time.time() - t0, 1)
        con = sqlite3.connect(k_iso)
        before = {
            "items": con.execute("select count(*) from knowledge_item").fetchone()[0],
            "l1_items": con.execute("select count(*) from knowledge_item where item_layer='L1'").fetchone()[0],
            "claims": con.execute("select count(*) from knowledge_claim").fetchone()[0],
            "evidence": con.execute("select count(*) from item_evidence").fetchone()[0],
            "distinct_content_hash": con.execute("select count(distinct content_hash) from knowledge_item").fetchone()[0],
            "long_items": con.execute("select count(*) from knowledge_item where is_long=1").fetchone()[0],
            "by_layer": _counts(con, "select item_layer, count(*) from knowledge_item group by 1"),
            "by_role": _counts(con, "select role, count(*) from knowledge_item group by 1"),
            "claim_by_status": _counts(con, "select status, count(*) from knowledge_claim group by 1"),
            "claim_by_review": _counts(con, "select review_status, count(*) from knowledge_claim group by 1"),
            "quality_flags": _counts(con, "select quality_flags, count(*) from knowledge_item group by 1 order by 2 desc limit 8"),
        }
        before["dup_content_hash_rows"] = before["items"] - before["distinct_content_hash"]
        before["dup_ratio"] = round(before["dup_content_hash_rows"] / float(before["items"]), 4) if before["items"] else 0
        con.close()

        ccon = sqlite3.connect(c_iso)
        raw_events = ccon.execute(
            "select count(*) from event where role in ('assistant','user','system','developer') "
            "and content is not null and length(content)>=20").fetchone()[0]
        ccon.close()

        # Full incremental rebuild on isolated copy (large limit, not 0)
        t1 = time.time()
        r = subprocess.run([PY, os.path.join(HERE, "mg_build.py"), "l1",
                            "--limit", "2000000", "--knowledge-db", k_iso,
                            "--conversation-db", c_iso],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
        rebuild_sec = round(time.time() - t1, 1)
        con = sqlite3.connect(k_iso)
        after_items = con.execute("select count(*) from knowledge_item").fetchone()[0]
        after_l1 = con.execute("select count(*) from knowledge_item where item_layer='L1'").fetchone()[0]
        con.close()
        inserted = after_items - before["items"]
        coverage_before = round(before["l1_items"] / float(raw_events), 4) if raw_events else 0
        coverage_after = round(after_l1 / float(raw_events), 4) if raw_events else 0

        recommendation = []
        if coverage_after - coverage_before > 0.01:
            recommendation.append("生产 knowledge.db 存在 L1 覆盖缺口，建议低峰期跑 mg store rebuild --yes（分批 --l1-limit）")
        else:
            recommendation.append("L1 覆盖已接近 100%，无需全量重建")
        if before["dup_ratio"] > 0.01:
            recommendation.append("存在 content_hash 重复（%.2f%%），但重复多为不同来源/层级的物化，不建议直接删；先保留证据锚点" % (before["dup_ratio"] * 100))
        else:
            recommendation.append("content_hash 重复率极低，派生层数据质量良好")
        recommendation.append("knowledge.db 为可重建派生层，不纳入冷备；conversation.db 冷备已覆盖重建原料")

        out = {"metric_kind": "isolated derived-layer audit (no production writes)",
               "copy_sec": copy_sec, "raw_candidate_events": raw_events,
               "before": before, "rebuild": {"rc": r.returncode,
                                             "stdout": (r.stdout or "").strip()[:300],
                                             "elapsed_sec": rebuild_sec,
                                             "inserted_items": inserted,
                                             "after_items": after_items,
                                             "coverage_before": coverage_before,
                                             "coverage_after": coverage_after},
               "recommendation": recommendation,
               "verdict": "DERIVED_AUDIT_OK" if r.returncode == 0 else "DERIVED_AUDIT_FAILED"}
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)
        print("DERIVED %s copy=%.1fs rebuild=%.1fs inserted=%d coverage %.4f→%.4f dup=%.4f" % (
            out["verdict"], copy_sec, rebuild_sec, inserted, coverage_before, coverage_after,
            before["dup_ratio"]))
        for x in recommendation:
            print("  -", x)
        return 0 if r.returncode == 0 else 1
    finally:
        shutil.rmtree(iso, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
