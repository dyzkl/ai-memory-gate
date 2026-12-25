#!/usr/bin/env python3
"""三库 build helpers (2026-12-20): conversation.db -> knowledge.db (L1/L2/L3).

These were ad-hoc scripts in review_tmp; this packages the three build steps
so a fresh install can populate the knowledge store:

  python mg_build.py l1 [--limit N]   # conversation.event -> knowledge_item (L1)
  python mg_build.py l2 [--limit N]   # L1 conclusion lines -> knowledge_claim candidates
  python mg_build.py l3               # accepted claims -> item_tag topics
  python mg_build.py stats

L2 here creates *candidates*: status=pending_review, review_status=needs_review,
claim_type=L2_CANDIDATE (never auto-accepted).  Deterministic rules, no LLM.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sqlite3
import sys

CONV = os.path.join(os.path.expanduser("~"), ".conv-db", "conversation.db")
KNOW = os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")

MARK = re.compile(r'(结论[先行]*[:：]|根因[:：]|关键发现[:：]|必须[:：]|已确认[:：]|评估结论先行[:：]|重大进展[:：]|判定[:：])')
BAD = ("他睁着眼", "一　他还", "千问.docx", "蓝图.docx")
BAD_FLAG = ("amount_like", "masked_secret", "suspect_path", "dup")
TOPICS = {
    "memory-gate": ["memory-gate", "审批", "擦除", "审计链", "提案", "召回", "注入", "taint", "证据", "签名", "链", "gate", "claim"],
    "investment": ["净值", "收益", "夏普", "回撤", "持仓", "仓位", "止损", "ADX", "ATR", "熔断", "成交额", "买入", "卖出", "信号"],
    "skill-governance": ["技能", "SKILL", "白名单", "路由", "skill-butler", "解锁", "采纳", "novel-12step"],
    "ollama-retrieval": ["Ollama", "bge-m3", "向量", "embedding", "语义", "检索", "margin", "min_cos", "cosine", "hybrid"],
    "model-ops": ["模型", "费率", "倍率", "hy4flash", "qwen", "ep60", "epoch", "训练", "推理", "延迟", "命中率"],
    "blueprint": ["蓝图", "架构", "三层", "双核", "QClaw", "自进化", "护栏"],
}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def build_l1(know, conv, limit, source=None):
    k = sqlite3.connect(know); k.row_factory = sqlite3.Row
    k.execute("attach database ? as conv", (conv,))
    n = 0
    sql = ("SELECT e.event_uid, e.source, e.db_id, e.session_uid, e.role, e.content, e.event_time, "
           "  COALESCE(s.project,'') AS project "
           "FROM conv.event e LEFT JOIN conv.session s ON s.session_uid=e.session_uid "
           "WHERE e.role IN ('assistant','user','system','developer') AND e.content IS NOT NULL "
           "  AND length(e.content) >= 20 "
           "AND e.event_uid NOT IN (SELECT event_uid FROM main.knowledge_item WHERE event_uid IS NOT NULL) ")
    params = []
    if source:
        sql += "AND e.source = ? "
        params.append(source)
    sql += "ORDER BY e.event_id LIMIT ?"
    params.append(limit)
    rows = k.execute(sql, params).fetchall()
    for r in rows:
        content = r["content"] or ""
        uid = hashlib.sha1(("L1|" + r["event_uid"]).encode("utf-8")).hexdigest()[:20]
        k.execute("INSERT OR IGNORE INTO knowledge_item(item_uid,item_layer,source,db_id,session_uid,event_uid,"
                  "role,content,content_len,content_hash,event_time,is_long,quality_flags,ingested_at,project) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (uid, "L1", r["source"], r["db_id"], r["session_uid"], r["event_uid"], r["role"],
                   content, len(content), hashlib.sha1(content.encode("utf-8", "replace")).hexdigest(),
                   r["event_time"], 1 if len(content) > 1200 else 0, "[]", now(), r["project"] or None))
        n += 1
    k.commit()
    print("BUILD_L1 inserted=%d (candidate events scanned=%d)" % (n, len(rows)))
    k.close()
    return n


def build_l2(know, limit):
    k = sqlite3.connect(know); k.row_factory = sqlite3.Row
    n = 0
    rows = k.execute(
        "SELECT item_uid, content, quality_flags FROM knowledge_item WHERE item_layer='L1' AND role='assistant' "
        "AND length(content) BETWEEN 80 AND 900 "
        "AND item_uid NOT IN (SELECT derived_from FROM knowledge_claim WHERE derived_from IS NOT NULL) "
        "ORDER BY length(content) DESC LIMIT ?", (limit,)).fetchall()
    for r in rows:
        content = (r["content"] or "").strip()
        if any(b in content for b in BAD):
            continue
        try:
            if any(f in (r["quality_flags"] or "") for f in BAD_FLAG):
                continue
        except Exception:
            pass
        m = MARK.search(content)
        if not m:
            continue
        stmt = re.sub(r"\s+", " ", content[m.start():].split("\n")[0]).strip()[:240]
        if len(stmt) < 20:
            continue
        uid = "L2C-" + hashlib.sha256(("cand:" + r["item_uid"]).encode()).hexdigest()[:16]
        if k.execute("select 1 from knowledge_claim where claim_uid=?", (uid,)).fetchone():
            continue
        k.execute("insert into knowledge_claim(claim_uid,claim_type,statement,confidence,derived_from,status,"
                  "created_at,review_status,provenance,taint) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (uid, "L2_CANDIDATE", stmt, "derived", r["item_uid"], "pending_review", now(),
                   "needs_review", "derived", "untrusted"))
        k.execute("insert into claim_support(claim_uid,item_uid,relation) values(?,?,?)",
                  (uid, r["item_uid"], "derived_from"))
        n += 1
        if n >= limit:
            break
    k.commit()
    print("BUILD_L2 new_candidates=%d" % n)
    k.close()
    return n


_KOLLAB_JUNK = ("<hub_msg", "<thinking", "[tool_use", "The error", "the error", "The message has been successfully",
                "The task has been", "The function", "The system detected", "To assist", "To resolve", "It seems",
                "I don't have access", "the error indicates", "The error indicates", "status: vault search failed",
                "status: checking available memory tools")


def _claim_norm(s):
    return re.sub(r"[\s，。、；：,.!?;:\"'()（）\[\]【】\-]+", "", (s or "")).lower()


def _claim_grams(s):
    s = _claim_norm(s)
    return {s[i:i + 2] for i in range(len(s) - 1)} if len(s) > 1 else set()


def _claim_jacc(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def build_l2_kollab_relaxed(know, limit):
    """Relaxed Kollab candidate rule (2026-12-20): no conclusion-marker requirement.

    source='kollab', role='assistant', 80..1200 chars, minus obvious junk prefixes.
    claim_type=L2_CANDIDATE_KOLLAB, status pending_review, review_status needs_review.

    2026-12-21: dedupe before insert - canonical hash + bigram Jaccard >= .85 against
    every existing claim statement (same rule as mg_extract). Duplicate candidates
    are skipped (dup_skipped) instead of inserted.
    """
    k = sqlite3.connect(know); k.row_factory = sqlite3.Row
    n = dup = 0
    existing = [x[0] for x in k.execute("select statement from knowledge_claim where statement is not null")]
    ex_canon = {_claim_norm(s) for s in existing}
    ex_grams = [_claim_grams(s) for s in existing]
    rows = k.execute(
        "select item_uid, content from knowledge_item where source='kollab' and item_layer='L1' and role='assistant' "
        "and length(content) between 80 and 1200").fetchall()
    for r in rows:
        c = (r["content"] or "").strip()
        if c.startswith(_KOLLAB_JUNK):
            continue
        first = c.splitlines()[0] if c.splitlines() else ""
        stmt = re.sub(r"\s+", " ", first).strip()[:240]
        if len(stmt) < 20:
            continue
        uid = "L2CK-" + hashlib.sha256(("kollab-relaxed:" + r["item_uid"]).encode()).hexdigest()[:16]
        if k.execute("select 1 from knowledge_claim where claim_uid=?", (uid,)).fetchone():
            continue
        if k.execute("select 1 from knowledge_claim where derived_from=?", (r["item_uid"],)).fetchone():
            continue
        canon = _claim_norm(stmt)
        if canon in ex_canon or any(_claim_jacc(_claim_grams(stmt), g) >= 0.85 for g in ex_grams):
            dup += 1
            continue
        k.execute("insert into knowledge_claim(claim_uid,claim_type,statement,confidence,derived_from,status,"
                  "created_at,review_status,provenance,taint) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (uid, "L2_CANDIDATE_KOLLAB", stmt, "derived", r["item_uid"], "pending_review", now(),
                   "needs_review", "derived", "untrusted"))
        k.execute("insert into claim_support(claim_uid,item_uid,relation) values(?,?,?)",
                  (uid, r["item_uid"], "derived_from"))
        ex_canon.add(canon)
        ex_grams.append(_claim_grams(stmt))
        n += 1
        if n >= limit:
            break
    k.commit()
    print("BUILD_L2_KOLLAB_RELAXED new_candidates=%d dup_skipped=%d" % (n, dup))
    k.close()
    return n


def build_l3(know):
    k = sqlite3.connect(know); k.row_factory = sqlite3.Row
    claims = k.execute("select claim_uid, statement, derived_from from knowledge_claim where status='accepted'").fetchall()
    tagged = 0
    for r in claims:
        st = (r["statement"] or "").lower()
        hits = [t for t, kws in TOPICS.items() if any(w.lower() in st for w in kws)] or ["other"]
        for t in hits:
            k.execute("insert or ignore into item_tag(item_uid,tag,tag_type,confidence,source_rule,created_at) "
                      "values(?,?,?,?,?,?)", (r["derived_from"], t, "L3_topic", 1.0, "keyword-rule-v1", now()))
        tagged += 1
    k.commit()
    print("BUILD_L3 tagged_claims=%d" % tagged)
    k.close()
    return tagged


def stats(know):
    k = sqlite3.connect(know); k.row_factory = sqlite3.Row
    print("knowledge:\n  knowledge_item=%d  knowledge_claim=%d  item_tag=%d  item_evidence=%d" % (
        k.execute("select count(*) from knowledge_item").fetchone()[0],
        k.execute("select count(*) from knowledge_claim").fetchone()[0],
        k.execute("select count(*) from item_tag").fetchone()[0],
        k.execute("select count(*) from item_evidence").fetchone()[0] if k.execute("select 1 from sqlite_master where name='item_evidence'").fetchone() else 0))
    try:
        print("  claims by status/review:", [tuple(x) for x in k.execute(
            "select status, review_status, count(*) from knowledge_claim group by 1,2")])
    except Exception:
        pass
    k.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("l1"); a.add_argument("--limit", type=int, default=500)
    a.add_argument("--source", default=None)
    a.add_argument("--knowledge-db", default=KNOW); a.add_argument("--conversation-db", default=CONV)
    b = sub.add_parser("l2"); b.add_argument("--limit", type=int, default=200); b.add_argument("--knowledge-db", default=KNOW)
    b.add_argument("--relaxed", action="store_true")
    c = sub.add_parser("l3"); c.add_argument("--knowledge-db", default=KNOW)
    d = sub.add_parser("stats"); d.add_argument("--knowledge-db", default=KNOW)
    ns = ap.parse_args()
    if ns.cmd == "l1":
        build_l1(ns.knowledge_db, ns.conversation_db, ns.limit, getattr(ns, 'source', None))
    elif ns.cmd == "l2":
        if getattr(ns, "relaxed", False):
            build_l2_kollab_relaxed(ns.knowledge_db, ns.limit)
        else:
            build_l2(ns.knowledge_db, ns.limit)
    elif ns.cmd == "l3":
        build_l3(ns.knowledge_db)
    else:
        stats(ns.knowledge_db)
    return 0


if __name__ == "__main__":
    sys.exit(main())
