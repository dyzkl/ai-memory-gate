"""v0.34 P0: optional hybrid-recall sidecar (stdlib only, opt-in).

Two things the trigram / 2-gram path structurally cannot do:

1. A query phrased in the *user's* words ("模型怎么省钱") misses a row written in
   the *store's* words ("经济模式 ... 倍率"). A controlled alias table bridges
   the vocabulary. Every bridge is auditable data in `aliases.json`, not a
   model's guess, so a wrong bridge can be read and deleted.
2. Ranking is `ORDER BY id DESC`, so a highly relevant older row loses to a
   newer tangential one. Character-bigram IDF cosine reorders; RRF fuses the
   two rankings instead of letting one silently override the other.

What this is NOT: semantic search. No embedding model is vendored. The default
backend is subword lexical scoring and reports itself as such (`semantic:
false`). An operator who wants real embeddings can point
MEMORY_GATE_EMBED_CMD at a local command; the backend name then changes and
failures fall back to lexical with the error recorded, never silently.

Zero effect unless MEMORY_GATE_HYBRID=1: the caller keeps the v0.32 behaviour
byte-for-byte, which is what lets the legacy suite stay green.
"""
import hashlib
import json
import math
import os
import re
import subprocess

# 2026-12-22 Phase2: optional numpy fast path for the 400x1024 cosine pass.
# Falls back to the stdlib-only loop below when numpy is unavailable, so the
# sidecar keeps its zero-dependency contract.
try:
    import numpy as _np
except Exception:
    _np = None
try:
    import orjson as _orjson
except Exception:
    _orjson = None

GRAM_RUN = re.compile(r"[\w\u4e00-\u9fff]+", re.UNICODE)
RRF_K = 60
MAX_FORMS = 24

# Controlled vocabulary. Keys are what a person types; values are what the
# store tends to contain. Extend in data/aliases.json; a bad entry only costs
# precision, never correctness, because every candidate is verified against the
# row text before it is scored.
DEFAULT_ALIASES = {
    "省钱": ["省钱", "经济", "折扣", "倍率", "成本", "费用", "积分"],
    "花钱": ["花钱", "消耗", "倍率", "成本", "积分"],
    "模型": ["模型", "hy4flash", "大模型", "llm"],
    "技能": ["技能", "skill", "skill-butler"],
    "治理": ["治理", "策略", "policy", "路由"],
    "检索": ["检索", "召回", "recall", "search", "记忆"],
    "记忆": ["记忆", "memory", "召回", "条目"],
    "参数": ["参数", "阈值", "adx", "atr", "乘数"],
    "阈值": ["阈值", "adx", "atr", "参数"],
    "日报": ["日报", "板块", "轮动", "监控"],
    "审批": ["审批", "approve", "提案", "proposal", "闸门"],
    "删除": ["删除", "擦除", "forget", "erasure", "硬删除"],
    "身份": ["身份", "identity", "kid", "验签", "签名"],
    "冲突": ["冲突", "裁决", "arbitrate", "合并", "merge"],
}


def enabled():
    return (os.environ.get("MEMORY_GATE_HYBRID", "") or "").strip().lower() in ("1", "true", "yes")


def alias_path():
    p = (os.environ.get("MEMORY_GATE_ALIASES", "") or "").strip()
    if p:
        return p
    return os.path.join(os.environ.get("MEMORY_GATE_DATA_DIR") or ".", "aliases.json")


def load_aliases(path=None):
    """Defaults overlaid by the JSON file, so an operator edits only deltas."""
    table = {k: list(v) for k, v in DEFAULT_ALIASES.items()}
    p = path or alias_path()
    try:
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                for key, val in data.items():
                    if isinstance(val, list):
                        forms = [str(x).strip() for x in val if str(x).strip()]
                        if forms:
                            table[str(key).strip().lower()] = forms
                    elif isinstance(val, str) and val.strip():
                        table[str(key).strip().lower()] = [v.strip() for v in val.split(",") if v.strip()]
    except Exception:
        return table, None
    return table, p


def grams(text):
    out = set()
    for run in GRAM_RUN.findall((text or "").lower()):
        for i in range(len(run) - 1):
            out.add(run[i:i + 2])
    return out


def expand_groups(query, aliases):
    """Groups of surface forms that all mean the same thing in this query.

    A group exists only when its key literally occurs in the query, so the
    expansion can always be justified by pointing at the characters that
    triggered it.
    """
    q = (query or "").lower()
    groups, seen = [], set()
    for key, forms in sorted(aliases.items()):
        if key and key in q:
            group = []
            for f in [key] + list(forms):
                lf = str(f).strip().lower()
                if lf and lf not in group:
                    group.append(lf)
            if group:
                groups.append(group[:MAX_FORMS])
                seen.update(group)
            if len(groups) >= 8:
                break
    return groups


def _idf(db, tenant, gr_set):
    try:
        total = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=?", (tenant,)).fetchone()[0] or 1
    except Exception:
        total = 1
    df = {}
    if gr_set:
        ph = ",".join("?" * len(gr_set))
        # 2026-12-21: memory_grams has no duplicate (memory_id, gram) rows
        # (reindex inserts a set) -> COUNT(*) is the same df and 16x faster.
        # COUNT(DISTINCT) over 2.5M grams measured 1.65s; COUNT(*) 0.10s.
        for g, c in db.execute(
                "SELECT gram, COUNT(*) FROM memory_grams "
                "WHERE tenant=? AND gram IN (" + ph + ") GROUP BY gram",
                [tenant] + sorted(gr_set)):
            df[g] = c
    return {g: math.log((total + 1.0) / (df.get(g, 0) + 1.0)) + 1e-9 for g in gr_set}


def _lexical_scores(row_grams, text, groups, idf):
    """Evidence per group, weighted so a bridge can add recall but never steal rank.

    Three evidence levels, in the order a reader would trust them:
      * the word the caller actually typed (group[0], literal): x2.0
      * a bridged synonym, literally present:                  x1.0
      * a bridged synonym, only gram-overlapping:              x0.75
    Breadth is summed with a 0.5 decay, because a row matching three forms of a
    group is more on-topic than one matching one form - but not three times more.
    """
    total = 0.0
    text_l = (text or "").lower()
    for group in groups:
        scored = []
        for pos, form in enumerate(group):
            fg = grams(form)
            if not fg:
                continue
            hit = fg & row_grams
            if not hit:
                continue
            cover = len(hit) / float(len(fg))
            weight = sum(idf.get(g, 1e-9) for g in hit) / (1.0 + math.log(1 + len(fg)))
            literal = form in text_l
            factor = 2.0 if pos == 0 else (1.0 if literal else 0.75)
            scored.append(cover * weight * factor)
        scored.sort(reverse=True)
        total += sum(s * (0.5 ** i) for i, s in enumerate(scored[:4]))
    return total


_VEC_CACHE = {}
_VEC_CACHE_MAX = 4096

# 2026-12-20: cross-process persistent embedding cache (DATA_DIR/embed_cache.json).
# Without it every new MCP server process re-embeds every candidate row
# (measured ~7.8s cold for 38 memories with bge-m3; ~210ms warm).
# Keys already include command + model, so switching model/backend invalidates.
_VEC_DISK = None
_VEC_DISK_PATH = None


def _vec_key_prefix():
    model = (os.environ.get("MG_EMBED_MODEL", "") or "").strip()
    return _embed_cmd() + "\x00" + model + "\x00"


def _vec_disk_path():
    p = (os.environ.get("MEMORY_GATE_EMBED_CACHE", "") or "").strip()
    if p:
        return p
    d = (os.environ.get("MEMORY_GATE_DATA_DIR", "") or "").strip()
    if not d:
        d = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
    return os.path.join(d, "embed_cache.json")


def _load_vec_disk():
    global _VEC_DISK, _VEC_DISK_PATH
    if _VEC_DISK is not None:
        return _VEC_DISK
    _VEC_DISK = {}
    try:
        _VEC_DISK_PATH = _vec_disk_path()
        if _orjson is not None:
            with open(_VEC_DISK_PATH, "rb") as f:
                d = _orjson.loads(f.read())
        else:
            with open(_VEC_DISK_PATH, encoding="utf-8") as f:
                d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("entries"), dict):
            _VEC_DISK = d["entries"]
    except Exception:
        _VEC_DISK = {}
    return _VEC_DISK


def _save_vec_disk():
    global _VEC_DISK
    try:
        p = _VEC_DISK_PATH or _vec_disk_path()
        if len(_VEC_DISK) > 4000:
            for k in list(_VEC_DISK)[: len(_VEC_DISK) - 4000]:
                _VEC_DISK.pop(k, None)
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        tmp = p + ".tmp"
        if _orjson is not None:
            with open(tmp, "wb") as f:
                f.write(_orjson.dumps({"version": 1, "entries": _VEC_DISK}))
        else:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "entries": _VEC_DISK}, f, ensure_ascii=True)
        os.replace(tmp, p)
    except Exception:
        pass


def _embed_cmd():
    return (os.environ.get("MEMORY_GATE_EMBED_CMD", "") or "").strip()


def _embed_http_inproc(texts):
    """In-process /api/embed for the built-in embed_ollama.py adapter (2026-12-22).

    Saves the ~0.44s subprocess spawn per query. Falls back to the command
    contract in the caller when this raises or the command is not the built-in.
    """
    import urllib.request
    url = (os.environ.get("MG_OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
    model = (os.environ.get("MG_EMBED_MODEL") or "bge-m3").strip()
    body = json.dumps({"model": model, "input": list(texts),
                       "keep_alive": os.environ.get("MG_EMBED_KEEP_ALIVE", "24h")}).encode("utf-8")
    req = urllib.request.Request(url + "/api/embed", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=float(os.environ.get("MEMORY_GATE_EMBED_TIMEOUT", "20"))) as r:
        d = json.loads(r.read().decode("utf-8", "replace"))
    return d.get("embeddings")


def _embed_texts(texts):
    """Vectors for `texts`, cached per (command, text). Returns (vecs, err).

    Contract unchanged: one JSON object on stdin, {"texts": [...]}, and
    {"vectors": [[float, ...], ...]} on stdout. The cache is per-process and
    keyed by the command string, so changing the backend cannot serve a stale
    vector from the previous one; a wrong similarity is worse than a recompute.
    """
    cmd = _embed_cmd()
    if not cmd:
        return None, None
    if not texts:
        return [], None
    _load_vec_disk()
    keys = [hashlib.sha256((_vec_key_prefix() + t).encode("utf-8")).hexdigest() for t in texts]
    for _k in keys:
        if _k not in _VEC_CACHE and _k in _VEC_DISK:
            _VEC_CACHE[_k] = _VEC_DISK[_k]
    missing = [(k, t) for k, t in zip(keys, texts) if k not in _VEC_CACHE]
    if missing:
        # 2026-12-21: chunk the embed call. Ollama /api/embed returned HTTP 400
        # ("dial tcp ... /tokenize: connection refused") for a 400-text batch
        # while 100 texts worked. With the default MAX_ROWS=400 a large store
        # lost its semantic pass entirely and fell back to lexical.
        try:
            batch = max(1, int(os.environ.get("MEMORY_GATE_EMBED_BATCH", "64") or 64))
        except Exception:
            batch = 64
        width = None
        try:
            for start in range(0, len(missing), batch):
                chunk = missing[start:start + batch]
                vecs = None
                if "embed_ollama" in cmd and os.environ.get("MEMORY_GATE_EMBED_INPROC", "1") != "0":
                    try:
                        vecs = _embed_http_inproc([t for _k, t in chunk])
                    except Exception:
                        vecs = None
                if vecs is None:
                    payload = json.dumps({"texts": [t for _k, t in chunk]}, ensure_ascii=False)
                    # Windows shell=True uses the OEM/locale codec for text stdin, which
                    # mangles Chinese payloads into GBK bytes. Send explicit UTF-8 bytes
                    # and decode the response as UTF-8 so an adapter never sees mojibake.
                    out = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True,
                                         timeout=float(os.environ.get("MEMORY_GATE_EMBED_TIMEOUT", "20")),
                                         shell=True)
                    out.stdout = out.stdout.decode("utf-8", "replace")
                    out.stderr = (out.stderr or b"").decode("utf-8", "replace")
                    if out.returncode != 0:
                        _save_vec_disk()
                        return None, "embed command exited %d: %s" % (out.returncode, (out.stderr or "")[:160])
                    vecs = json.loads(out.stdout or "{}").get("vectors")
                if not isinstance(vecs, list) or len(vecs) != len(chunk):
                    return None, "embed command returned no usable vectors"
                for (k, _t), v in zip(chunk, vecs):
                    v = [float(x) for x in v]
                    if width is None:
                        width = len(v)
                    elif len(v) != width:
                        return None, "embedding width changed mid-batch"
                    _VEC_CACHE[k] = v
                    _VEC_DISK[k] = v
                if len(_VEC_CACHE) > _VEC_CACHE_MAX:
                    for k in list(_VEC_CACHE)[: len(_VEC_CACHE) - _VEC_CACHE_MAX]:
                        _VEC_CACHE.pop(k, None)
            # 2026-12-22: json.dump of the 431x1024 cache measured 2.3s. A normal
            # query only adds its own vector -> skip the full rewrite (missing<=2).
            if len(missing) > 2:
                _save_vec_disk()
        except Exception as exc:
            _save_vec_disk()
            return None, "%s: %s" % (type(exc).__name__, str(exc)[:160])
    return [_VEC_CACHE[k] for k in keys], None


def _semantic_scores(texts, query):
    """Cosine scores for `texts` against `query`, or (None, error).

    Nothing is guessed when the command is missing or malformed: the caller
    reports the error and falls back to lexical, which says so in its own name.
    """
    vecs, err = _embed_texts([query] + list(texts))
    if vecs is None:
        return None, err
    if not vecs:
        return None, None
    qv, rest = vecs[0], vecs[1:]
    if _np is not None and len(rest) >= 8:
        try:
            q = _np.asarray(qv, dtype=_np.float64)
            m = _np.asarray(rest, dtype=_np.float64)
            if m.shape[1] != q.shape[0]:
                return None, "embedding width mismatch"
            dots = m @ q
            qn = math.sqrt(float(q @ q)) or 1e-9
            mn = _np.sqrt(_np.einsum("ij,ij->i", m, m))
            mn = _np.where(mn == 0, 1e-9, mn)
            return (dots / (qn * mn)).tolist(), None
        except Exception:
            pass
    scores = []
    for v in rest:
        if len(v) != len(qv):
            return None, "embedding width mismatch"
        dot = sum(a * b for a, b in zip(qv, v))
        na = math.sqrt(sum(a * a for a in qv)) or 1e-9
        nb = math.sqrt(sum(b * b for b in v)) or 1e-9
        scores.append(dot / (na * nb))
    return scores, None


def _semantic_text(row):
    """The text handed to the embedding model.

    Default is the content alone. Folding the target path in was measured to make
    ranking worse, not better: `ops/cost` / `ops/security` are namespace tokens
    that carry vector weight of their own, and on a Chinese query they can push
    the correct row from first to last (measured with bge-m3: 0.447 -> 0.405,
    rank 1 -> rank 3). The path is still matched - by the lexical path, which is
    where a literal identifier belongs.

    Set MEMORY_GATE_EMBED_INCLUDE_TARGET=1 to restore the v0.34 behaviour.
    """
    body = str(row["content"] or "")
    if (os.environ.get("MEMORY_GATE_EMBED_INCLUDE_TARGET", "0") or "0").strip() == "1":
        body = body + " " + str(row["target"] or "")
    return body


def _min_margin():
    """Minimum top1-top2 gap required before the semantic path may answer.

    Measured on a 40-row / 60-query corpus: cosine alone cannot separate "the
    store has an answer" from "the store has nothing" - the highest negative
    scored 0.6799 while the lowest positive scored 0.5120, so sweeping
    MEMORY_GATE_EMBED_MIN_COS from 0.30 to 0.50 changed recall by zero and left
    the false-answer rate near 1.00. The gap between first and second place does
    separate them: with min_cos 0.50 + margin 0.06, answer accuracy rose from
    0.542 to 0.875 and hard negatives fell to 0.00, at the cost of answering
    less often (0.983 -> 0.400).

    Default 0.0 keeps the v0.35 behaviour byte-for-byte: a gate that is on by
    default would silently start refusing answers on every existing deployment.
    """
    try:
        return float(os.environ.get("MEMORY_GATE_EMBED_MARGIN", "0") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def semantic_retrieve(db, tenant, query, limit, cols):
    """Rank live plaintext rows by embedding similarity, independent of grams.

    v0.34 reached the embedding command only through rows the bigram index had
    already found, so a paraphrase sharing no characters could never be scored -
    the semantic backend existed but had no entrance. Here the candidate set is
    the tenant's live plaintext rows, bounded by MEMORY_GATE_EMBED_MAX_ROWS, and
    sealed rows (enc=1) are skipped and counted rather than embedded as
    ciphertext, which would produce confident nonsense.

    v0.36 adds an abstention gate. When MEMORY_GATE_EMBED_MARGIN > 0 the path
    answers only if the best row beats the runner-up by that margin; otherwise it
    returns no rows and says `margin_rejected`, so an unanswerable query is
    reported as a refusal rather than as a confident wrong row.
    """
    max_rows = int(os.environ.get("MEMORY_GATE_EMBED_MAX_ROWS", "400") or 400)
    min_cos = float(os.environ.get("MEMORY_GATE_EMBED_MIN_COS", "0.30") or 0.30)
    min_margin = _min_margin()
    sealed = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND enc=1 "
                        "AND deleted_at IS NULL AND erased_at IS NULL", (tenant,)).fetchone()[0]
    live_total = db.execute(
        "SELECT COUNT(*) FROM memories m WHERE m.tenant=? AND m.deleted_at IS NULL "
        "AND m.erased_at IS NULL AND (m.enc IS NULL OR m.enc=0)", (tenant,)).fetchone()[0]
    rows = db.execute(
        "SELECT " + cols + " FROM memories m WHERE m.tenant=? AND m.deleted_at IS NULL "
        "AND m.erased_at IS NULL AND (m.enc IS NULL OR m.enc=0) ORDER BY m.id DESC LIMIT ?",
        (tenant, max_rows)).fetchall()
    # The candidate set is capped, and the cap is silent by construction: a
    # tenant with more live rows than MEMORY_GATE_EMBED_MAX_ROWS loses its
    # oldest rows from the semantic pass and `candidates` still looks like a
    # complete count. That is the same "truncated tail reported as clean" shape
    # P3 removed elsewhere, so the real total and the truncation are reported.
    truncated = live_total > len(rows)
    if not rows:
        return [], {"enabled": True, "backend": "external_embedding_cosine", "semantic": True,
                    "candidates": 0, "live_total": live_total, "truncated": False,
                    "sealed_skipped": sealed, "kept": 0}
    scores, err = _semantic_scores([_semantic_text(r) for r in rows], query)
    if scores is None:
        return None, {"backend": "external_embedding_cosine", "semantic": False,
                      "embed_error": err, "sealed_skipped": sealed,
                      "live_total": live_total, "truncated": truncated}
    ranked = sorted(zip(scores, rows), key=lambda p: (-p[0], -int(p[1]["id"])))
    top_score = round(ranked[0][0], 4) if ranked else None
    top2_score = round(ranked[1][0], 4) if len(ranked) > 1 else None
    margin = round(ranked[0][0] - ranked[1][0], 4) if len(ranked) > 1 else None
    stats = {
        "enabled": True, "backend": "external_embedding_cosine", "semantic": True,
        "candidates": len(rows), "live_total": live_total, "truncated": truncated,
        "sealed_skipped": sealed,
        "min_cos": min_cos, "min_margin": min_margin,
        "top_score": top_score, "top2_score": top2_score, "margin": margin,
        "note": "cosine over vectors from MEMORY_GATE_EMBED_CMD; the model is the "
                "operator's choice and is not vendored here"}
    if min_margin > 0:
        # Which set the gate's arithmetic was computed over. On a truncated set
        # the runner-up may not be the real runner-up, so an abstention is
        # weaker evidence than usual - reported, not silently trusted.
        stats["margin_basis"] = "truncated_candidates" if truncated else "full_candidates"
    if ranked and min_margin > 0 and margin is not None and margin < min_margin:
        # Abstain. Returning the top row here is exactly the failure the gate
        # exists for: a confident answer to a question the store cannot answer.
        stats.update({"kept": 0, "margin_rejected": True, "semantic_abstained": True,
                      "gate_applied": True,
                      "reason": "top1-top2 gap %.4f is below MEMORY_GATE_EMBED_MARGIN %.4f"
                                % (margin, min_margin)})
        return [], stats
    kept = [(s, r) for s, r in ranked if s >= min_cos][: max(limit * 2, limit)]
    stats["kept"] = len(kept)
    # Make the two rejection conditions distinguishable. Without this, a
    # zero-result answer could be caused by cos OR margin and an operator
    # could not tell which knob to turn (Marvis review 2026-12-16).
    if not kept and ranked:
        stats["cos_rejected"] = True
        stats["gate_applied"] = True
        stats["reason"] = ("top1 cosine %.4f is below MEMORY_GATE_EMBED_MIN_COS %.4f"
                           % (top_score or 0.0, min_cos))
    elif margin is not None:
        stats["cos_rejected"] = False
    if min_margin > 0:
        # With a single candidate there is no runner-up, so the gate has nothing
        # to compare and the row is returned on min_cos alone. That is a real
        # hole in the gate - a tenant holding one memory is never refused - and
        # it is reported rather than left to look like a gate that passed.
        stats["gate_applied"] = margin is not None
        if margin is None:
            stats["margin_gate"] = "no_runner_up"
            stats["gate_note"] = ("only one candidate was scored, so the margin gate could "
                                  "not judge; the row is returned on min_cos alone")
    return [r for _s, r in kept], stats


def _early_fields(sem_fallback):
    """Carry the semantic pass's verdict into every early return.

    The lexical path has three exit points before its final stats dict; leaving
    the embedding error out of them made a broken command look like "no
    candidates", which is the same silence this sidecar exists to remove. The
    v0.36 margin gate made the list longer: an abstention must reach the caller
    too, or "the gate refused" and "nothing was indexed" become indistinguishable
    - and the gate's whole value is that the two are reported differently.
    """
    if not sem_fallback:
        return {}
    out = {}
    # Candidate-set facts travel with every verdict: a verdict computed over a
    # truncated set, or over a set with no runner-up, is a weaker statement than
    # the same verdict over the whole store, and the caller must be able to see
    # that without re-deriving it.
    for key in ("live_total", "truncated", "margin_basis", "gate_applied",
                "margin_gate", "gate_note"):
        if key in sem_fallback:
            out[key] = sem_fallback[key]
    if sem_fallback.get("embed_error"):
        out.update({"semantic": False, "semantic_attempted": True,
                    "embed_error": sem_fallback["embed_error"]})
    if sem_fallback.get("margin_rejected"):
        out.update({"semantic_abstained": True, "margin_rejected": True,
                    "reason": sem_fallback.get("reason"),
                    "top_score": sem_fallback.get("top_score"),
                    "top2_score": sem_fallback.get("top2_score"),
                    "margin": sem_fallback.get("margin"),
                    "min_margin": sem_fallback.get("min_margin")})
    elif sem_fallback.get("semantic") and sem_fallback.get("top_score") is not None:
        # Semantic ran fine but kept nothing above min_cos: report the score, so
        # "below threshold" is never read as "the command failed".
        out.update({"semantic_attempted": True,
                    "top_score": sem_fallback.get("top_score"),
                    "top2_score": sem_fallback.get("top2_score"),
                    "margin": sem_fallback.get("margin"),
                    "min_cos": sem_fallback.get("min_cos"),
                    "semantic_kept": 0})
    return out


def hybrid_retrieve(db, tenant, tokens, query, limit, cols):
    """Return (rows, stats). Rows are ranked by the sidecar, not by id.

    `cols` is the caller's projection so the row shape is identical to the
    primary path - the caller merges them without a second mapping layer.
    """
    if not enabled():
        return [], {"enabled": False}
    # v0.35 P4-A: a configured embedding command gets its own candidate set.
    # Reusing the gram candidates made the semantic backend unreachable for the
    # paraphrase it exists for. If it returns nothing above the threshold, or
    # fails, the lexical path below still runs and the error is reported.
    sem_fallback = None
    if _embed_cmd():
        sem_rows, sem_stats = semantic_retrieve(db, tenant, query, limit, cols)
        if sem_rows:
            return sem_rows, sem_stats
        if sem_stats.get("margin_rejected"):
            # An abstention is a decision, not a miss, so it must not be routed
            # into the lexical path. Measured: routing it there let the alias
            # bridge answer 4 of the 36 refused queries anyway - including 3 hard
            # negatives - which turned "the gate refused" into a confident wrong
            # row and cut the gate's measured accuracy from 0.875 to 0.75.
            #
            # A broken command still falls through: there the embedding said
            # nothing at all, and refusing to answer would be the sidecar
            # deciding the store is empty on the strength of its own outage.
            return [], sem_stats
        sem_fallback = sem_stats
    aliases, alias_file = load_aliases()
    groups = expand_groups(query, aliases) or [[str(t).lower() for t in tokens if t][:MAX_FORMS]]
    forms = sorted({f for g in groups for f in g})[:MAX_FORMS]
    gr_set = set()
    for f in forms:
        gr_set |= grams(f)
    if not gr_set:
        return [], dict({"enabled": True, "backend": "none", "reason": "no_grams",
                         "alias_file": alias_file}, **_early_fields(sem_fallback))
    idf = _idf(db, tenant, gr_set)
    ph = ",".join("?" * len(gr_set))
    cand_grams = {}
    # 2026-12-21: common grams (e.g. "scale"/"token" bigrams) match almost
    # every row at 100k -> 722k rows, 922k setdefault calls (~2.8s). Cap the
    # candidate rows fetched; the downstream list(cand_grams)[:limit*8] was
    # already capped to 64 candidates, so this only keeps the first N rows.
    try:
        _gcap = int(os.environ.get("MEMORY_GATE_GRAM_CANDIDATE_CAP", "20000") or 0)
    except Exception:
        _gcap = 20000
    _gsql = "SELECT memory_id, gram FROM memory_grams WHERE tenant=? AND gram IN (" + ph + ")"
    _gparams = [tenant] + sorted(gr_set)
    if _gcap and _gcap > 0:
        _gsql += " LIMIT ?"
        _gparams.append(_gcap)
    for mid, g in db.execute(_gsql, _gparams):
        cand_grams.setdefault(mid, set()).add(g)
    if not cand_grams:
        return [], dict({"enabled": True, "backend": "char_bigram_idf_cosine",
                         "groups": len(groups), "forms": forms, "candidates": 0,
                         "alias_file": alias_file,
                         "note": "no indexed grams for the expanded vocabulary"},
                        **_early_fields(sem_fallback))
    ids = list(cand_grams)[: max(limit * 8, 64)]
    sql = ("SELECT " + cols + " FROM memories m WHERE m.tenant=? AND m.id IN (" +
           ",".join("?" * len(ids)) + ") AND m.deleted_at IS NULL AND m.erased_at IS NULL")
    rows = db.execute(sql, [tenant] + ids).fetchall()
    verified = []
    for r in rows:
        hay = (str(r["content"] or "") + " " + str(r["target"] or "")).lower()
        if any(f in hay for f in forms):
            verified.append(r)
    if not verified:
        return [], dict({"enabled": True, "backend": "char_bigram_idf_cosine",
                         "groups": len(groups), "forms": forms,
                         "candidates": len(rows), "verified": 0, "alias_file": alias_file,
                         "note": "candidates were fetched but none literally contains an expanded form"},
                        **_early_fields(sem_fallback))
    if sem_fallback is not None:
        # The semantic pass already ran and either failed or matched nothing;
        # do not call the same command twice for the same query.
        semantic, sem_err = None, sem_fallback.get("embed_error")
    else:
        semantic, sem_err = _semantic_scores([_semantic_text(r) for r in verified], query)
    scored = []
    for i, r in enumerate(verified):
        if semantic is not None:
            s = float(semantic[i])
        else:
            s = _lexical_scores(cand_grams.get(r["id"], set()),
                                str(r["content"] or "") + " " + str(r["target"] or ""),
                                groups, idf)
        scored.append((s, r))
    scored.sort(key=lambda x: (-x[0], -int(x[1]["id"])))
    stats = {"enabled": True,
             "backend": ("external_embedding_cosine" if semantic is not None
                         else "char_bigram_idf_cosine"),
             "semantic": semantic is not None,
             "groups": len(groups), "forms": forms,
             "candidates": len(rows), "verified": len(verified),
             "alias_file": alias_file,
             "note": ("scores come from an operator-supplied embedding command"
                      if semantic is not None else
                      "subword lexical scores with IDF weighting, RRF-fused with the "
                      "primary ranking; this is not semantic understanding")}
    # An abstention must survive the lexical fallback too: the gate refusing is a
    # different event from the store having nothing indexed, and the lexical
    # answer below is literal evidence rather than a guess - but the caller still
    # needs to know the semantic pass declined.
    stats.update(_early_fields(sem_fallback))
    if sem_err:
        stats["embed_error"] = sem_err
    return [r for _s, r in scored][: max(limit * 2, limit)], stats


def rrf_fuse(primary_rows, sidecar_rows, k=RRF_K):
    """Reciprocal-rank fusion. A row absent from one list keeps the other score."""
    r1 = {r["id"]: i for i, r in enumerate(primary_rows)}
    r2 = {r["id"]: i for i, r in enumerate(sidecar_rows)}
    by_id = {r["id"]: r for r in list(primary_rows) + list(sidecar_rows)}
    def score(mid):
        s = 0.0
        if mid in r1:
            s += 1.0 / (k + r1[mid] + 1)
        if mid in r2:
            s += 1.0 / (k + r2[mid] + 1)
        return s
    order = sorted(by_id, key=lambda mid: (-score(mid), -int(mid)))
    out = []
    for rank, mid in enumerate(order, 1):
        row = dict(by_id[mid])
        # Expose fusion diagnostics so callers can judge hit quality instead
        # of receiving score=None. Does not change the ranking itself.
        row["_rrf_score"] = round(score(mid), 6)
        row["_rrf_rank"] = rank
        out.append(row)
    return out
