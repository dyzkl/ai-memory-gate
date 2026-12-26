#!/usr/bin/env python3
"""Session-summary -> automatic proposal pipeline (v0.38.3).

Turns a session summary supplied by an agent into governed memory PROPOSALS.
It NEVER approves: every candidate still goes through the proposal/approval
gate, so a bad auto-extraction cannot silently become fact.

Deterministic structuring (no LLM inside this tool):
  - one candidate per non-empty bullet/numbered line, or one per sentence
    when --mode=sentences;
  - skip meta/boilerplate lines ( headings, "summary:" labels, timestamps );
  - target = <prefix>/<slug> from --target-prefix + a stable hash of the claim;
  - source is marked "auto-capture:*" so it is tainted unless listed in
    policy.trusted_sources;
  - server-side dedup is authoritative (status=duplicate is reported, not
    retried) and `reconfirm` is never set automatically.

Usage:
  python mg_capture.py --summary-file summary.txt --agent workbuddy
  echo "..." | python mg_capture.py --stdin --agent marvis --dry-run
  python mg_capture.py --summary-file s.txt --mode sentences --max 5 --log
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
SKILL = os.path.dirname(HERE)
LOG = os.path.join(SKILL, "CAPTURE_LOG.jsonl")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def clean(line):
    s = line.strip()
    s = re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", s)
    s = re.sub(r"^#{1,6}\s*", "", s)
    s = re.sub(r"^(?:summary|摘要|要点|总结)\s*[:：]\s*", "", s, flags=re.I)
    return s.strip()


def extract(text, mode):
    if mode == "bullets":
        lines = [clean(l) for l in text.splitlines()]
    else:
        # split into sentences on CJK/English terminators
        lines = [clean(l) for l in re.split(r"[。！？!?;\n]+", text)]
    out = []
    for s in lines:
        if len(s) < 8 or len(s) > 400:
            continue
        if s.lower().startswith(("http://", "https://")):
            continue
        # 2026-12-20: old task/assignment/reminder traffic is evidence, not a
        # live directive. Drop it before it can become a memory (Kollab
        # sanitize_rebirth_text rule).
        try:
            from mg_sanitize import looks_like_instruction as _li
            if _li(s):
                continue
        except Exception:
            pass
        out.append(s)
    return out


def call_server(tool, args, agent, tenant):
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("MEMORY_GATE_"): del env[k]
    env.update({
        "MEMORY_GATE_DATA_DIR": os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data"),
        "MEMORY_GATE_TENANT": tenant,
        "MEMORY_GATE_POLICY": os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "policy.json"),
        "MEMORY_GATE_KEY_PATH": os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed"),
    })
    p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", env=env)
    reqs = [
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":args}},
    ]
    p.stdin.write("\n".join(json.dumps(r, ensure_ascii=False) for r in reqs) + "\n")
    p.stdin.flush(); p.stdin.close()
    out,_ = p.communicate(timeout=120)
    for line in out.splitlines():
        try: r = json.loads(line)
        except Exception: continue
        if r.get("id") == 2:
            res = r.get("result", {})
            txt = res.get("content", [{}])[0].get("text", "{}")
            try: return json.loads(txt)
            except Exception: return {"error": txt[:200]}
    return {"error": "no response"}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--summary-file")
    src.add_argument("--stdin", action="store_true")
    ap.add_argument("--agent", default="workbuddy")
    ap.add_argument("--tenant", default="default")
    ap.add_argument("--mode", choices=("bullets","sentences"), default="bullets")
    ap.add_argument("--max", type=int, default=5)
    # Use an already-authorised namespace; do not widen policy just to capture.
    ap.add_argument("--target-prefix", default="notes/capture")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--log", action="store_true", help="append a capture record to CAPTURE_LOG.jsonl")
    ns = ap.parse_args()

    text = open(ns.summary_file, encoding="utf-8").read() if ns.summary_file else sys.stdin.read()
    claims = extract(text, ns.mode)[:max(0, ns.max)]
    try:
        evmap = json.loads(os.environ.get("MG_CAPTURE_EVIDENCE_MAP") or "{}")
    except Exception:
        evmap = {}
    proposals = []
    for c in claims:
        digest = hashlib.sha256(c.encode("utf-8")).hexdigest()[:12]
        proposals.append({
            "target": "%s/%s" % (ns.target_prefix, digest),
            "content": c,
            "source": "auto-capture:%s" % ns.agent,
            "proposed_by": ns.agent,
            "agent": ns.agent,
            "caller": "mg-capture",
            "provenance": "summarised",
            "extractor": "mg_capture.py/v0.38.3",
            "claim_type": "third_party_claim",
            "claimant": "session-summary",
        })
        if isinstance(evmap, dict) and c in evmap:
            proposals[-1]["evidence_ref"] = evmap[c]
    results = []
    for p in proposals:
        if ns.dry_run:
            results.append({"status": "dry_run", **p})
        else:
            r = call_server("memory.propose", p, ns.agent, ns.tenant)
            results.append({"status": r.get("status", "error"),
                            "proposal_id": r.get("proposal_id"),
                            "duplicate_of": r.get("duplicate_of"),
                            "content": p["content"][:120]})
    summary = {"ts": now(), "agent": ns.agent, "tenant": ns.tenant,
               "mode": ns.mode, "claims": len(claims), "dry_run": ns.dry_run,
               "results": results,
               "note": "proposals only; approval is NEVER automatic. Auto-captured content is "
                       "marked third_party_claim and tainted unless explicitly trusted."}
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    if ns.log and not ns.dry_run:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(summary, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
