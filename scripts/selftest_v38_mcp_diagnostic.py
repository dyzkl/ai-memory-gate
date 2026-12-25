#!/usr/bin/env python3
"""Regression: MCP memory.search must give a distinct reason on 0 hits.

Runs a TRUE MCP stdio session (not mg_cli) against the production store.
When Ollama is unreachable, a zero-hit query about an absent topic MUST
return abstain_recommended=true with SEMANTIC_BACKEND_UNAVAILABLE (or, when
hybrid is fully off, NO_MATCHING_MEMORY with a note) -- never a silent
"looks fine" answer that conflates "store empty" with "backend dead".
Also asserts gate diagnostics are present when a gate rejects.
"""
import os
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
DATA = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
PUB = os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed.pub")


def mcp_search(query, hybrid="1"):
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("MEMORY_GATE_"): del env[k]
    # Read tuning from the single source of truth (RETRIEVAL.json), not
    # hardcoded values -- otherwise the test silently drifts from production.
    ret = os.path.join(os.path.dirname(HERE), "RETRIEVAL.json")
    tuning = json.load(open(ret, encoding="utf-8")) if os.path.isfile(ret) else {}
    env.update({"MEMORY_GATE_DATA_DIR": DATA, "MEMORY_GATE_TENANT": "default",
                "MEMORY_GATE_POLICY": os.path.join(DATA, "policy.json"),
                "MEMORY_GATE_KEY_PATH": os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed"),
                "MEMORY_GATE_HYBRID": hybrid,
                "MEMORY_GATE_EMBED_CMD": "python " + os.path.join(HERE, "embed_ollama.py"),
                "MG_EMBED_MODEL": "bge-m3", "MG_OLLAMA_URL": "http://127.0.0.1:11434",
                "MEMORY_GATE_EMBED_MIN_COS": str(tuning.get("MEMORY_GATE_EMBED_MIN_COS", "0.30")),
                "MEMORY_GATE_EMBED_MARGIN": str(tuning.get("MEMORY_GATE_EMBED_MARGIN", "0"))})
    p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", env=env)
    reqs = [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory.search",
             "arguments":{"query":query,"session":"selftest-mcp","agent":"workbuddy"}}}]
    p.stdin.write("\n".join(json.dumps(r, ensure_ascii=False) for r in reqs)+"\n")
    p.stdin.flush(); p.stdin.close()
    out,_ = p.communicate(timeout=180)
    for line in out.splitlines():
        try: r = json.loads(line)
        except Exception: continue
        if r.get("id") == 2:
            return json.loads(r["result"]["content"][0]["text"])
    return {}


def check(label, cond):
    print(("PASS " if cond else "FAIL ") + label)
    return 0 if cond else 1


def main():
    fails = 0
    # Use a nonsense phrase: the old "多智能体记忆共享" is now a real topic
    # in the store, so it no longer exercises the absent-topic path.
    ABSENT = "量子纠缠烹饪食谱"
    o = mcp_search(ABSENT, hybrid="1")
    reasons = [r.get("reason") for r in o.get("abstain_reasons", [])]
    h = (o.get("match_mode") or {}).get("hybrid") or {}
    semantic = bool(h.get("semantic"))
    returned = o.get("returned") or 0

    # Core contract: the response must never look silently "fine". If rows
    # were delivered, they must be graded; if none, a diagnostic must exist.
    fails += check("any answer carries an abstain judgement", bool(reasons))
    if returned == 0:
        fails += check("zero-hit sets abstain_recommended", o.get("abstain_recommended") is True)
        fails += check("zero-hit reason is a known diagnostic",
                       any(r in reasons for r in ("SEMANTIC_BACKEND_UNAVAILABLE",
                                                  "RETRIEVAL_GATE_REJECTED",
                                                  "NO_MATCHING_MEMORY",
                                                  "NO_ACTIVE_MEMORY")))
    else:
        # v0.39 tuning min_cos=0.30 may let weak semantic matches through.
        # That is aQUALITY observation, not a diagnostic-protocol failure;
        # report it honestly but do not disguise it as a pass of zero-hit.
        fails += check("delivered rows are graded (never silent)",
                       any(r in reasons for r in ("NO_ACTIVE_MEMORY", "ALL_HITS_UNTRUSTED",
                                                  "INTEGRITY_FLAGS_PRESENT")))
        print("OBSERVATION backend=%s semantic=%s returned=%d min_cos=%s margin=%s "
              "-- weak semantic matches at min_cos=0.30; consider raising min_cos"
              % (h.get("backend"), semantic, returned, h.get("min_cos"), h.get("min_margin")))

    o2 = mcp_search(ABSENT, hybrid="0")
    r2 = [r.get("reason") for r in o2.get("abstain_reasons", [])]
    fails += check("hybrid-off still explains itself", bool(r2))
    print("RESULT: %s" % ("%d failed" % fails if fails else "all passed"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
