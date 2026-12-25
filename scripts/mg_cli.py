#!/usr/bin/env python3
"""Tiny CLI bridge to the local ai-memory-gate MCP server (for Marvis skills).

Non-MCP clients (skills that can only run shell commands) use this to talk to
the same governed store without reimplementing the protocol.

    python mg_cli.py status
    python mg_cli.py search "query" [--session S] [--agent A]
    python mg_cli.py propose TARGET CONTENT [--source S] [--agent A]
    python mg_cli.py approve PROPOSAL_ID [--by reviewer]

All calls are normal MCP tools/call; the write gate, tenant and policy are
enforced by the server exactly as for WorkBuddy / Harness.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")


def call(tool_name, args):
    env = dict(os.environ)
    env.setdefault("MEMORY_GATE_DATA_DIR", os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data"))
    env.setdefault("MEMORY_GATE_TENANT", "default")
    env.setdefault("MEMORY_GATE_KEY_PATH", os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed"))
    env.setdefault("MEMORY_GATE_POLICY", os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "policy.json"))
    # Match WorkBuddy's mcp.json so Marvis sees the same hybrid retrieval.
    env.setdefault("MEMORY_GATE_HYBRID", "1")
    env.setdefault("MEMORY_GATE_EMBED_CMD",
                   'python C:/Users/dengy/.workbuddy/skills/memory-gate/scripts/embed_ollama.py')
    env.setdefault("MG_EMBED_MODEL", "bge-m3")
    env.setdefault("MG_OLLAMA_URL", "http://127.0.0.1:11434")
    # Single source of truth: RETRIEVAL.json (see mg_tune.py)
    _rc = os.path.join(os.path.dirname(HERE), "RETRIEVAL.json")
    if os.path.isfile(_rc):
        _r = json.load(open(_rc, encoding="utf-8"))
        for _k in ("MEMORY_GATE_EMBED_MIN_COS", "MEMORY_GATE_EMBED_MARGIN"):
            if _k in _r:
                env.setdefault(_k, str(_r[_k]))
    p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", env=env)
    reqs = [
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call",
         "params":{"name":tool_name,"arguments":args}},
    ]
    p.stdin.write("\n".join(json.dumps(r, ensure_ascii=False) for r in reqs) + "\n")
    p.stdin.flush(); p.stdin.close()
    out, err = p.communicate(timeout=120)
    for line in out.splitlines():
        try: r = json.loads(line)
        except Exception: continue
        if r.get("id") == 2:
            res = r.get("result", r)
            txt = res.get("content",[{}])[0].get("text","{}")
            try: return json.loads(txt)
            except Exception: return {"raw": txt}
    return {"error": (err or "")[:300] or "no response"}


def brief(o, verbose=False):
    if "error" in o: return "ERROR: " + str(o["error"])[:200]
    if "hits" in o:
        out = {"returned": o.get("returned"),
               "hits":[{"id":h.get("id"),"state":h.get("state"),
                        "content":(h.get("content") or "")[:120]}
                       for h in o.get("hits",[])]}
        if verbose:
            # Distinguish which gate rejected a zero/low result (Marvis review).
            h = (o.get("match_mode") or {}).get("hybrid") or {}
            out["gate"] = {k: h.get(k) for k in
                           ("backend","semantic","min_cos","min_margin","top_score",
                            "top2_score","margin","gate_applied","margin_rejected",
                            "cos_rejected","reason","margin_basis","semantic_attempted",
                            "embed_error","primary_hits") if k in h}
        return json.dumps(out, ensure_ascii=False)
    if "proposal_id" in o: return "PROPOSAL %s %s" % (o.get("proposal_id"), o.get("status"))
    if "status" in o and "memory_id" in o: return "APPROVED memory %s" % o.get("memory_id")
    return json.dumps(o, ensure_ascii=False)[:600]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    s = sub.add_parser("search"); s.add_argument("query"); s.add_argument("--session", default="marvis")
    s.add_argument("--agent", default="marvis")
    s.add_argument("--verbose", action="store_true", help="show which retrieval gate rejected a result")
    p = sub.add_parser("propose"); p.add_argument("target"); p.add_argument("content")
    p.add_argument("--source", default="marvis-user"); p.add_argument("--agent", default="marvis")
    a = sub.add_parser("approve"); a.add_argument("proposal_id", type=int); a.add_argument("--by", default="marvis-reviewer")
    b = sub.add_parser("broadcast"); b.add_argument("--since", type=int, default=0)
    b.add_argument("--limit", type=int, default=20); b.add_argument("--tail", type=int, default=0)
    b.add_argument("--no-verify", action="store_true")
    cv = sub.add_parser("conversation"); cv.add_argument("query")
    # NOTE: conversation.search's `session` is a conversation.db session_uid,
    # NOT the caller's session label. Default None = no filter; passing a
    # wrong label used to silently return 0 with ok=true (false green).
    cv.add_argument("--session-uid", default=None,
                    help="conversation.db session_uid (NOT your chat session name)")
    cv.add_argument("--limit", type=int, default=5)
    kn = sub.add_parser("knowledge"); kn.add_argument("query")
    kn.add_argument("--id", default=None); kn.add_argument("--mode", default="search")
    kn.add_argument("--limit", type=int, default=5)
    ns = ap.parse_args()
    if ns.cmd == "status":
        print(brief(call("health.check", {})))
    elif ns.cmd == "search":
        # caller is recorded on the injection-ledger row; agent alone only
        # selects the policy rule. Pass both so audit attribution is accurate.
        print(brief(call("memory.search", {"query":ns.query,"session":ns.session,
                                           "agent":ns.agent,"caller":ns.agent}),
                    verbose=ns.verbose))
    elif ns.cmd == "propose":
        print(brief(call("memory.propose", {"target":ns.target,"content":ns.content,
                                            "source":ns.source,"proposed_by":ns.agent})))
    elif ns.cmd == "approve":
        print(brief(call("memory.approve", {"proposal_id":ns.proposal_id,"approved_by":ns.by})))
    elif ns.cmd == "broadcast":
        o = call("memory.admin", {"action":"broadcast_list","since":ns.since,
                                  "limit":ns.limit,"tail":ns.tail or None,
                                  "verify":not ns.no_verify})
        if o.get("error"):
            print(json.dumps(o, ensure_ascii=False)[:600]); return
        for r in o.get("records") or []:
            print("#%s %s [%s] %s :: changed=%s" %
                  (r.get("seq"), r.get("ts"), r.get("version"), r.get("title"),
                   ",".join(r.get("changed") or []) or "-"))
        print("BROADCASTS total=%s head_seq=%s head=%s unread=%s returned=%s chain_verified=%s" %
              (o.get("total"), o.get("head_seq"), str(o.get("head_chain_hash"))[:16],
               o.get("unread"), o.get("returned"), o.get("chain_verified")))
        if o.get("chain_issues"):
            print("ISSUES " + json.dumps(o["chain_issues"], ensure_ascii=False)[:400])
    elif ns.cmd == "conversation":
        args = {"query":ns.query,"agent":"marvis","limit":ns.limit}
        if ns.session_uid:
            args["session"] = ns.session_uid
        o = call("conversation.search", args)
        if o.get("error"):
            print(json.dumps(o, ensure_ascii=False)[:600])
        else:
            print(json.dumps(o, ensure_ascii=False, indent=2)[:2000])
    elif ns.cmd == "knowledge":
        args = {"query":ns.query,"mode":ns.mode,"limit":ns.limit,"agent":"marvis"}
        if ns.id: args["id"] = ns.id
        o = call("knowledge.search", args)
        if o.get("error"):
            print(json.dumps(o, ensure_ascii=False)[:600])
        else:
            print(json.dumps(o, ensure_ascii=False, indent=2)[:2000])


if __name__ == "__main__":
    main()

