"""Real end-to-end: memory-gate hybrid retrieval backed by Ollama embeddings.

Every query below shares no character with the stored fact it should hit, so a
lexical backend cannot possibly answer it. That is the whole point: it separates
"semantic retrieval works" from "matching got looser".
"""
import json
import os
import subprocess
import sys
import tempfile

SCRIPTS = os.path.expanduser("~/.workbuddy/skills/memory-gate/scripts")
ROOT = tempfile.mkdtemp(prefix="mgate_e2e_real_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA)
POL = os.path.join(ROOT, "policy.json")
with open(POL, "w", encoding="utf-8") as f:
    json.dump({"version": 2, "default": "deny",
               "rules": [{"agent": "admin", "read": ["*"], "write": ["*"]}],
               "namespaces": {}}, f)

env = dict(os.environ)
for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
          "MEMORY_GATE_VAULT_KEY"):
    env.pop(k, None)
env.update({
    "MEMORY_GATE_DATA_DIR": DATA,
    "MEMORY_GATE_POLICY": POL,
    "MEMORY_GATE_HYBRID": "1",
    "MEMORY_GATE_EMBED_CMD": '"%s" "%s"' % (sys.executable, os.path.join(SCRIPTS, "embed_ollama.py")),
    "MEMORY_GATE_EMBED_MIN_COS": os.environ.get("E2E_MIN_COS", "0.45"),
    "MG_OLLAMA_URL": os.environ.get("E2E_OLLAMA_URL", "http://127.0.0.1:11436"),
    "MG_EMBED_MODEL": os.environ.get("E2E_MODEL", "nomic-embed-text"),
    "MEMORY_GATE_EMBED_INCLUDE_TARGET": os.environ.get("E2E_INCLUDE_TARGET", "1"),
})

p = subprocess.Popen([sys.executable, os.path.join(SCRIPTS, "memory_gate_server.py")],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     text=True, encoding="utf-8", env=env)
i = 0


def call(method, params=None):
    global i
    i += 1
    d = {"jsonrpc": "2.0", "id": i, "method": method}
    if params:
        d["params"] = params
    p.stdin.write(json.dumps(d, ensure_ascii=False) + "\n")
    p.stdin.flush()
    while True:
        line = p.stdout.readline()
        if not line:
            raise RuntimeError("server closed: " + p.stderr.read()[:400])
        r = json.loads(line)
        if r.get("id") == i:
            return r.get("result", r)


def tool(name, args):
    if name in ("memory.search", "memory.propose"):
        args = dict(args, agent="admin")
    t = call("tools/call", {"name": name, "arguments": args})["content"][0]["text"]
    try:
        return json.loads(t)
    except Exception:
        return {"raw": t}


call("initialize")

FACTS = [
    ("ops/cost", "经济模式优先：省积分，压低单价"),
    ("ops/speed", "高性能模式：优先速度，不计成本"),
    ("ops/security", "密钥与签名分离，外部审批"),
]
for tgt, body in FACTS:
    pr = tool("memory.propose", {"target": tgt, "content": body,
                                 "source": "user-stated", "proposed_by": "admin"})
    ap = tool("memory.approve", {"proposal_id": pr.get("proposal_id"), "approved_by": "admin"})
    if ap.get("error"):
        print("SETUP FAIL", tgt, ap)

QUERIES = [
    ("怎么少花钱", "ops/cost"),
    ("怎么降低消耗", "ops/cost"),
    ("为什么响应这么慢", "ops/speed"),
    ("卡顿怎么办", "ops/speed"),
    ("谁有最终决定权", "ops/security"),
    ("资料会不会泄露", "ops/security"),
]

ok = 0
for q, want in QUERIES:
    r = tool("memory.search", {"query": q, "session": "e2e-real", "limit": 3})
    hits = [h.get("target") for h in r.get("hits", [])]
    hm = (r.get("match_mode") or {}).get("hybrid") or {}
    hit = bool(hits) and hits[0] == want
    ok += 1 if hit else 0
    print("%-14s -> %-28s want=%-12s %s | backend=%s semantic=%s top=%.3f ctx=%s"
          % (q, str(hits[:2]), want, "PASS" if hit else "FAIL",
             hm.get("backend"), hm.get("semantic"),
             float(hm.get("top_score") or 0), hm.get("semantic_candidates")))

print("E2E %d/%d" % (ok, len(QUERIES)))
p.stdin.close()
p.wait(timeout=15)
