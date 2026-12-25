"""Dump the full hybrid payload for one query to check candidate/vector alignment."""
import json
import os
import subprocess
import sys
import tempfile

SCRIPTS = os.path.expanduser("~/.workbuddy/skills/memory-gate/scripts")
ROOT = tempfile.mkdtemp(prefix="mgate_dbg_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA)
POL = os.path.join(ROOT, "policy.json")
with open(POL, "w", encoding="utf-8") as f:
    json.dump({"version": 2, "default": "deny",
               "rules": [{"agent": "admin", "read": ["*"], "write": ["*"]}],
               "namespaces": {}}, f)

env = dict(os.environ)
for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL", "MEMORY_GATE_VAULT_KEY"):
    env.pop(k, None)
env.update({
    "MEMORY_GATE_DATA_DIR": DATA, "MEMORY_GATE_POLICY": POL, "MEMORY_GATE_HYBRID": "1",
    "MEMORY_GATE_EMBED_CMD": '"%s" "%s"' % (sys.executable, os.path.join(SCRIPTS, "embed_ollama.py")),
    "MEMORY_GATE_EMBED_MIN_COS": os.environ.get("E2E_MIN_COS", "0.40"),
    "MG_OLLAMA_URL": "http://127.0.0.1:11436",
    "MG_EMBED_MODEL": os.environ.get("E2E_MODEL", "bge-m3"),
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
            raise RuntimeError(p.stderr.read()[:400])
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
for tgt, body in [("ops/cost", "经济模式优先：省积分，压低单价"),
                  ("ops/speed", "高性能模式：优先速度，不计成本"),
                  ("ops/security", "密钥与签名分离，外部审批")]:
    pr = tool("memory.propose", {"target": tgt, "content": body, "source": "user-stated",
                                 "proposed_by": "admin"})
    tool("memory.approve", {"proposal_id": pr.get("proposal_id"), "approved_by": "admin"})

for q in ["谁有最终决定权", "为什么响应这么慢", "怎么少花钱"]:
    r = tool("memory.search", {"query": q, "session": "dbg", "limit": 3})
    print("QUERY", q)
    print("  hits:", [(h.get("target"), round(float(h.get("score") or 0), 4)) for h in r.get("hits", [])])
    print("  match_mode:", json.dumps(r.get("match_mode"), ensure_ascii=False)[:900])
p.stdin.close()
p.wait(timeout=15)
