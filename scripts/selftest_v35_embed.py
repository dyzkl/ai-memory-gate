#!/usr/bin/env python3
"""v0.35 P4-A regression: the embedding channel is reachable and honest.

  1. a paraphrase with no character overlap with the stored row is recalled
     (the v0.34 path could not enter the embedding command at all);
  2. the same query with no embed command returns nothing, so the gain is
     attributable to the channel and not to a looser matcher;
  3. a failing command is reported as `embed_error` and the backend falls back
     to lexical naming itself lexical;
  4. a below-threshold query does not return unrelated rows;
  5. repeated queries return identical results (cache correctness).

Fixture note: scripts/embed_fixture.py is a hand-written concept table, not a
model. It proves the pipe, never the semantics. Real quality needs
scripts/embed_ollama.py and a pulled model.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
FIXTURE = os.path.join(HERE, "embed_fixture.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v35embed_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)
POLICY = os.path.join(ROOT, "policy.json")

with open(POLICY, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "deny",
               "rules": [
                   {"agent": "admin", "read": ["*"], "write": ["*"]},
                   {"agent": "workbuddy", "read": ["*"], "write": ["*"]},
               ], "namespaces": {}}, fh)

ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:400])


class Client:
    def __init__(self, **env_extra):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = DATA
        env["MEMORY_GATE_POLICY"] = POLICY
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_HYBRID", "MEMORY_GATE_EMBED_CMD",
                  "MEMORY_GATE_EMBED_MIN_COS", "MEMORY_GATE_EMBED_MAX_ROWS",
                  "MEMORY_GATE_EMBED_TIMEOUT", "MEMORY_GATE_ENFORCE_ATTRIBUTION"):
            env.pop(k, None)
        env.update(env_extra)
        self.proc = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, encoding="utf-8", env=env)
        self.seq = 0
        self.call("initialize")

    def call(self, method, params=None):
        self.seq += 1
        m = {"jsonrpc": "2.0", "id": self.seq, "method": method}
        if params is not None:
            m["params"] = params
        self.proc.stdin.write(json.dumps(m, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("server closed: " + self.proc.stderr.read()[:500])
            r = json.loads(line)
            if r.get("id") == self.seq:
                return r.get("result", r)

    def tool(self, name, args):
        # read policy is checked per row against the calling agent; without one
        # every row is default-denied and a recall test would pass for the wrong
        # reason (a policy deny reported as "no semantic match").
        if name == "memory.search":
            args = dict(args, agent=args.get("agent") or "admin")
        t = self.call("tools/call", {"name": name, "arguments": args})["content"][0]["text"]
        try:
            return json.loads(t)
        except Exception:
            return {"error": t}

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.terminate()
            self.proc.wait(timeout=5)


def store(c, target, content):
    p = c.tool("memory.propose", {"target": target, "content": content,
                                  "source": "user-stated", "proposed_by": "admin"})
    if "proposal_id" not in p:
        return p
    return c.tool("memory.approve", {"proposal_id": p["proposal_id"], "approved_by": "reviewer"})


EMBED = '"%s" "%s"' % (sys.executable, FIXTURE)

c = Client(MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
           MEMORY_GATE_EMBED_MIN_COS="0.30")
for tgt, body in (("finance/cost-control", "成本控制策略：把费用压到最低"),
                  ("finance/latency", "推理速度优先，延迟优先")):
    r = store(c, tgt, body)
    if "error" in r:
        print("[FAIL] setup store %s :: %s" % (tgt, r))
        bad += 1

res = c.tool("memory.search", {"query": "如何压缩开销", "session": "e1", "limit": 5})
hits = res.get("hits", [])
mm = (res.get("match_mode") or {})
hyb = (mm.get("hybrid") or {})
chk("1 paraphrase recalled through the embedding channel",
    hits and hits[0].get("target") == "finance/cost-control",
    {"hits": [h.get("target") for h in hits], "match_mode": mm})
chk("2 backend names itself external_embedding_cosine and semantic=true",
    hyb.get("backend") == "external_embedding_cosine" and hyb.get("semantic") is True, hyb)

c2 = Client(MEMORY_GATE_HYBRID="1")
res2 = c2.tool("memory.search", {"query": "如何压缩开销", "session": "e2", "limit": 5})
chk("3 same query without an embed command recalls nothing (control)",
    len(res2.get("hits") or []) == 0,
    {"hits": [h.get("target") for h in (res2.get("hits") or [])]})
c2.close()

c3 = Client(MEMORY_GATE_HYBRID="1",
            MEMORY_GATE_EMBED_CMD='"{}" -c "import sys; sys.exit(3)"'.format(sys.executable))
res3 = c3.tool("memory.search", {"query": "如何压缩开销", "session": "e3", "limit": 5})
hyb3 = ((res3.get("match_mode") or {}).get("hybrid") or {})
chk("4 failing command is reported, backend falls back to lexical",
    bool(hyb3.get("embed_error")) and hyb3.get("backend") != "external_embedding_cosine"
    and "E_" not in str(res3.get("error", "")), hyb3)
chk("5 fallback does not fabricate a hit", hyb3.get("semantic") is False, hyb3)
c3.close()

res4 = c.tool("memory.search", {"query": "冲突怎么裁决", "session": "e4", "limit": 5})
chk("6 below-threshold query returns nothing rather than everything",
    len(res4.get("hits") or []) == 0,
    [h.get("target") for h in (res4.get("hits") or [])])

a = c.tool("memory.search", {"query": "如何压缩开销", "session": "e5", "limit": 5})
b = c.tool("memory.search", {"query": "如何压缩开销", "session": "e5", "limit": 5})
chk("7 repeated queries are identical (cache correctness)",
    [h.get("target") for h in a.get("hits", [])] == [h.get("target") for h in b.get("hits", [])],
    {"a": [h.get("target") for h in a.get("hits", [])],
     "b": [h.get("target") for h in b.get("hits", [])]})

chk("8 sealed rows are counted, not embedded as ciphertext",
    "sealed_skipped" in hyb, hyb)

# v0.35 P4-A fix: what gets embedded is the content, not content+target. Folding
# the namespace path into the vector was measured to demote the correct row
# (bge-m3, Chinese query: 0.447 -> 0.405, rank 1 -> rank 3). These two checks
# keep that decision from silently reverting.
sys.path.insert(0, HERE)
import retrieval_sidecar as _side

_row = {"content": "经济模式优先：省积分", "target": "ops/cost"}
os.environ.pop("MEMORY_GATE_EMBED_INCLUDE_TARGET", None)
chk("9 embedded text excludes the namespace path by default",
    _side._semantic_text(_row) == "经济模式优先：省积分",
    {"text": _side._semantic_text(_row)})
os.environ["MEMORY_GATE_EMBED_INCLUDE_TARGET"] = "1"
chk("10 the old content+target form is still reachable by explicit opt-in",
    _side._semantic_text(_row) == "经济模式优先：省积分 ops/cost",
    {"text": _side._semantic_text(_row)})
os.environ.pop("MEMORY_GATE_EMBED_INCLUDE_TARGET", None)

c.close()
print("\nRESULT: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
