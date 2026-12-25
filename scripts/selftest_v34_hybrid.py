#!/usr/bin/env python3
"""v0.34 P0 regression: hybrid recall sidecar.

  1. hybrid off: a user-worded Chinese query misses (the v0.32 behaviour is real,
     so the improvement below cannot be a reporting artefact);
  2. hybrid on: the same query recalls model/policy/default;
  3. hybrid on: "技能怎么治理" recalls skill/policy/routing;
  4. an exact token query still returns its exact match first;
  5. match_mode names the retriever and never calls subword scoring "semantic";
  6. a novel bridge works only because aliases.json says so (data, not magic);
  7. a corrupt alias file degrades to defaults instead of failing the search;
  8. RRF ordering prefers the literal match over a newer gram-only row;
  9. hybrid off is identical to hybrid off (opt-in really is a no-op).
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v34hybrid_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)
ALIAS = os.path.join(ROOT, "aliases.json")
POLICY = os.path.join(ROOT, "policy.json")
with open(POLICY, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "allow", "rules": [], "namespaces": {}}, fh)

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
    def __init__(self, hybrid=False, aliases=None):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = DATA
        env["MEMORY_GATE_POLICY"] = POLICY
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_KEYRING",
                  "MEMORY_GATE_HYBRID", "MEMORY_GATE_ALIASES", "MEMORY_GATE_EMBED_CMD"):
            env.pop(k, None)
        if hybrid:
            env["MEMORY_GATE_HYBRID"] = "1"
        if aliases:
            env["MEMORY_GATE_ALIASES"] = aliases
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
                                  "source": "user-stated", "proposed_by": "writer"})
    pid = p.get("proposal_id")
    if not pid:
        raise RuntimeError("propose failed: " + str(p)[:300])
    a = c.tool("memory.approve", {"proposal_id": pid, "approved_by": "reviewer"})
    assert "memory_id" in a, a
    return a["memory_id"]


w = Client()
MODEL = store(w, "model/policy/default",
              "模型策略：hy4flash-free 0.00x为默认，额度触顶自动切hy4flash 0.03x；"
              "经济模式preMessageCompact开启。")
SKILL = store(w, "skill/policy/routing",
              "技能治理：涉及技能选择或体检一律先由skill-butler路由，禁止全量解锁。")
STRAT = store(w, "project/strategy/v41_params",
              "V4.1 参数锁定：ADX牛市阈值20、熊市阈值25；ATR止损乘数2.5。")
CHEAP = store(w, "project/hybrid/cheap", "省钱方案：切换到经济倍率规划。")
NOISE = store(w, "project/hybrid/noise", "经济观察：成本与折扣的说明。")
RENEW = store(w, "project/hybrid/renew", "季度复核：参数重校验已完成。")
w.close()


def targets(res):
    return [h.get("target") for h in res.get("hits", [])]


def search(c, q, **kw):
    args = {"query": q, "session": "v34-hybrid"}
    args.update(kw)
    return c.tool("memory.search", args)


# 1. baseline: the old path really does miss the user's wording
c_off = Client(hybrid=False)
r1 = search(c_off, "模型怎么省钱")
chk("1 hybrid off: user-worded query misses", "model/policy/default" not in targets(r1),
    {"targets": targets(r1), "abstain": r1.get("abstain_reasons")})

# 2. hybrid on: same query finds the model policy
c_on = Client(hybrid=True)
r2 = search(c_on, "模型怎么省钱")
chk("2 hybrid on: recalls model/policy/default", "model/policy/default" in targets(r2),
    {"targets": targets(r2), "hybrid": (r2.get("match_mode") or {}).get("hybrid")})

# 3. second vocabulary bridge
r3 = search(c_on, "技能怎么治理")
chk("3 hybrid on: recalls skill/policy/routing", "skill/policy/routing" in targets(r3),
    {"targets": targets(r3)})

# 4. exact token still wins
r4 = search(c_on, "ADX")
chk("4 exact-token query keeps its exact match first",
    bool(targets(r4)) and targets(r4)[0] == "project/strategy/v41_params",
    {"targets": targets(r4)})

# 5. honest reporting
mm = (r2.get("match_mode") or {})
hyb = mm.get("hybrid") or {}
chk("5 match_mode names the retriever and denies semantics",
    hyb.get("enabled") is True and hyb.get("semantic") is False
    and hyb.get("backend") == "char_bigram_idf_cosine" and mm.get("mode"),
    {"match_mode": mm})

# 6. a novel bridge exists only because the alias file says so
c_alias_before = Client(hybrid=True)
r6a = search(c_alias_before, "什么时候续期")
c_alias_before.close()
with open(ALIAS, "w", encoding="utf-8") as fh:
    json.dump({"续期": ["复核", "重校验"]}, fh, ensure_ascii=False)
c_alias_after = Client(hybrid=True, aliases=ALIAS)
r6b = search(c_alias_after, "什么时候续期")
c_alias_after.close()
chk("6 alias table is the only reason the bridge exists",
    "project/hybrid/renew" not in targets(r6a) and "project/hybrid/renew" in targets(r6b),
    {"before": targets(r6a), "after": targets(r6b)})

# 7. corrupt alias file degrades, does not break search
BAD = os.path.join(ROOT, "aliases-broken.json")
with open(BAD, "w", encoding="utf-8") as fh:
    fh.write("{not json at all")
c_bad = Client(hybrid=True, aliases=BAD)
r7 = search(c_bad, "模型怎么省钱")
c_bad.close()
chk("7 corrupt alias file falls back to defaults", "model/policy/default" in targets(r7),
    {"targets": targets(r7), "error": r7.get("error")})

# 8. RRF prefers the literal match over a newer gram-only row
r8 = search(c_on, "怎么省钱方案", limit=5)
t8 = targets(r8)
chk("8 RRF ranks the literal match above a newer gram-only row",
    t8 and t8[0] == "project/hybrid/cheap" and "project/hybrid/noise" in t8
    and NOISE > CHEAP,
    {"targets": t8, "cheap_id": CHEAP, "noise_id": NOISE})

# 9. opt-in is a no-op when unset
c_off2 = Client(hybrid=False)
r9a = search(c_off2, "模型怎么省钱")
r9b = search(c_off2, "怎么省钱方案", limit=5)
c_off2.close()
chk("9 hybrid off twice gives identical answers",
    targets(r9a) == targets(r1) and
    (r9b.get("match_mode") or {}).get("hybrid") is None,
    {"a": targets(r9a), "b": targets(r9b)})

c_on.close()

print("RESULT: %d passed, %d failed" % (ok, bad))
sys.exit(0 if bad == 0 else 1)
