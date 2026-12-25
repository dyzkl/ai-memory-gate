#!/usr/bin/env python3
"""v0.34 P1 regression: derivation audits and taint-aware recall.

  1. a dangling citation is recorded as a flag, not silently accepted;
  2. under strict_derivation it is refused instead of recorded;
  3. a citation to a hard-erased row is flagged (citing it would revive it);
  4. a parent the proposer may not read is flagged as laundering;
  5. a pre-existing ancestry cycle is detected (path-scoped, so a diamond is not);
  6. taint propagates parent -> child -> grandchild at write time;
  7. recall names the tainted rows and says they authorise nothing;
  8. strict_taint withholds them and the answer abstains instead of speaking.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v34prov_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)
POLICY = os.path.join(ROOT, "policy.json")
with open(POLICY, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "deny",
               "rules": [
                   {"agent": "admin", "read": ["*"], "write": ["*"]},
                   {"agent": "writer", "read": ["project/*"], "write": ["project/*"]},
               ],
               "namespaces": {}}, fh)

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
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_KEYRING",
                  "MEMORY_GATE_HYBRID", "MEMORY_GATE_STRICT_DERIVATION",
                  "MEMORY_GATE_STRICT_TAINT"):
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


def flags(res):
    return " ".join(str(f) for f in (res.get("flags") or []))


def store(c, target, content, source="user-stated", who="admin", derived=None):
    args = {"target": target, "content": content, "source": source, "proposed_by": who}
    if derived is not None:
        args["derived_from"] = str(derived)
    p = c.tool("memory.propose", args)
    if "proposal_id" not in p:
        return {"_propose": p}
    a = c.tool("memory.approve", {"proposal_id": p["proposal_id"], "approved_by": "reviewer",
                                  "acknowledge_untrusted": True,
                                  "acknowledge_protected": True,
                                  "acknowledge_suspicious": True})
    a["_propose"] = p
    return a


# 1. dangling citation is flagged, not refused (v0.16 contract kept)
c = Client()
r1 = c.tool("memory.propose", {"target": "project/prov/one", "content": "引用不存在的父条目示例",
                               "source": "user-stated", "proposed_by": "admin",
                               "derived_from": "999999"})
chk("1 dangling citation is flagged", "DERIVATION_DANGLING" in flags(r1) and "proposal_id" in r1,
    {"flags": r1.get("flags"), "keys": list(r1)[:8]})

# 3. citation to a hard-erased row
gone = store(c, "project/prov/gone", "即将被硬删除的条目 ZZPROVGONE")
c.tool("memory.admin", {"action": "forget", "memory_id": gone["memory_id"],
                        "mode": "hard", "reason": "v34 provenance check"})
r3 = c.tool("memory.propose", {"target": "project/prov/three", "content": "引用已擦除条目的示例",
                               "source": "user-stated", "proposed_by": "admin",
                               "derived_from": str(gone["memory_id"])})
chk("3 citation to an erased row is flagged",
    "DERIVATION_ERASED" in flags(r3) or "DERIVATION_DANGLING" in flags(r3),
    {"flags": r3.get("flags")})

# 4. a parent the proposer may not read is laundering
secret = store(c, "secret/prov/parent", "机密父条目 ZZPROVSECRET", who="admin")
r4 = c.tool("memory.propose", {"target": "project/prov/four", "content": "从机密条目派生的摘要",
                               "source": "user-stated", "proposed_by": "writer",
                               "derived_from": str(secret["memory_id"])})
chk("4 unreadable parent is flagged as laundering", "DERIVATION_UNREADABLE" in flags(r4),
    {"flags": r4.get("flags")})

# 5. pre-existing ancestry cycle (injected the way an import could)
a = store(c, "project/prov/a", "环状条目 A ZZCYCLEA")
b = store(c, "project/prov/b", "环状条目 B ZZCYCLEB")
import sqlite3
con = sqlite3.connect(os.path.join(DATA, "memory.db"))
con.create_function("seal_ok", 0, lambda: 1, deterministic=True)  # simulate an import-side write
con.execute("UPDATE memories SET derived_from=? WHERE id=?", (str(b["memory_id"]), a["memory_id"]))
con.execute("UPDATE memories SET derived_from=? WHERE id=?", (str(a["memory_id"]), b["memory_id"]))
con.commit()
con.close()
r5 = c.tool("memory.propose", {"target": "project/prov/five", "content": "引用环状祖先的示例",
                               "source": "user-stated", "proposed_by": "admin",
                               "derived_from": str(a["memory_id"])})
chk("5 ancestry cycle is detected", "DERIVATION_CYCLE" in flags(r5), {"flags": r5.get("flags")})
c.close()

# 2. strict mode refuses instead of recording
c_s = Client(MEMORY_GATE_STRICT_DERIVATION="1")
r2 = c_s.tool("memory.propose", {"target": "project/prov/two", "content": "严格模式下引用不存在的父条目",
                                 "source": "user-stated", "proposed_by": "admin",
                                 "derived_from": "999999"})
chk("2 strict_derivation refuses a dangling citation",
    "E_DERIVATION" in str(r2.get("error", r2)) and "proposal_id" not in r2, r2)
c_s.close()

# 6. taint propagates down the chain at write time
c6 = Client()
parent = store(c6, "project/prov/taint-parent", "外部抓取的可疑说法 ZZTaintRoot", source="web-scrape")
child = store(c6, "project/prov/taint-child", "由可疑说法总结的结论 ZZTaintChild",
              derived=parent["memory_id"])
grand = store(c6, "project/prov/taint-grand", "由结论再总结的规则 ZZTaintGrand",
              derived=child["memory_id"])
ci, gi = (child.get("impact") or {}), (grand.get("impact") or {})
chk("6 taint propagates parent -> child -> grandchild",
    ci.get("taint") == "untrusted" and gi.get("taint") == "untrusted"
    and str(ci.get("taint_inherited_from")) == str(parent["memory_id"]),
    {"child": ci.get("taint"), "from": ci.get("taint_inherited_from"),
     "grand": gi.get("taint")})

# 7. recall names the tainted rows
r7 = c6.tool("memory.search", {"query": "ZZTaintChild", "session": "p1-recall",
                               "agent": "admin"})
taint7 = r7.get("taint") or {}
chk("7 recall names tainted rows and denies authorisation",
    taint7.get("authorises_nothing") is True
    and str(child["memory_id"]) in [str(x) for x in taint7.get("ids", [])],
    {"taint": taint7, "hits": [h.get("id") for h in r7.get("hits", [])]})

# 8. strict_taint withholds and abstains
r8 = c6.tool("memory.search", {"query": "ZZTaintGrand", "session": "p1-strict",
                               "agent": "admin", "strict_taint": True})
taint8 = r8.get("taint") or {}
chk("8 strict_taint withholds the row and abstains",
    taint8.get("strict") is True and not r8.get("hits")
    and (r8.get("abstention") or {}).get("reason") == "HIGH_TAINT_ONLY",
    {"taint": taint8, "hits": r8.get("hits"), "abstention": r8.get("abstention")})
c6.close()

print("RESULT: %d passed, %d failed" % (ok, bad))
sys.exit(0 if bad == 0 else 1)
