#!/usr/bin/env python3
"""v0.35 P4-C regression: ambiguity is found, then actually decided.

  1. two live rows with the same target and different values register as one
     `ambiguous_branch` conflict (v0.33 could only get a conflict out of a merge
     proposal, so a non-merging store had nothing to decide);
  2. scanning again is idempotent - no duplicate rows;
  3. keep_left closes the losing row with valid_to + superseded_by, so the
     current view becomes unambiguous rather than merely labelled;
  4. the closed row is still readable as history (SUPERSEDED), nothing deleted;
  5. after deciding, a rescan reports no ambiguity for that target;
  6. `defer` keeps the conflict open as 'deferred' and changes no row;
  7. free-text resolutions keep the v0.33 meaning: status only, rows intact.

Check 7 is the backward-compatibility guard: existing callers pass prose.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v35arb_")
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
    def __init__(self):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = DATA
        env["MEMORY_GATE_POLICY"] = POLICY
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_HYBRID", "MEMORY_GATE_EMBED_CMD",
                  "MEMORY_GATE_ENFORCE_ATTRIBUTION"):
            env.pop(k, None)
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
        if name == "memory.search":
            args = dict(args, agent=args.get("agent") or "admin")
        t = self.call("tools/call", {"name": name, "arguments": args})["content"][0]["text"]
        try:
            return json.loads(t)
        except Exception:
            return {"error": t}

    def admin(self, payload):
        return self.tool("memory.admin", payload)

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


c = Client()
TGT = "model/policy/mode"
store(c, TGT, "经济模式：省积分优先")
store(c, TGT, "高性能模式：速度优先")

sc = c.admin({"action": "conflict_scan"})
chk("1 same target, different values registers one ambiguous conflict",
    sc.get("registered") == 1 and sc.get("ambiguous_targets") == 1, sc)

sc2 = c.admin({"action": "conflict_scan"})
chk("2 rescan is idempotent (no duplicate conflict rows)",
    sc2.get("registered") == 0 and sc2.get("already_open") == 1, sc2)

lst = c.admin({"action": "conflict_list", "status": "open"})
rows = lst.get("conflicts", [])
mine = [r for r in rows if r.get("target") == TGT]
chk("3 the conflict is listed with its kind and both ids",
    len(mine) == 1 and mine[0].get("kind") == "ambiguous_branch"
    and mine[0].get("left_id") and mine[0].get("right_id"), mine)
cid = mine[0]["id"]
left_id, right_id = mine[0]["left_id"], mine[0]["right_id"]

rs = c.admin({"action": "conflict_resolve", "conflict_id": cid,
              "resolution": "keep_left", "resolved_by": "reviewer"})
chk("4 keep_left closes the losing row and names both ids",
    rs.get("status") == "resolved" and rs.get("closed_ids") == [right_id]
    and rs.get("decision") == "keep_left", rs)

cur = c.tool("memory.search", {"query": "模式", "session": "s1", "limit": 10,
                               "target": TGT})
chk("5 the current view has one unambiguous row",
    len([h for h in cur.get("hits", []) if h.get("target") == TGT]) == 1,
    [h.get("id") for h in cur.get("hits", [])])

hist = c.tool("memory.search", {"query": "模式", "session": "s2", "limit": 10,
                                "target": TGT, "states": "ACTIVE,UNVERIFIED,SUPERSEDED"})
chk("6 the closed row is still readable as history (not deleted)",
    len([h for h in hist.get("hits", []) if h.get("target") == TGT]) == 2,
    [h.get("id") for h in hist.get("hits", [])])

after = c.admin({"action": "conflict_scan", "target": TGT})
chk("7 after deciding, the target is no longer ambiguous",
    after.get("ambiguous_targets") == 0, after)

# defer + free text on a fresh pair
TGT2 = "model/policy/budget"
store(c, TGT2, "预算上限 100")
store(c, TGT2, "预算上限 200")
c.admin({"action": "conflict_scan", "target": TGT2})
lst2 = c.admin({"action": "conflict_list", "status": "open", "target": TGT2})
cid2 = lst2["conflicts"][0]["id"]
before = c.tool("memory.search", {"query": "预算", "session": "s3", "limit": 10,
                                  "target": TGT2})["hits"]
df = c.admin({"action": "conflict_resolve", "conflict_id": cid2,
              "resolution": "defer", "resolved_by": "reviewer"})
after_rows = c.tool("memory.search", {"query": "预算", "session": "s4", "limit": 10,
                                     "target": TGT2})["hits"]
chk("8 defer keeps both rows and marks the conflict deferred",
    df.get("status") == "deferred" and df.get("closed_ids") == []
    and len(before) == len(after_rows) == 2, {"res": df, "rows": len(after_rows)})

df2 = c.admin({"action": "conflict_resolve", "conflict_id": cid2,
               "resolution": "人手看过，暂不动", "resolved_by": "reviewer"})
chk("9 free-text resolution keeps the v0.33 meaning: status only, rows intact",
    df2.get("decision") is None and df2.get("closed_ids") == []
    and "Only the conflict status changed" in str(df2.get("note", "")), df2)

c.close()
print("\nRESULT: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
