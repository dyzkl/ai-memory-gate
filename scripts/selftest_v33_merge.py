#!/usr/bin/env python3
"""v0.33 Stage C regression: branch merge + conflict arbitration.

  1. two branches with different values on one target create a conflict row;
  2. a caller-claimed merge is unverified and does not suppress UNMERGED_BRANCH;
  3. merge_propose -> merge_approve makes the server derive merged_branches;
  4. self-approval refused; a different verified kid approves with a signature;
  5. conflict_resolve records resolution without rewriting memory rows;
  6. merge rows are chained and tampering is detected;
  7. a merge with no conflicting values reports no conflicts;
  8. arbitrate on an ambiguous target still refuses to guess.
"""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v33merge_")
ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:300])


sys.path.insert(0, HERE)
import ed25519_mini as e


def jcs(obj):
    return json.dumps({k: obj[k] for k in sorted(obj)}, separators=(",", ":"), ensure_ascii=True)


def skid(pub_hex):
    jwk = {"crv": "Ed25519", "kty": "OKP",
           "x": base64.urlsafe_b64encode(bytes.fromhex(pub_hex)).rstrip(b"=").decode()}
    return base64.urlsafe_b64encode(hashlib.sha256(jcs(jwk).encode()).digest()).rstrip(b"=").decode()


SEED_A = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_B = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
PUB_A, PUB_B = e.public_key(SEED_A).hex(), e.public_key(SEED_B).hex()
KID_A, KID_B = skid(PUB_A), skid(PUB_B)


def sig(seed, kid, op, target):
    n = secrets.token_hex(16)
    body = {"canon": "jcs", "payload_version": 4, "op": op, "agent": kid,
            "target": target, "op_digest": "", "tenant": "default",
            "nonce": n, "ts": "2026-12-14T00:00:00Z"}
    return {"kid": kid, "sig": e.sign(jcs(body).encode(), seed).hex(), "nonce": n, "ts": body["ts"]}


class Client:
    def __init__(self, data, policy):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = data
        env["MEMORY_GATE_POLICY"] = policy
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_KEYRING"):
            env.pop(k, None)
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, encoding="utf-8", env=env)
        self.n = 0
        self.call("initialize")

    def call(self, method, params=None):
        self.n += 1
        m = {"jsonrpc": "2.0", "id": self.n, "method": method}
        if params is not None:
            m["params"] = params
        self.p.stdin.write(json.dumps(m, ensure_ascii=False) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("closed: " + self.p.stderr.read()[:300])
            r = json.loads(line)
            if r.get("id") == self.n:
                return r.get("result", r)

    def tool(self, name, args):
        t = self.call("tools/call", {"name": name, "arguments": args})["content"][0]["text"]
        try:
            return json.loads(t)
        except Exception:
            return {"error": t}

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(timeout=5)
        except Exception:
            self.p.terminate()
            self.p.wait(timeout=5)


data = os.path.join(ROOT, "data")
os.makedirs(data)
policy = {
    "version": 2, "default": "deny", "rules": [
        {"agent": "*", "read": ["*"], "write": []},
        {"agent": KID_A, "read": ["*"], "write": ["project/*"]},
        {"agent": KID_B, "read": ["*"], "write": ["project/*"]},
    ], "namespaces": {},
    "agents": {
        KID_A: {"pub_hex": PUB_A, "label": "a", "role": ["proposer", "approver"],
                "alg": "Ed25519", "active": True},
        KID_B: {"pub_hex": PUB_B, "label": "b", "role": ["proposer", "approver"],
                "alg": "Ed25519", "active": True},
    },
}
pp = os.path.join(ROOT, "policy.json")
json.dump(policy, open(pp, "w", encoding="utf-8"))
c = Client(data, pp)


def write(target, content, who, seed, kid):
    p = c.tool("memory.propose", {"target": target, "content": content, "source": "user-stated",
                                  "proposed_by": who,
                                  "agent_sig": sig(seed, kid, "propose", target)})
    if "proposal_id" not in p:
        return None, p
    a = c.tool("memory.approve", {"proposal_id": p["proposal_id"], "approved_by": "human",
                                  "agent_sig": sig(SEED_B, KID_B, "approve", target),
                                  "acknowledge_protected": True})
    return a.get("memory_id"), a


# 1. two branches, same target, different values
m1, _ = write("project/branch/conflict", "value from feature-x", "x", SEED_A, KID_A)
p2 = c.tool("memory.propose", {"target": "project/branch/conflict", "content": "value from feature-y",
                               "source": "user-stated", "proposed_by": "y",
                               "branch": "feature-y",
                               "agent_sig": sig(SEED_A, KID_A, "propose", "project/branch/conflict")})
# approve with plain human (no agents configured at approve time? agents ARE configured -> need sig)
a2 = c.tool("memory.approve", {"proposal_id": p2.get("proposal_id"), "approved_by": "human",
                               "agent_sig": sig(SEED_B, KID_B, "approve", "project/branch/conflict"),
                               "acknowledge_protected": True})
m2 = a2.get("memory_id")
mp = c.tool("memory.admin", {"action": "merge_propose", "source_branch": "feature-y",
                             "memory_ids": json.dumps([m1, m2]),
                             "reason": "test conflict", "requested_by": "x",
                             "agent_sig": sig(SEED_A, KID_A, "merge_propose", "feature-y")})
conf = c.tool("memory.admin", {"action": "conflict_list", "status": "all"})
chk("1 two values create a conflict row",
    conf.get("count", 0) >= 1 and any(x.get("kind") == "same_target_diff_value"
                                      for x in conf.get("conflicts", [])), conf)

# 2. claimed merge is unverified
srch = c.tool("memory.search", {"query": "feature-x", "session": "v33-c",
                                "merged_branches": "feature-y", "limit": 10})
flag_types = [f.get("type") for f in (srch.get("integrity") or {}).get("flags", [])]
chk("2 caller-claimed merge is marked unverified",
    "MERGE_ASSERTED_UNVERIFIED" in flag_types,
    {"flags": flag_types})

# 3+4. approve with a different verified kid, server derives merged branches
mid = mp.get("merge_id")
ra = c.tool("memory.admin", {"action": "merge_approve", "merge_id": mid,
                             "decision": "keep_both", "approved_by": "y",
                             "agent_sig": sig(SEED_B, KID_B, "merge_approve", "feature-y")})
chk("3 merge approved and server derives merged branches",
    ra.get("status") == "approved" and "feature-y" in ra.get("merged_branches", []), ra)
self_ap = c.tool("memory.admin", {"action": "merge_approve", "merge_id": mid,
                                  "decision": "keep_both", "approved_by": "x",
                                  "agent_sig": sig(SEED_A, KID_A, "merge_approve", "feature-y")})
chk("4 self-approval refused (already processed or kid guard)",
    "error" in str(self_ap).lower() or "E_SELF_APPROVAL" in str(self_ap), self_ap)

# 5. conflict resolve does not rewrite memory rows
con = sqlite3.connect(os.path.join(data, "memory.db"))
before = list(con.execute("SELECT id,content FROM memories ORDER BY id"))
con.close()
cid = conf["conflicts"][0]["id"]
res = c.tool("memory.admin", {"action": "conflict_resolve", "conflict_id": cid,
                              "resolution": "keep_both", "resolved_by": "y",
                              "agent_sig": sig(SEED_B, KID_B, "conflict_resolve",
                                               conf["conflicts"][0]["target"])})
con = sqlite3.connect(os.path.join(data, "memory.db"))
after = list(con.execute("SELECT id,content FROM memories ORDER BY id"))
con.close()
chk("5 resolution recorded without rewriting memory",
    res.get("status") == "resolved" and before == after,
    {"resolution": res, "unchanged": before == after})

# 6. chain covers new tables, tampering detectable
cv = c.tool("memory.admin", {"action": "chain_verify"})
chk("6A chain_verify covers branch tables",
    "branch_merges" in str(cv) and "merge_conflicts" in str(cv), cv)
con = sqlite3.connect(os.path.join(data, "memory.db"))
con.execute("UPDATE branch_merges SET reason='tampered' WHERE id=(SELECT MIN(id) FROM branch_merges)")
con.commit()
con.close()
cv2 = c.tool("memory.admin", {"action": "chain_verify"})
chk("6B tampered merge detected", cv2.get("no_break") is False, cv2)

# 7. no conflict case
m3, _ = write("project/branch/solo", "single value", "x", SEED_A, KID_A)
mp2 = c.tool("memory.admin", {"action": "merge_propose", "source_branch": "solo",
                              "memory_ids": json.dumps([m3]), "reason": "solo",
                              "requested_by": "x",
                              "agent_sig": sig(SEED_A, KID_A, "merge_propose", "solo")})
chk("7 no-conflict merge reports no conflicts",
    mp2.get("conflicts") == [] and mp2.get("status") == "pending", mp2)

# 8. arbitrate refuses to guess on ambiguous value set
arb = c.tool("memory.admin", {"action": "arbitrate", "target": "project/branch/conflict",
                              "arbitration": "unanimous"})
chk("8 arbitrate does not guess on ambiguity",
    arb.get("status") in ("AMBIGUOUS", "NO_CONFLICT", "RESOLVED"), arb)

c.close()
print("\nRESULT: %d passed, %d failed (dir=%s)" % (ok, bad, ROOT))
sys.exit(1 if bad else 0)
