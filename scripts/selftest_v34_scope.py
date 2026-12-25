#!/usr/bin/env python3
"""v0.34 P2 regression: team/project scopes and identity attribution.

  1. an unparseable scope id is refused (it would sit outside every team rule);
  2. a well-formed team/project target stores and reports its scope;
  3. a cross-team write is denied by policy;
  4. a cross-project read inside one team is denied at recall, by id;
  5. a namespace write-deny beats a wildcard rule;
  6. scope_status groups rows by scope and shows who may write where;
  7. attribution: mapped kid is attributed, unmapped stays unattributed,
     a mapping whose pub_hex disagrees is reported as a mismatch;
  8. a corrupt map file is reported, not guessed around.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v34scope_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)
POLICY = os.path.join(ROOT, "policy.json")
POLICY_ID = os.path.join(ROOT, "policy-identity.json")
MAP = os.path.join(ROOT, "identity_map.json")
BAD_MAP = os.path.join(ROOT, "identity_map_bad.json")

with open(POLICY, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "deny",
               "rules": [
                   {"agent": "admin", "read": ["*"], "write": ["*"]},
                   {"agent": "alpha-bot", "read": ["team:alpha/*"], "write": ["team:alpha/*"]},
                   {"agent": "proj-x-bot", "read": ["team:alpha/project:x/*"], "write": []},
               ],
               "namespaces": {"team:beta": {"write": "deny"}}}, fh)

with open(POLICY_ID, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "deny",
               "rules": [{"agent": "admin", "read": ["*"], "write": ["*"]}],
               "namespaces": {},
               "agents": {
                   "kidA": {"pub_hex": "aa" * 16, "label": "alpha", "role": ["proposer", "approver"]},
                   "kidB": {"pub_hex": "bb" * 16, "label": "beta", "role": "observer"},
                   "kidC": {"pub_hex": "cc" * 16, "label": "gamma", "role": "observer"},
               }}, fh)

with open(MAP, "w", encoding="utf-8") as fh:
    json.dump({"agents": {
        "kidA": {"subject": "dengy@local", "issuer": "local-idp"},
        "kidC": {"subject": "claimed-name", "pub_hex": "dead" * 8},
    }}, fh)
with open(BAD_MAP, "w", encoding="utf-8") as fh:
    fh.write("{ broken")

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
    def __init__(self, policy=POLICY, **env_extra):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = DATA
        env["MEMORY_GATE_POLICY"] = policy
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_KEYRING",
                  "MEMORY_GATE_HYBRID", "MEMORY_GATE_STRICT_DERIVATION",
                  "MEMORY_GATE_STRICT_TAINT", "MEMORY_GATE_IDENTITY_MAP"):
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


def store(c, target, content, who="admin"):
    p = c.tool("memory.propose", {"target": target, "content": content,
                                  "source": "user-stated", "proposed_by": who})
    if "proposal_id" not in p:
        return p
    a = c.tool("memory.approve", {"proposal_id": p["proposal_id"], "approved_by": "reviewer"})
    a["_propose"] = p
    return a


c = Client()

# 1. unenforceable scopes are refused
r1a = c.tool("memory.propose", {"target": "team:/notes", "content": "空团队标识的条目",
                                "source": "user-stated", "proposed_by": "admin"})
r1b = c.tool("memory.propose", {"target": "project:bad id/x", "content": "含空格的团队标识",
                                "source": "user-stated", "proposed_by": "admin"})
chk("1 malformed scope ids are refused",
    "E_SCOPE_MALFORMED" in str(r1a.get("error", r1a))
    and "E_SCOPE_MALFORMED" in str(r1b.get("error", r1b)),
    {"a": str(r1a)[:120], "b": str(r1b)[:120]})

# 2. a well-formed scope stores and is reported
r2 = store(c, "team:alpha/project:x/notes", "团队甲项目X的决策记录 ZZSCOPEAX")
chk("2 well-formed scope stores", "memory_id" in r2, r2)

# 3. cross-team write denied
r3 = c.tool("memory.propose", {"target": "team:beta/project:x/notes", "content": "越权写入团队乙",
                               "source": "user-stated", "proposed_by": "alpha-bot"})
chk("3 cross-team write is denied", "E_POLICY_DENY" in str(r3.get("error", r3)),
    str(r3)[:200])

# 4. cross-project read is denied only when the grant names the project:
#    fnmatch lets `team:alpha/*` cross the slash, so team-wide access is what that
#    rule literally says - isolation has to be spelled out, and this checks both.
store(c, "team:alpha/project:x/a", "项目X内部条目 ZZPROJXA")
store(c, "team:alpha/project:y/b", "项目Y内部条目 ZZPROJYB")
r4_wide = c.tool("memory.search", {"query": "ZZPROJYB", "session": "p2-read-wide",
                                   "agent": "alpha-bot"})
r4 = c.tool("memory.search", {"query": "ZZPROJYB", "session": "p2-read", "agent": "proj-x-bot"})
denied4 = r4.get("policy_denied") or []
chk("4 project-scoped grant denies the other project",
    [h.get("target") for h in r4_wide.get("hits", [])] == ["team:alpha/project:y/b"]
    and not [h for h in r4.get("hits", []) if "项目Y" in (h.get("content") or "")]
    and denied4,
    {"wide": [h.get("target") for h in r4_wide.get("hits", [])],
     "narrow": [h.get("target") for h in r4.get("hits", [])], "policy_denied": denied4})

# 5. namespace write-deny beats a wildcard rule
r5 = c.tool("memory.propose", {"target": "team:beta/project:z/c", "content": "命名空间拒绝写入",
                               "source": "user-stated", "proposed_by": "admin"})
chk("5 namespace write-deny beats wildcard allow",
    "E_POLICY_DENY" in str(r5.get("error", r5)) and "team:beta" in str(r5), str(r5)[:200])

# 6. scope report
r6 = c.tool("memory.admin", {"action": "scope_status"})
scopes = r6.get("scopes") or {}
chk("6 scope_status groups rows and shows write rights",
    "team:alpha/project:x" in scopes and "team:alpha/project:y" in scopes
    and scopes["team:alpha/project:x"]["write_allowed"].get("alpha-bot") is True
    and scopes["team:alpha/project:x"]["write_allowed"].get("admin") is True,
    {"scopes": list(scopes), "sample": scopes.get("team:alpha/project:x")})
c.close()

# 7. attribution: attributed / unattributed / mismatch
c_id = Client(policy=POLICY_ID, MEMORY_GATE_IDENTITY_MAP=MAP)
r7 = c_id.tool("memory.admin", {"action": "agent_identity_status"})
rows = {a["kid"]: a for a in r7.get("agents", [])}
chk("7 attribution distinguishes proof from a claim",
    rows.get("kidA", {}).get("attribution") == "attributed"
    and rows.get("kidA", {}).get("subject") == "dengy@local"
    and rows.get("kidB", {}).get("attribution") == "unattributed"
    and rows.get("kidB", {}).get("subject") is None
    and rows.get("kidC", {}).get("attribution") == "mismatch"
    and rows.get("kidC", {}).get("subject") is None
    and r7.get("proof") == "key_possession_only",
    {"rows": rows, "proof": r7.get("proof")})
c_id.close()

# 8. a corrupt map is reported, not guessed around
c_bad = Client(policy=POLICY_ID, MEMORY_GATE_IDENTITY_MAP=BAD_MAP)
r8 = c_bad.tool("memory.admin", {"action": "agent_identity_status"})
c_bad.close()
chk("8 corrupt map is reported and nothing is attributed",
    bool(r8.get("map_error")) and r8.get("attributed") == 0, r8)

print("RESULT: %d passed, %d failed" % (ok, bad))
sys.exit(0 if bad == 0 else 1)
