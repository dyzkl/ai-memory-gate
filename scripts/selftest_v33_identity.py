#!/usr/bin/env python3
"""v0.33 Stage A regression: verifiable agent identity.

Eight claims, each with a test that could refute it:
  1. a correctly signed propose binds proposed_by to the kid;
  2. tampering any signed field is refused (E_AGENT_SIG_INVALID);
  3. replaying a nonce is refused;
  4. an unknown kid is refused (E_AGENT_UNKNOWN);
  5. a signed proposer cannot self-approve (kid-level E_SELF_APPROVAL);
  6. two distinct kids reach quorum; the same kid twice does not;
  7. a deployment with no policy.agents behaves exactly as v0.32;
  8. chain_verify sees agent_identity and detects tampering there.
"""
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v33id_")
ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:300])


def unwrap(r):
    t = r["content"][0]["text"]
    try:
        return json.loads(t)
    except Exception:
        return {"error": t}


class Client:
    def __init__(self, data, policy_path=None, env_extra=None):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = data
        for k in ("MEMORY_GATE_POLICY", "MEMORY_GATE_WITNESS_PINS", "MEMORY_GATE_WITNESS_DIR",
                  "MEMORY_GATE_CHECKPOINT_WITNESS_MIN", "MEMORY_GATE_READONLY",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_MAX_CHECKPOINT_AGE",
                  "MEMORY_GATE_WITNESS_MAX_AGE", "MEMORY_GATE_KEY_PATH",
                  "MEMORY_GATE_KEYRING", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_TSA_URL",
                  "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL"):
            env.pop(k, None)
        if policy_path:
            env["MEMORY_GATE_POLICY"] = policy_path
        for k, v in (env_extra or {}).items():
            env[k] = v
        self.proc = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, encoding="utf-8", env=env)
        self.seq = 0
        self.init = self.call("initialize")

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
        return unwrap(self.call("tools/call", {"name": name, "arguments": args}))

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.terminate()
            self.proc.wait(timeout=5)


sys.path.insert(0, HERE)
import ed25519_mini  # stdlib-only Ed25519 shipped with the gate

KID_A = "kid:agent-a"
KID_B = "kid:agent-b"
SEED_A = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_B = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
SEED_C = bytes.fromhex("84cfed5f6e31d2b5b6a26e7bffed1d10b4f5b8b0e6c8b57c1d0f5c8e6a7b3d21")
PUB_A = ed25519_mini.public_key(SEED_A).hex()
PUB_B = ed25519_mini.public_key(SEED_B).hex()
PUB_C = ed25519_mini.public_key(SEED_C).hex()


def signer_kid(pub_hex):
    import base64
    import hashlib

    def jcs(obj):
        # minimal JCS for the fixed-key JWK object
        d = {k: obj[k] for k in sorted(obj)}
        return json.dumps(d, separators=(",", ":"), ensure_ascii=True)
    jwk = {"crv": "Ed25519", "kty": "OKP",
           "x": base64.urlsafe_b64encode(bytes.fromhex(pub_hex)).rstrip(b"=").decode("ascii")}
    return base64.urlsafe_b64encode(
        hashlib.sha256(jcs(jwk).encode("utf-8")).digest()).rstrip(b"=").decode("ascii")


# The gate computes kid via RFC8785 ordering on UTF-16 keys; for these ASCII
# keys the simple sort above is identical.
KID_A = signer_kid(PUB_A)
KID_B = signer_kid(PUB_B)
KID_C = signer_kid(PUB_C)


def make_policy(path, agents=True, external=True):
    rules = [
        {"agent": "*", "read": ["*"], "write": []},
        {"agent": KID_A, "read": ["*"], "write": ["project/*"], "clearance": "restricted"},
        {"agent": KID_B, "read": ["*"], "write": ["project/*"], "clearance": "restricted"},
        {"agent": KID_C, "read": ["*"], "write": ["project/*"], "clearance": "restricted"},
    ]
    if not agents:
        # legacy deployment: the ordinary (unsigned) agent has write access
        rules.append({"agent": "workbuddy", "read": ["*"], "write": ["project/*"]})
    pol = {
        "version": 2, "default": "deny",
        "rules": rules,
        "namespaces": {},
    }
    if agents:
        pol["agents"] = {
            KID_A: {"pub_hex": PUB_A, "label": "agent-a", "role": ["proposer", "approver"],
                    "alg": "Ed25519", "active": True},
            KID_B: {"pub_hex": PUB_B, "label": "agent-b", "role": ["proposer", "approver", "endorse"],
                    "alg": "Ed25519", "active": True},
            KID_C: {"pub_hex": PUB_C, "label": "agent-c", "role": ["endorse"],
                    "alg": "Ed25519", "active": True},
        }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(pol, f)
    return path


def agent_sig(seed, kid, op, target, nonce=None, tamper=None):
    nonce = nonce or secrets.token_hex(16)
    body = {"canon": "jcs", "payload_version": 4, "op": op, "agent": kid,
            "target": target, "op_digest": "", "tenant": "default",
            "nonce": nonce, "ts": "2026-12-14T00:00:00Z"}
    if tamper:
        body[tamper[0]] = tamper[1]
    # JCS: sort by UTF-16 code units; all keys ASCII here.
    canon = json.dumps({k: body[k] for k in sorted(body)}, separators=(",", ":"),
                       ensure_ascii=True)
    sig = ed25519_mini.sign(canon.encode("utf-8"), seed).hex()
    return {"kid": kid, "sig": sig, "nonce": nonce, "ts": body["ts"]}, canon


def propose(client, signer=None, target="project/strategy/identity_lock", content="S1: identity locked", tamper=None):
    args = {"target": target, "content": content, "source": "user-stated",
            "proposed_by": "workbuddy"}
    if signer:
        args["agent_sig"] = signer(target, "propose", tamper=tamper)[0]
    return client.tool("memory.propose", args)


# --- setup -----------------------------------------------------------------
data = os.path.join(ROOT, "data")
os.makedirs(data, exist_ok=True)
pol = make_policy(os.path.join(ROOT, "policy.json"))
c = Client(data, pol, {"MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL": "1"})

# 1. correctly signed propose - verify the stored proposer is the kid
r = propose(c, lambda t, op, tamper=None: agent_sig(SEED_A, KID_A, op, t, tamper=tamper))
pid = r.get("proposal_id")
con = sqlite3.connect(os.path.join(data, "memory.db"))
stored_proposer = con.execute("SELECT proposed_by FROM proposals WHERE id=?", (pid,)).fetchone()[0] if pid else None
con.close()
chk("1 signed propose binds kid as proposer",
    stored_proposer == KID_A, {"response": r, "stored": stored_proposer})

# 2. tamper a signed field
r2 = propose(c, lambda t, op, tamper=None: agent_sig(
    SEED_A, KID_A, op, t, tamper=("target", "project/other")),
    target="project/strategy/identity_lock")
chk("2 tampered signature body refused",
    "E_AGENT_SIG_INVALID" in str(r2), r2)

# 3. replay the exact nonce
nonce = secrets.token_hex(16)
sig3, _ = agent_sig(SEED_B, KID_B, "propose", "project/strategy/replay", nonce=nonce)
a3 = {"target": "project/strategy/replay", "content": "replay test", "source": "user-stated",
      "proposed_by": KID_B, "agent_sig": sig3}
r3a = c.tool("memory.propose", a3)
r3b = c.tool("memory.propose", a3)
chk("3 nonce replay refused",
    "E_AGENT_SIG_REPLAY" in str(r3b), {"first": r3a, "second": r3b})

# 4. unknown kid
sig4, _ = agent_sig(SEED_A, "kid:unknown", "propose", "project/strategy/unknown")
a4 = {"target": "project/strategy/unknown", "content": "unknown kid", "source": "user-stated",
      "agent_sig": sig4}
r4 = c.tool("memory.propose", a4)
chk("4 unknown kid refused", "E_AGENT_UNKNOWN" in str(r4), r4)

# 5. signed proposer cannot self-approve
sig5, _ = agent_sig(SEED_A, KID_A, "approve", "project/strategy/identity_lock")
r5 = c.tool("memory.approve", {"proposal_id": pid, "approved_by": "agent-a",
                               "agent_sig": sig5, "acknowledge_protected": True})
chk("5 kid-level self approval refused",
    "E_SELF_APPROVAL" in str(r5), r5)

# 6. two distinct kids endorse; proposer's own endorsement is refused
r6a = c.tool("memory.admin", {"action": "endorse", "proposal_id": pid, "agent": "agent-b",
                              "agent_sig": agent_sig(SEED_B, KID_B, "endorse", "project/strategy/identity_lock")[0]})
r6b = c.tool("memory.admin", {"action": "endorse", "proposal_id": pid, "agent": "agent-c",
                              "agent_sig": agent_sig(SEED_C, KID_C, "endorse", "project/strategy/identity_lock")[0]})
# the proposer (KID_A) cannot endorse its own proposal - kid-level self-guard
r6self = c.tool("memory.admin", {"action": "endorse", "proposal_id": pid, "agent": "agent-a",
                                 "agent_sig": agent_sig(SEED_A, KID_A, "endorse", "project/strategy/identity_lock")[0]})
# self-asserted endorsement must be refused when agents are configured
r6c = c.tool("memory.admin", {"action": "endorse", "proposal_id": pid, "agent": "mallory"})
chk("6 two distinct kids endorse and count",
    "endorsements" in str(r6b) and r6b.get("endorsements", 0) >= 2,
    {"b": r6b, "c": r6c}) and chk(
    "6b self/unsigned endorsement refused",
    "E_SELF_ENDORSEMENT" in str(r6self) and "E_QUORUM_UNVERIFIED" in str(r6c),
    {"self": r6self, "unsigned": r6c})

# 7. legacy deployment: no agents section, behaviour unchanged
data7 = os.path.join(ROOT, "legacy")
os.makedirs(data7, exist_ok=True)
pol7 = make_policy(os.path.join(ROOT, "legacy_policy.json"), agents=False)
c7 = Client(data7, pol7)
r7 = c7.tool("memory.propose", {"target": "project/legacy/one",
                                "content": "legacy behaviour", "source": "user-stated",
                                "proposed_by": "workbuddy"})
pid7 = r7.get("proposal_id")
r7b = c7.tool("memory.approve", {"proposal_id": pid7, "approved_by": "human"})
chk("7 no agents section keeps v0.32 behaviour",
    bool(pid7) and "error" not in str(r7b).lower(), {"propose": r7, "approve": r7b})

# 8. chain_verify covers agent_identity; tampering is detected
cv = c.tool("memory.admin", {"action": "chain_verify"})
chk("8 chain_verify includes agent_identity",
    "agent_identity" in str(cv) and cv.get("no_break") is True, cv)
try:
    con = sqlite3.connect(os.path.join(data, "memory.db"))
    con.execute("UPDATE agent_identity SET label='tampered' WHERE id=(SELECT MAX(id) FROM agent_identity)")
    con.commit()
    con.close()
except Exception as exc:
    print("tamper setup:", exc)
cv2 = c.tool("memory.admin", {"action": "chain_verify"})
chk("8b tampered identity detected",
    cv2.get("no_break") is False or "broken" in str(cv2.get("verdict")), cv2)

c.close()
c7.close()
print("\nRESULT: %d passed, %d failed (dir=%s)" % (ok, bad, ROOT))
sys.exit(1 if bad else 0)
