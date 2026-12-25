#!/usr/bin/env python3
"""v0.35 P4-B regression: attribution gate for sensitive writes.

  1. an unmapped kid is refused on a sensitive target (E_ATTRIBUTION_UNMAPPED);
  2. a mapped kid passes - the gate is about the mapping, not about suspicion;
  3. the same unmapped kid writes a non-sensitive target normally;
  4. an unsigned caller is refused on a sensitive target (E_ATTRIBUTION_REQUIRED);
  5. the gate is off by default: with the switch unset the same write passes;
  6. approving a sensitive proposal is itself gated (the effective point);
  7. a mapping whose pub_hex disagrees is refused as `mismatch`, not admitted;
  8. the refusal names proof=key_possession_only, so nobody reads it as an IdP.

Every kid here is refused by the attribution rule, not by policy: the rules
grant * write on purpose, so a policy denial cannot be mistaken for a pass.
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
sys.path.insert(0, HERE)
import ed25519_mini  # stdlib-only Ed25519 shipped with the gate

ROOT = tempfile.mkdtemp(prefix="mgate_v35attr_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)
POLICY = os.path.join(ROOT, "policy.json")
MAP = os.path.join(ROOT, "identity_map.json")
BADMAP = os.path.join(ROOT, "identity_map_bad.json")

SEED_A = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_B = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
PUB_A = ed25519_mini.public_key(SEED_A).hex()
PUB_B = ed25519_mini.public_key(SEED_B).hex()


def signer_kid(pub_hex):
    import base64
    import hashlib

    def jcs(obj):
        d = {k: obj[k] for k in sorted(obj)}
        return json.dumps(d, separators=(",", ":"), ensure_ascii=True)
    jwk = {"crv": "Ed25519", "kty": "OKP",
           "x": base64.urlsafe_b64encode(bytes.fromhex(pub_hex)).rstrip(b"=").decode("ascii")}
    return base64.urlsafe_b64encode(
        hashlib.sha256(jcs(jwk).encode("utf-8")).digest()).rstrip(b"=").decode("ascii")


KID_A = signer_kid(PUB_A)
KID_B = signer_kid(PUB_B)

with open(POLICY, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "deny",
               "rules": [
                   {"agent": "*", "read": ["*"], "write": []},
                   {"agent": KID_A, "read": ["*"], "write": ["*"]},
                   {"agent": KID_B, "read": ["*"], "write": ["*"]},
               ],
               "namespaces": {},
               "agents": {
                   KID_A: {"pub_hex": PUB_A, "label": "mapped", "role": ["proposer", "approver"],
                           "alg": "Ed25519", "active": True},
                   KID_B: {"pub_hex": PUB_B, "label": "unmapped", "role": ["proposer", "approver"],
                           "alg": "Ed25519", "active": True},
               }}, fh)

with open(MAP, "w", encoding="utf-8") as fh:
    json.dump({"agents": {KID_A: {"subject": "dengy@local", "issuer": "local-idp"}}}, fh)
with open(BADMAP, "w", encoding="utf-8") as fh:
    json.dump({"agents": {KID_B: {"subject": "claimed", "pub_hex": "dead" * 8}}}, fh)

ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:400])


def agent_sig(seed, kid, op, target):
    nonce = secrets.token_hex(16)
    body = {"canon": "jcs", "payload_version": 4, "op": op, "agent": kid,
            "target": target, "op_digest": "", "tenant": "default",
            "nonce": nonce, "ts": "2026-12-14T00:00:00Z"}
    canon = json.dumps({k: body[k] for k in sorted(body)}, separators=(",", ":"),
                       ensure_ascii=True)
    return {"kid": kid, "sig": ed25519_mini.sign(canon.encode("utf-8"), seed).hex(),
            "nonce": nonce, "ts": body["ts"]}


class Client:
    def __init__(self, **env_extra):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = DATA
        env["MEMORY_GATE_POLICY"] = POLICY
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_HYBRID", "MEMORY_GATE_EMBED_CMD",
                  "MEMORY_GATE_IDENTITY_MAP", "MEMORY_GATE_ENFORCE_ATTRIBUTION"):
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


def propose(c, seed, kid, target, content="policy fact"):
    args = {"target": target, "content": content, "source": "user-stated",
            "proposed_by": "operator"}
    if seed is not None:
        args["agent_sig"] = agent_sig(seed, kid, "propose", target)
    return c.tool("memory.propose", args)


# --- gate ON ---------------------------------------------------------------
c = Client(MEMORY_GATE_ENFORCE_ATTRIBUTION="1", MEMORY_GATE_IDENTITY_MAP=MAP)

r = propose(c, SEED_B, KID_B, "policy/credits/model_ratio", "比例锁定 1.0")
chk("1 unmapped kid is refused on a sensitive target",
    "E_ATTRIBUTION_UNMAPPED" in str(r.get("error", "")), r)

r = propose(c, SEED_A, KID_A, "policy/credits/model_ratio", "比例锁定 1.0")
chk("2 mapped kid passes on the same target", "proposal_id" in r, r)

r = propose(c, SEED_B, KID_B, "notes/daily/2026-12-14", "普通笔记")
chk("3 unmapped kid still writes a non-sensitive target", "proposal_id" in r, r)

r = propose(c, None, None, "policy/credits/model_ratio", "无签名写入")
chk("4 unsigned caller is refused on a sensitive target",
    "E_ATTRIBUTION_REQUIRED" in str(r.get("error", "")), r)
chk("5 the refusal names proof=key_possession_only",
    "key_possession_only" in str(r.get("error", "")), str(r.get("error", ""))[:200])

pid = propose(c, SEED_A, KID_A, "policy/credits/approval_ratio", "待批")["proposal_id"]
ap = c.tool("memory.approve", {"proposal_id": pid, "approved_by": "operator",
                               "agent_sig": agent_sig(SEED_B, KID_B, "approve",
                                                      "policy/credits/approval_ratio")})
chk("6 approving a sensitive proposal is gated too",
    "E_ATTRIBUTION_UNMAPPED" in str(ap.get("error", "")), ap)

c.close()

# --- gate OFF (default) ----------------------------------------------------
c2 = Client(MEMORY_GATE_IDENTITY_MAP=MAP)
r = propose(c2, SEED_B, KID_B, "policy/credits/model_ratio", "关闭时照常写入")
chk("7 gate is off by default: the same unmapped write passes",
    "proposal_id" in r, r)
c2.close()

# --- mismatch --------------------------------------------------------------
c3 = Client(MEMORY_GATE_ENFORCE_ATTRIBUTION="1", MEMORY_GATE_IDENTITY_MAP=BADMAP)
r = propose(c3, SEED_B, KID_B, "policy/credits/model_ratio", "映射公钥不符")
chk("8 a pub_hex disagreement is refused as mismatch, not admitted",
    "E_ATTRIBUTION_UNMAPPED" in str(r.get("error", ""))
    and "mismatch" in str(r.get("error", "")), r)
c3.close()

print("\nRESULT: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
