#!/usr/bin/env python3
"""v0.34 P3 regression: offline transfer and the fault-injection harness.

  1. an exported bundle is signed and self-checking;
  2. importing it creates proposals, never memories - the local gate still decides;
  3. identical content is skipped, not duplicated;
  4. a target the receiver already holds is reported as a conflict and left alone;
  5. an altered payload is refused as E_BUNDLE_DIGEST;
  6. a forged signature is refused as E_BUNDLE_SIGNATURE;
  7. the harness runs its full scenario set and reports zero violations.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v34rel_")

ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:400])


def make_store(tag):
    root = os.path.join(ROOT, tag)
    data = os.path.join(root, "data")
    os.makedirs(data, exist_ok=True)
    policy = os.path.join(root, "policy.json")
    with open(policy, "w", encoding="utf-8") as fh:
        json.dump({"version": 2, "default": "allow", "rules": [], "namespaces": {}}, fh)
    return {"data": data, "policy": policy}


class Client:
    def __init__(self, store):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = store["data"]
        env["MEMORY_GATE_POLICY"] = store["policy"]
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_KEYRING",
                  "MEMORY_GATE_HYBRID"):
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
                                  "source": "user-stated", "proposed_by": "src"})
    a = c.tool("memory.approve", {"proposal_id": p["proposal_id"], "approved_by": "src-reviewer"})
    return a["memory_id"]


A, B = make_store("a"), make_store("b")
ca, cb = Client(A), Client(B)
store(ca, "project/x/decided", "甲的决定：换用混合召回 ZZBUNDLEA")       # conflicts with B
store(ca, "project/x/only-a", "只在甲存在的条目 ZZBUNDLEONLYA")          # genuinely new for B
store(ca, "project/x/echo", "乙的旧决定 ZZBUNDLEB")                      # identical to B's content
store(cb, "project/x/decided", "乙的旧决定 ZZBUNDLEB")                   # the receiver's version

# 1. export
exp = ca.tool("memory.admin", {"action": "changes_export", "limit": 200})
chk("1 export is signed and self-checking",
    exp.get("kind") == "memory_bundle" and exp.get("signature") and exp.get("head_sha256")
    and exp.get("signer_pubkey") and exp.get("count", 0) >= 2, list(exp)[:12])

# 2/3/4. import into B
imp = cb.tool("memory.admin", {"action": "changes_import", "bundle": exp,
                               "imported_by": "remote-import"})
created = imp.get("created") or []
skipped = imp.get("skipped") or []
conflicts = imp.get("conflicts") or []
chk("2 import creates proposals, not memories",
    imp.get("verified") is True and len(created) == 2
    and cb.tool("memory.search", {"query": "ZZBUNDLEONLYA", "session": "s"})["hits"] == [],
    {"created": created, "skipped": skipped})
chk("3 identical content is skipped",
    any("identical" in str(s.get("reason")) for s in skipped) and len(skipped) == 1,
    skipped)
chk("4 conflict is reported and the local row is untouched",
    len(conflicts) == 1 and conflicts[0].get("target") == "project/x/decided"
    and len(created) == 2 and any(c.get("conflict") for c in created),
    {"conflicts": conflicts, "created": created})
local = cb.tool("memory.search", {"query": "ZZBUNDLEB", "session": "s"})
chk("4b the receiver still answers with its own version",
    any("ZZBUNDLEB" in (h.get("content") or "") for h in local.get("hits", [])),
    [h.get("content") for h in local.get("hits", [])])

# 5. altered payload
bad1 = json.loads(json.dumps(exp))
bad1["records"][0]["content"] = "篡改后的内容"
r5 = cb.tool("memory.admin", {"action": "changes_import", "bundle": bad1})
chk("5 altered payload is refused", "E_BUNDLE_DIGEST" in str(r5.get("error", r5)), str(r5)[:160])

# 6. forged signature
bad2 = json.loads(json.dumps(exp))
bad2["signature"] = "ab" * 64
r6 = cb.tool("memory.admin", {"action": "changes_import", "bundle": bad2})
chk("6 forged signature is refused", "E_BUNDLE_SIGNATURE" in str(r6.get("error", r6)),
    str(r6)[:160])
ca.close()
cb.close()

# 7. the harness itself
sys.path.insert(0, HERE)
import fault_injection  # noqa: E402

rep = fault_injection.run(iterations=1)
chk("7 fault injection: all scenarios ran and none violated",
    rep["summary"]["total"] == 11 and rep["summary"]["failed"] == 0
    and rep["summary"]["skipped"] <= 1,
    rep["summary"])

print("RESULT: %d passed, %d failed" % (ok, bad))
sys.exit(0 if bad == 0 else 1)
