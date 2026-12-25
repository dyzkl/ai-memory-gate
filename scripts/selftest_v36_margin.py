#!/usr/bin/env python3
"""v0.36 regression: the margin gate abstains instead of guessing.

The gate exists because cosine alone could not separate "the store has an
answer" from "the store has nothing" on the 40-row corpus: the highest negative
scored 0.6799 while the lowest positive scored 0.5120, so sweeping
MEMORY_GATE_EMBED_MIN_COS from 0.30 to 0.50 moved recall by zero and left the
false-answer rate near 1.00. Gating on the top1-top2 gap instead raised answer
accuracy from 0.542 to 0.875 and dropped hard negatives to 0.00.

Checks, in the order that matters:

  1. the gate is OFF by default - an existing deployment must not start
     refusing answers because this file shipped;
  2. with the gate on, a near-tie is refused and says so, rather than returning
     a confident arbitrary winner;
  3. the same near-tie WITHOUT the gate answers - so the refusal is attributable
     to the gate and not to something else in the pipeline;
  4. a clear winner still answers with the gate on (the gate is not a blanket
     refusal);
  5. the refusal keeps its reason and both scores;
  6. top2_score / margin are reported even when the gate is off, so an operator
     can see the distribution before turning it on;
  7. a malformed margin value does not crash or silently enable the gate;
  8. an abstention is NOT routed into the lexical path - the alias bridge would
     answer some of the refused queries anyway.

Fixture note: scripts/embed_margin_fixture.py is hand-written arithmetic, not a
model. Its vectors are chosen so the gaps are exact (0.0000 for the near-tie,
0.9700 for the clear winner), which is what makes these assertions about the
gate rather than about a model. It proves the comparison and the reporting,
never that a real model separates answerable from unanswerable queries.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
FIXTURE = os.path.join(HERE, "embed_margin_fixture.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v36margin_")
DATA = os.path.join(ROOT, "data")
os.makedirs(DATA, exist_ok=True)
POLICY = os.path.join(ROOT, "policy.json")

with open(POLICY, "w", encoding="utf-8") as fh:
    json.dump({"version": 2, "default": "deny",
               "rules": [{"agent": "admin", "read": ["*"], "write": ["*"]}],
               "namespaces": {}}, fh)

ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:500])


class Client:
    def __init__(self, **env_extra):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = DATA
        env["MEMORY_GATE_POLICY"] = POLICY
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_HYBRID", "MEMORY_GATE_EMBED_CMD",
                  "MEMORY_GATE_EMBED_MIN_COS", "MEMORY_GATE_EMBED_MAX_ROWS",
                  "MEMORY_GATE_EMBED_TIMEOUT", "MEMORY_GATE_EMBED_MARGIN",
                  "MEMORY_GATE_ENFORCE_ATTRIBUTION"):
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


def hyb(resp):
    return ((resp.get("match_mode") or {}).get("hybrid") or {})


EMBED = '"%s" "%s"' % (sys.executable, FIXTURE)

# Corpus built so the fixture yields both shapes. The fixture's vectors are
# hand-written, so these gaps are exact rather than model-dependent:
#   "问并列" -> 并列甲 and 并列乙 both score 0.7071, gap 0.0000 (must be refused)
#   "问赢家" -> 明显赢家 scores 0.9700, everyone else 0.0, gap 0.9700 (must answer)
c = Client(MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
           MEMORY_GATE_EMBED_MIN_COS="0.30")
for tgt, body in (("ops/tie-a", "并列甲"),
                  ("ops/tie-b", "并列乙"),
                  ("ops/clear", "明显赢家"),
                  ("ops/other", "无关内容")):
    r = store(c, tgt, body)
    if "error" in r:
        print("[FAIL] setup store %s :: %s" % (tgt, r))
        bad += 1
c.close()

# --- gate OFF (default): the near-tie is answered, and the margin is visible.
off = Client(MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
             MEMORY_GATE_EMBED_MIN_COS="0.30")
r_off = off.tool("memory.search", {"query": "问并列", "session": "m1", "limit": 5})
h_off = hyb(r_off)
chk("1 gate is off by default: a near-tie still answers",
    len(r_off.get("hits") or []) > 0 and not h_off.get("margin_rejected"), h_off)
chk("6 margin and top2_score are reported even with the gate off",
    h_off.get("margin") is not None and h_off.get("top2_score") is not None
    and h_off.get("min_margin") == 0.0, h_off)
off.close()

# --- gate ON: the same near-tie is refused, and the refusal is named.
on = Client(MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
            MEMORY_GATE_EMBED_MIN_COS="0.30", MEMORY_GATE_EMBED_MARGIN="0.06")
r_on = on.tool("memory.search", {"query": "问并列", "session": "m2", "limit": 5})
h_on = hyb(r_on)
chk("2 gate on: a zero-gap near-tie is refused and reported as margin_rejected",
    h_on.get("margin_rejected") is True and h_on.get("semantic_abstained") is True
    and (h_on.get("margin") or 0.0) < 0.06, h_on)
chk("3 the refusal is attributable to the gate (same query answered without it)",
    len(r_off.get("hits") or []) > 0 and len(r_on.get("hits") or []) == 0,
    {"off": [h.get("target") for h in (r_off.get("hits") or [])],
     "on": [h.get("target") for h in (r_on.get("hits") or [])]})
chk("5 the refusal keeps its reason and its scores",
    bool(h_on.get("reason")) and h_on.get("top_score") is not None
    and h_on.get("top2_score") is not None, h_on)
# An abstention must NOT be routed into the lexical path. Measured on the 40-row
# corpus: routing it there let the alias bridge answer 4 of 36 refused queries
# anyway (3 of them hard negatives), cutting the gate's accuracy from 0.875 to
# 0.75. So the backend must stay the embedding one, not fall back to bigram.
chk("8 an abstention does not fall through to the lexical path",
    h_on.get("backend") == "external_embedding_cosine"
    and h_on.get("semantic") is True, h_on)

# --- gate ON: a clear winner must still be answered.
r_clear = on.tool("memory.search", {"query": "问赢家", "session": "m3", "limit": 5})
h_clear = hyb(r_clear)
chk("4 gate on: a clear winner is still answered (not a blanket refusal)",
    len(r_clear.get("hits") or []) > 0
    and r_clear["hits"][0].get("target") == "ops/clear"
    and not h_clear.get("margin_rejected"), h_clear)
on.close()

# --- a malformed margin must not crash, and must not enable the gate.
weird = Client(MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
               MEMORY_GATE_EMBED_MIN_COS="0.30", MEMORY_GATE_EMBED_MARGIN="not-a-number")
r_weird = weird.tool("memory.search", {"query": "问并列", "session": "m4", "limit": 5})
h_weird = hyb(r_weird)
chk("7 malformed margin neither crashes nor silently enables the gate",
    "error" not in r_weird and not h_weird.get("margin_rejected")
    and h_weird.get("min_margin") == 0.0, h_weird)
weird.close()

print("\nRESULT: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
