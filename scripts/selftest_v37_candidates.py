#!/usr/bin/env python3
"""v0.37 regression: the semantic candidate set reports its own limits.

Two silences in v0.36, both of the "reported as clean" shape P3 removed
elsewhere:

  * The candidate set is capped at MEMORY_GATE_EMBED_MAX_ROWS and ordered by id
    DESC. A tenant holding more live rows than the cap loses its oldest rows
    from the semantic pass, and `candidates` still read like a complete count.
  * With a single candidate there is no runner-up, so `margin` is None and the
    gate's comparison is skipped entirely - a tenant holding one memory is never
    refused, and nothing said so.

Neither is a behaviour change here: this file asserts that the facts are now
reported, and that the answers themselves are exactly what v0.36 returned.
The margin gate stays OFF by default.

Fixture note: scripts/embed_margin_fixture.py is hand-written arithmetic. These
assertions are about counting and reporting, never about a model's judgement.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
FIXTURE = os.path.join(HERE, "embed_margin_fixture.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v37cand_")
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
    def __init__(self, data_dir, **env_extra):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = data_dir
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


def new_dir(name):
    d = os.path.join(ROOT, name)
    os.makedirs(d, exist_ok=True)
    return d


EMBED = '"%s" "%s"' % (sys.executable, FIXTURE)
ROWS = (("ops/tie-a", "并列甲"), ("ops/tie-b", "并列乙"),
        ("ops/clear", "明显赢家"), ("ops/other", "无关内容"))

# --- store 4 rows, then cap the candidate set at 2 -------------------------
full = new_dir("full")
c = Client(full, MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
           MEMORY_GATE_EMBED_MIN_COS="0.30")
for tgt, body in ROWS:
    r = store(c, tgt, body)
    if "error" in r:
        print("[FAIL] setup store %s :: %s" % (tgt, r))
        bad += 1
c.close()

capped = Client(full, MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
                MEMORY_GATE_EMBED_MIN_COS="0.30", MEMORY_GATE_EMBED_MAX_ROWS="2",
                MEMORY_GATE_EMBED_MARGIN="0.06")
r_cap = capped.tool("memory.search", {"query": "问赢家", "session": "c1", "limit": 5})
h_cap = hyb(r_cap)
chk("1 a capped candidate set says so, with the real total",
    h_cap.get("candidates") == 2 and h_cap.get("live_total") == 4
    and h_cap.get("truncated") is True, h_cap)
chk("2 a verdict over a truncated set is labelled as such",
    h_cap.get("margin_basis") == "truncated_candidates", h_cap)
chk("3 truncation is reported, not turned into a refusal",
    len(r_cap.get("hits") or []) > 0 and not h_cap.get("margin_rejected"), h_cap)
capped.close()

# --- the same store uncapped: nothing is truncated -------------------------
whole = Client(full, MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
               MEMORY_GATE_EMBED_MIN_COS="0.30", MEMORY_GATE_EMBED_MARGIN="0.06")
r_all = whole.tool("memory.search", {"query": "问赢家", "session": "c2", "limit": 5})
h_all = hyb(r_all)
chk("4 an uncapped set reports the full count and no truncation",
    h_all.get("candidates") == 4 and h_all.get("live_total") == 4
    and h_all.get("truncated") is False
    and h_all.get("margin_basis") == "full_candidates", h_all)
# The cap must not have changed what the uncapped run answers with.
chk("5 capping changes the candidate count, not the winner",
    (r_all.get("hits") or [{}])[0].get("target") == "ops/clear"
    and (r_cap.get("hits") or [{}])[0].get("target") == "ops/clear",
    {"all": [h.get("target") for h in (r_all.get("hits") or [])],
     "cap": [h.get("target") for h in (r_cap.get("hits") or [])]})
whole.close()

# --- gate OFF: the new fields must not read like a gate decision -----------
off = Client(full, MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
             MEMORY_GATE_EMBED_MIN_COS="0.30", MEMORY_GATE_EMBED_MAX_ROWS="2")
h_off = hyb(off.tool("memory.search", {"query": "问赢家", "session": "c3", "limit": 5}))
chk("6 with the gate off the facts are still reported, the verdicts are not",
    h_off.get("truncated") is True and h_off.get("live_total") == 4
    and "gate_applied" not in h_off and "margin_basis" not in h_off, h_off)
off.close()

# --- a single candidate: the gate cannot judge, and says so ----------------
one = new_dir("one")
c = Client(one, MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
           MEMORY_GATE_EMBED_MIN_COS="0.30")
r = store(c, "ops/clear", "明显赢家")
if "error" in r:
    print("[FAIL] setup single row :: %s" % r)
    bad += 1
c.close()

single = Client(one, MEMORY_GATE_HYBRID="1", MEMORY_GATE_EMBED_CMD=EMBED,
                MEMORY_GATE_EMBED_MIN_COS="0.30", MEMORY_GATE_EMBED_MARGIN="0.06")
r_one = single.tool("memory.search", {"query": "问赢家", "session": "s1", "limit": 5})
h_one = hyb(r_one)
chk("7 a single candidate is answered (v0.36 behaviour) and flagged as unjudged",
    len(r_one.get("hits") or []) > 0 and h_one.get("gate_applied") is False
    and h_one.get("margin_gate") == "no_runner_up" and bool(h_one.get("gate_note"))
    and h_one.get("margin") is None, h_one)
chk("8 the single-candidate store is not reported as truncated",
    h_one.get("live_total") == 1 and h_one.get("truncated") is False, h_one)
# A query that scores below min_cos must still fall through to the lexical path
# with the candidate facts attached - "nothing scored" and "the gate refused"
# stay distinguishable.
r_low = single.tool("memory.search", {"query": "问无关", "session": "s2", "limit": 5})
h_low = hyb(r_low)
chk("9 below min_cos the facts still reach the lexical path",
    not h_low.get("margin_rejected") and h_low.get("live_total") == 1
    and h_low.get("truncated") is False, h_low)
single.close()

print("\nRESULT: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
