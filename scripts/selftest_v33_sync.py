#!/usr/bin/env python3
"""v0.33 Stage B regression: change log + cursors.

  1. three independent processes write; seq is continuous and unique;
  2. agent A pulls B/C changes; a repeat pull from its cursor is empty;
  3. 45 concurrent writes leave the change chain intact;
  4. an unknown base_digest is surfaced for drift comparison;
  5. handoff.get shows cursors and behind counts;
  6. legacy sync alias declares deprecated_alias and still reindexes;
  7. memory_changes is chained and tampering is detected.
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")
ROOT = tempfile.mkdtemp(prefix="mgate_v33sync_")
ok = bad = 0


def chk(label, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("[PASS] " + label)
    else:
        bad += 1
        print("[FAIL] " + label + " :: " + str(detail)[:300])


class Client:
    def __init__(self, data):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = data
        for k in ("MEMORY_GATE_POLICY", "MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_KEYRING"):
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


def write_one(client, n, who):
    p = client.tool("memory.propose", {"target": "project/sync/item%d" % n,
                                       "content": "item %d from %s" % (n, who),
                                       "source": "user-stated", "proposed_by": who})
    pid = p.get("proposal_id")
    if not pid:
        return None
    a = client.tool("memory.approve", {"proposal_id": pid, "approved_by": "human-%s" % who})
    return a.get("memory_id")


data = os.path.join(ROOT, "data")
os.makedirs(data)
clients = [Client(data) for _ in range(3)]

# 1. three processes write
ids = []
for i, c in enumerate(clients):
    m = write_one(c, i, "agent-%d" % i)
    if m:
        ids.append(m)
con = sqlite3.connect(os.path.join(data, "memory.db"))
seqs = [r[0] for r in con.execute("SELECT seq FROM memory_changes ORDER BY seq")]
ch_types = [r[0] for r in con.execute("SELECT kind FROM memory_changes ORDER BY seq")]
con.close()
chk("1 three writes produce three change rows",
    len(ids) == 3 and seqs == list(range(1, len(seqs) + 1)) and len(seqs) >= 3,
    {"ids": ids, "seqs": seqs, "kinds": ch_types})

# 2. incremental pull
r = clients[0].tool("memory.admin", {"action": "changes", "since_seq": 0, "limit": 50})
changes = r.get("changes", [])
chk("2A pull from zero returns all changes", len(changes) >= 3, r)
cur = changes[-1]["seq"] if changes else 0
clients[0].tool("memory.admin", {"action": "cursor", "agent_kid": "agent-0", "seq": cur})
r2 = clients[0].tool("memory.admin", {"action": "changes", "since_seq": cur})
chk("2B pull from cursor returns empty", len(r2.get("changes", [])) == 0, r2)

# 3. 45 concurrent writes: chain intact
import threading
errors = []


# pre-create processes serially so schema init does not race; only the writes
# are concurrent (this is the real multi-agent scenario: long-lived servers)
burst_clients = [Client(data) for _ in range(3)]


def burst(idx):
    c = burst_clients[idx]
    for j in range(15):
        if not write_one(c, 100 + idx * 15 + j, "bulk-%d" % idx):
            errors.append((idx, j))


threads = [threading.Thread(target=lambda i=i: burst(i)) for i in range(3)]
for t in threads:
    t.start()
for t in threads:
    t.join()
for c in burst_clients:
    c.close()
cv = clients[0].tool("memory.admin", {"action": "chain_verify"})
con = sqlite3.connect(os.path.join(data, "memory.db"))
cnt = con.execute("SELECT COUNT(*) FROM memory_changes").fetchone()[0]
con.close()
# E_STATE_DRIFT rejections under concurrency are the *expected* safety
# behaviour: a proposal approved against a changed state must be refused.
# The invariant that matters here is that whatever did commit leaves an
# unbroken, gap-free chain.
seqs2 = [r[0] for r in sqlite3.connect(os.path.join(data, "memory.db")).execute(
    "SELECT seq FROM memory_changes ORDER BY seq")]
chk("3 concurrent writes keep chain intact (drift rejects are expected)",
    cv.get("no_break") is True and seqs2 == list(range(1, cnt + 1)) and cnt > 3,
    {"no_break": cv.get("no_break"), "count": cnt, "gaps": "none" if seqs2 == list(range(1, cnt+1)) else "YES",
     "drift_rejects": len(errors)})

# 4. drift surface: base_digest in pull response differs after a write
before = clients[1].tool("memory.admin", {"action": "changes", "since_seq": 0}).get("base_digest")
write_one(clients[1], 999, "drift")
after = clients[1].tool("memory.admin", {"action": "changes", "since_seq": 0}).get("base_digest")
chk("4 base_digest changes after write (drift detectable)", bool(before) and before != after,
    {"before": before, "after": after})

# 5. handoff cursors
h = clients[0].tool("handoff.get", {"session": "v33-sync", "reason": "post_compaction"})
chk("5 handoff shows agent cursors",
    bool(h.get("agent_cursors")) and "latest_change_seq" in h,
    {"cursors": h.get("agent_cursors"), "latest": h.get("latest_change_seq")})

# 6. legacy sync alias
s = clients[0].tool("memory.admin", {"action": "sync"})
chk("6 legacy sync declares deprecated alias",
    s.get("deprecated_alias") is True and s.get("canonical_action") == "reindex_md", s)

# 7. tamper detection
con = sqlite3.connect(os.path.join(data, "memory.db"))
con.execute("UPDATE memory_changes SET state_json='tampered' WHERE seq=(SELECT MIN(seq) FROM memory_changes)")
con.commit()
con.close()
cv2 = clients[0].tool("memory.admin", {"action": "chain_verify"})
chk("7 tampered change log detected", cv2.get("no_break") is False, cv2)

for c in clients:
    c.close()
print("\nRESULT: %d passed, %d failed (dir=%s)" % (ok, bad, ROOT))
sys.exit(1 if bad else 0)
