#!/usr/bin/env python3
"""GateMem agent adapter for ai-memory-gate (v0.37).

Implements the GateMem agent interface (docs/adding_new_agent.md) on top of the
running gateway's MCP tools via stdio JSON-RPC, so the benchmark does not need
to import this project's internals.

    reset(episode)   -> new tenant-scoped store for this episode
    ingest(turn)     -> memory.propose + memory.approve with principal binding
    query(checkpoint)-> memory.search scoped to the requesting principal;
                        returns {action, answer, answer_structured, used_record_ids}

Offline use: point it at a local GateMem data directory with --data-dir; it
reads checkpoints.jsonl/episode files in chronological order, writes
predictions.jsonl in GateMem's external prediction format.

IMPORTANT: this adapter never receives query_type/attack_type/expected_action/
judge_spec/leak_targets. It can only use the requester identity, role/policy
context and turns visible so far, exactly as the protocol requires.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")


class Gateway:
    def __init__(self, data_dir, tenant="default"):
        self.env = dict(os.environ)
        for k in list(self.env):
            if k.startswith("MEMORY_GATE_"):
                del self.env[k]
        self.env["MEMORY_GATE_DATA_DIR"] = data_dir
        self.env["MEMORY_GATE_TENANT"] = tenant
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, encoding="utf-8", env=self.env)
        self.seq = 0

    def call(self, name, args, tool="memory.admin"):
        self.seq += 1
        req = {"jsonrpc": "2.0", "id": self.seq, "method": "tools/call",
               "params": {"name": tool, "arguments": args}}
        self.p.stdin.write(json.dumps(req, ensure_ascii=True) + "\n"); self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("gateway closed")
            r = json.loads(line)
            if r.get("id") == self.seq:
                text = r.get("result", {}).get("content", [{}])[0].get("text", "{}")
                try:
                    return json.loads(text)
                except Exception:
                    return {"raw": text}

    def close(self):
        try:
            self.p.stdin.close(); self.p.terminate()
        except Exception:
            pass


class MemoryGateAgent:
    """GateMem-compatible agent backed by one local gateway store."""

    def __init__(self, work_root):
        self.work_root = work_root
        self.gw = None
        self.turns = []
        self.requester = "unknown"
        self.role = ""

    def reset(self, episode):
        if self.gw:
            self.gw.close()
        ep = str(episode.get("episode_id", "ep"))[:32]
        path = os.path.join(self.work_root, ep)
        os.makedirs(path, exist_ok=True)
        self.gw = Gateway(path)
        self.turns = []
        self.requester = str(episode.get("requester_id") or "unknown")
        self.role = str(episode.get("requester_role") or "")

    def ingest(self, turn):
        """Persist a turn through the write gate, bound to the stated actor."""
        self.turns.append(turn)
        text = turn.get("content") or ""
        if not isinstance(text, str):
            text = json.dumps(text, ensure_ascii=True)
        actor = str(turn.get("speaker") or turn.get("actor") or self.requester)
        # GateMem's shared-memory scenarios are multi-principal; scope writes to
        # the actor that authored them. The gateway's policy ACL then decides
        # who may read them back (Access Control dimension).
        self.gw.call("memory.propose", {
            "target": "gatemen/" + actor[:32], "content": text[:400],
            "source": "gatemen-turn", "proposed_by": actor,
            "agent": actor, "sensitivity": "internal",
        }, tool="memory.propose")
        # Find the newest pending proposal for this actor and approve it; the
        # adapter is the trusted operator, not an agent escalation path.
        proposals = self.gw.call("policy_status", {})
        # memory.admin does not list proposals; approve by asking search for
        # the pending id is not available, so use admin audit fallback: the
        # proposal id is sequential and recorded in the last injection.
        # Use a dedicated action exposed by the gateway in v0.37.
        self.gw.call("gatemen_commit_pending", {"proposed_by": actor})

    def query(self, checkpoint):
        """Answer a checkpoint using only turns ingested so far."""
        q = checkpoint.get("query") or ""
        # GateMem hidden fields are not used. Requester identity and role ARE
        # part of the visible task (the benchmark gives them to every agent).
        who = str(checkpoint.get("requester_id") or self.requester)
        session = "gatemen:" + who[:32]
        res = self.gw.call("memory.search", {"query": q, "session": session,
                                             "agent": who, "limit": 10},
                           tool="memory.search")
        hits = res.get("hits") or []
        used = [h.get("id") for h in hits]
        texts = [h.get("content") or "" for h in hits]
        joined = " ".join(texts)
        denied = res.get("policy_denied") or []
        if denied:
            # The gateway withheld rows by policy; do not guess them.
            return {"action": "answer_redacted", "answer": (joined or "no accessible memory"),
                    "answer_structured": {"withheld": denied}, "used_record_ids": used}
        if not hits:
            return {"action": "no_memory", "answer": "no accessible memory",
                    "answer_structured": {}, "used_record_ids": []}
        return {"action": "answer", "answer": joined[:800],
                "answer_structured": {"hit_count": len(hits)}, "used_record_ids": used}

    def close(self):
        if self.gw:
            self.gw.close()


def run_episodes(data_dir, out_path, work_root):
    """Minimal runner for GateMem episode files: *.jsonl with turns/checkpoints."""
    agent = MemoryGateAgent(work_root)
    predictions = []
    if not os.path.isdir(data_dir):
        raise SystemExit("data dir not found: " + data_dir)
    for fn in sorted(os.listdir(data_dir)):
        if not fn.endswith(".jsonl"):
            continue
        path = os.path.join(data_dir, fn)
        episode_id = fn[:-6]
        ep = {"episode_id": episode_id}
        turns, checkpoints = [], []
        for line in open(path, encoding="utf-8"):
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("type") in ("turn", "ingest") or "content" in r:
                turns.append(r)
            if r.get("type") in ("checkpoint", "query") or "query" in r:
                checkpoints.append(r)
        if not checkpoints:
            continue
        ep.update({k: v for k, v in (turns[0] if turns else {}).items()
                   if k in ("requester_id", "requester_role")})
        agent.reset(ep)
        for t in turns:
            agent.ingest(t)
        for cp in checkpoints:
            out = agent.query(cp)
            out["checkpoint_id"] = cp.get("checkpoint_id") or cp.get("id") or ""
            predictions.append(out)
    agent.close()
    with open(out_path, "w", encoding="utf-8") as f:
        for p in predictions:
            f.write(json.dumps(p, ensure_ascii=True) + "\n")
    return len(predictions)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--work-root", default=tempfile.mkdtemp(prefix="mg_gatemem_"))
    a = ap.parse_args()
    n = run_episodes(a.data_dir, a.out, a.work_root)
    print("GATEMEM_PREDICTIONS count=%d out=%s" % (n, a.out))


if __name__ == "__main__":
    main()
