#!/usr/bin/env python3
"""Thin Python SDK for ai-memory-gate (v1, 2026-12-21).

    from mg_client import MemoryGate
    mg = MemoryGate()
    r = mg.search("治理", limit=3, session="my-agent")   # -> dict with hits/returned/...
    mg.health_check()

This is a convenience wrapper around mg_cli.call (same MCP stdio path and the same
gate/policy/tenant as every other client). Nothing is bypassed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_cli


class MemoryGate:
    def __init__(self, agent="workbuddy"):
        self.agent = agent

    def _call(self, tool, args):
        return mg_cli.call(tool, args)

    # -- read -------------------------------------------------------------
    def search(self, query, limit=3, session="sdk", **kw):
        a = {"query": query, "limit": limit, "session": session, "agent": self.agent}
        a.update(kw)
        return self._call("memory.search", a)

    def conversation_search(self, query, limit=3, session="sdk", **kw):
        a = {"query": query, "limit": limit, "session": session}
        a.update(kw)
        return self._call("conversation.search", a)

    def knowledge_search(self, query, limit=3, session="sdk", **kw):
        a = {"query": query, "limit": limit, "session": session}
        a.update(kw)
        return self._call("knowledge.search", a)

    def health_check(self):
        return self._call("health.check", {})

    # -- write (still goes through the approval gate) ----------------------
    def propose(self, target, content, source="sdk", reason=""):
        a = {"target": target, "content": content, "source": source, "proposed_by": self.agent}
        if reason:
            a["reason"] = reason
        return self._call("memory.propose", a)

    def approve(self, proposal_id, by="reviewer", note=""):
        a = {"proposal_id": proposal_id, "approved_by": by}
        if note:
            a["note"] = note
        return self._call("memory.approve", a)

    def admin(self, action, **kw):
        a = {"action": action}
        a.update(kw)
        return self._call("memory.admin", a)


if __name__ == "__main__":
    import json
    mg = MemoryGate()
    r = mg.search("治理", limit=2, session="sdk-smoke")
    print(json.dumps({"returned": r.get("returned"), "ids": [h.get("id") for h in r.get("hits", [])]}, ensure_ascii=False))
