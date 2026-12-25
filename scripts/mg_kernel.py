#!/usr/bin/env python3
"""B5 memory-gate kernel SDK — the small embeddable facade (v0.1).

    from mg_kernel import Kernel
    k = Kernel()
    k.status()
    k.search("三库", limit=3)          # in-process facade over the MCP tools
    k.propose("notes/example", "text", source="sdk")
    k.why(1)                           # evidence graph (B2)
    k.verify_passport(path)            # offline verify (B1)

    python scripts/mg_kernel.py demo | status | search <query> [--limit N]

This is the **kernel boundary** facade: one import + six verbs. It currently
delegates to the existing MCP stdio server (mg_cli.call) and the B1/B2
scripts, so it is a *thin* kernel interface — see compat/KERNEL_BOUNDARY.md
for the honest state of the line-count reduction (not yet 3-5k).
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

HOME = os.path.expanduser("~")
DB = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")


class Kernel:
    """Tiny embeddable facade: status / search / propose / approve / why / verify."""

    def __init__(self):
        self.scripts = HERE

    def _call(self, tool, args):
        import mg_cli
        return mg_cli.call(tool, args)

    def status(self):
        import sqlite3
        c = sqlite3.connect("file:%s?mode=ro" % DB.replace("?", "%3f"), uri=True)
        try:
            n = c.execute("SELECT COUNT(*) FROM memories WHERE tenant='default' AND deleted_at IS NULL AND erased_at IS NULL").fetchone()[0]
            a = c.execute("SELECT COUNT(*) FROM approvals WHERE tenant='default'").fetchone()[0]
            e = c.execute("SELECT COUNT(*) FROM erasures WHERE tenant='default'").fetchone()[0]
            return {"live_memories": n, "approvals": a, "erasures": e}
        finally:
            c.close()

    def search(self, query, limit=5, session="kernel-sdk", **kw):
        args = {"query": query, "session": session, "limit": limit}
        args.update(kw)
        return self._call("memory.search", args)

    def propose(self, target, content, source="kernel-sdk", **kw):
        args = {"target": target, "content": content, "source": source}
        args.update(kw)
        return self._call("memory.propose", args)

    def approve(self, proposal_id, **kw):
        args = {"proposal_id": int(proposal_id)}
        args.update(kw)
        return self._call("memory.approve", args)

    def why(self, memory_id):
        p = subprocess.run([sys.executable, os.path.join(HERE, "mg_evidence_graph.py"), "why",
                            str(int(memory_id)), "--json"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=60)
        try:
            return json.loads(p.stdout)
        except Exception:
            return {"error": (p.stdout or p.stderr)[:200]}

    def verify_passport(self, path):
        p = subprocess.run([sys.executable, os.path.join(HERE, "mg_passport.py"), "verify", path],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        return {"ok": p.returncode == 0, "output": (p.stdout or "").strip()[:300]}


def demo():
    k = Kernel()
    print("KERNEL_STATUS", json.dumps(k.status(), ensure_ascii=False))
    r = k.search("记忆", limit=3)
    print("KERNEL_SEARCH keys:", sorted(list(r)[:8]), "returned=", r.get("returned"))
    print("KERNEL_WHY keys:", sorted(list(k.why(1))[:8]))
    pp = os.path.join(HOME, ".ai-memory-gate", "passports", "passport-smoke.mgpack")
    if os.path.isfile(pp):
        print("KERNEL_PASSPORT", k.verify_passport(pp))
    print("KERNEL_DEMO_OK")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo"); sub.add_parser("status")
    s = sub.add_parser("search"); s.add_argument("query"); s.add_argument("--limit", type=int, default=3)
    ns = ap.parse_args()
    k = Kernel()
    if ns.cmd == "demo": return demo()
    if ns.cmd == "status": print(json.dumps(k.status(), ensure_ascii=False)); return 0
    print(json.dumps(k.search(ns.query, ns.limit), ensure_ascii=False)[:500]); return 0


if __name__ == "__main__":
    sys.exit(main())
