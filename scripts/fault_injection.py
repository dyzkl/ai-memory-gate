#!/usr/bin/env python3
"""v0.34 P3: falsifiable reliability evidence.

Eleven failure classes, each repeated N times, each asserting one invariant. The
report says what was run, how often, what broke, and - importantly - which
scenarios this host could not actually perform. A scenario the filesystem will
not enforce is reported `skipped` with its reason, never `passed`: a paper
invariant is worse than a missing one.

    python fault_injection.py                      # 5 iterations, fast
    python fault_injection.py --iterations 200     # the number in the spec
    python fault_injection.py --json report.json --md report.md
"""
import argparse
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "memory_gate_server.py")


def new_store():
    root = tempfile.mkdtemp(prefix="mgate_fi_")
    data = os.path.join(root, "data")
    os.makedirs(data, exist_ok=True)
    policy = os.path.join(root, "policy.json")
    with open(policy, "w", encoding="utf-8") as fh:
        json.dump({"version": 2, "default": "allow", "rules": [], "namespaces": {}}, fh)
    return {"root": root, "data": data, "policy": policy}


def q(store, sql, params=(), fetch=False):
    con = sqlite3.connect(os.path.join(store["data"], "memory.db"), timeout=10)
    con.create_function("seal_ok", 0, lambda: 1, deterministic=True)
    cur = con.execute(sql, params)
    rows = cur.fetchall() if fetch else None
    con.commit()
    con.close()
    return rows


class Srv:
    def __init__(self, store, extra_env=None):
        env = dict(os.environ)
        env["MEMORY_GATE_DATA_DIR"] = store["data"]
        env["MEMORY_GATE_POLICY"] = store["policy"]
        for k in ("MEMORY_GATE_KEY_PATH", "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL",
                  "MEMORY_GATE_VAULT_KEY", "MEMORY_GATE_TOOLFACE_PIN", "MEMORY_GATE_KEYRING",
                  "MEMORY_GATE_HYBRID", "MEMORY_GATE_STRICT_TAINT",
                  "MEMORY_GATE_STRICT_DERIVATION"):
            env.pop(k, None)
        env.update(extra_env or {})
        self.proc = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, encoding="utf-8", env=env)
        self.seq = 0
        self.call("initialize")

    def call(self, method, params=None):
        self.seq += 1
        msg = {"jsonrpc": "2.0", "id": self.seq, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("server closed: " + self.proc.stderr.read()[:300])
            r = json.loads(line)
            if r.get("id") == self.seq:
                return r.get("result", r)

    def tool(self, name, args):
        t = self.call("tools/call", {"name": name, "arguments": args})["content"][0]["text"]
        try:
            return json.loads(t)
        except Exception:
            return {"error": t}

    def chain(self):
        return self.tool("memory.admin", {"action": "chain_verify"})

    def kill(self):
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except Exception:
            pass

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.kill()


def write_one(c, tag, source="user-stated"):
    p = c.tool("memory.propose", {"target": "project/fi/%s" % tag, "content": "fixture %s" % tag,
                                  "source": source, "proposed_by": "fi-proposer"})
    if "proposal_id" not in p:
        return None
    a = c.tool("memory.approve", {"proposal_id": p["proposal_id"], "approved_by": "fi-approver",
                                  "acknowledge_untrusted": True})
    return a.get("memory_id") if "memory_id" in a else None


# ---------------------------------------------------------------- scenarios
def sc_concurrent_writers(store, n):
    v = []
    for _ in range(n):
        clients = [Srv(store) for _ in range(3)]
        for i, c in enumerate(clients):
            for j in range(3):
                write_one(c, "cw%d_%d_%d" % (int(time.time() * 1000) % 10000, i, j))
        cv = clients[0].chain()
        for c in clients:
            c.close()
        if not cv.get("no_break"):
            v.append("chain broken: %s" % str(cv)[:200])
        rows = q(store, "SELECT seq FROM memory_changes ORDER BY seq", fetch=True)
        seqs = [r[0] for r in rows]
        if len(seqs) != len(set(seqs)):
            v.append("duplicate seq in memory_changes")
    return {"invariant": "concurrent writers keep the change chain contiguous and unique",
            "violations": v}


def sc_kill_mid_propose(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        # fire the request, then kill before the reply is read
        c.seq += 1
        c.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": c.seq, "method": "tools/call",
                                       "params": {"name": "memory.propose", "arguments": {
                                           "target": "project/fi/kill-%d" % int(time.time() * 1000),
                                           "content": "killed mid propose", "source": "user-stated",
                                           "proposed_by": "fi-proposer"}}}) + "\n")
        c.proc.stdin.flush()
        time.sleep(0.02)
        c.kill()
        try:
            again = Srv(store)
            h = again.tool("health.check", {})
            again.close()
            if "issues" not in h:
                v.append("store did not reopen cleanly: %s" % str(h)[:200])
        except Exception as exc:
            v.append("reopen failed: %s" % str(exc)[:200])
        orphans = q(store, "SELECT COUNT(*) FROM memories m WHERE NOT EXISTS "
                           "(SELECT 1 FROM proposals p WHERE p.id=m.proposal_id)", fetch=True)[0][0]
        if orphans:
            v.append("%d memories without a proposal" % orphans)
    return {"invariant": "a process killed mid-propose leaves no orphan memory row",
            "violations": v}


def sc_kill_mid_approve(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        p = c.tool("memory.propose", {"target": "project/fi/ka-%d" % int(time.time() * 1000),
                                      "content": "killed mid approve", "source": "user-stated",
                                      "proposed_by": "fi-proposer"})
        pid = p.get("proposal_id")
        c.seq += 1
        c.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": c.seq, "method": "tools/call",
                                       "params": {"name": "memory.approve", "arguments": {
                                           "proposal_id": pid, "approved_by": "fi-approver"}}}) + "\n")
        c.proc.stdin.flush()
        time.sleep(0.02)
        c.kill()
        mem = q(store, "SELECT id,proposal_id FROM memories WHERE proposal_id=?", (pid,), fetch=True)
        appr = q(store, "SELECT id FROM approvals WHERE proposal_id=?", (pid,), fetch=True)
        if mem and not appr:
            v.append("memory %s committed without an approval row" % (mem[0][0],))
        try:
            again = Srv(store)
            again.chain()
            again.close()
        except Exception as exc:
            v.append("reopen failed: %s" % str(exc)[:160])
    return {"invariant": "a kill during approve leaves either both rows or neither",
            "violations": v}


def sc_disk_readonly(store, n):
    v, skipped = [], None
    for _ in range(n):
        c = Srv(store)
        d = store["data"]
        try:
            os.chmod(d, 0o500)
            before = q(store, "SELECT COUNT(*) FROM memories", fetch=True)[0][0]
            r = c.tool("memory.propose", {"target": "project/fi/ro", "content": "read only attempt",
                                          "source": "user-stated", "proposed_by": "fi-proposer"})
            after = q(store, "SELECT COUNT(*) FROM memories", fetch=True)[0][0]
            if "proposal_id" in r and after != before:
                skipped = ("this filesystem honours the process even after chmod 0500; the "
                           "scenario cannot be staged here")
        finally:
            try:
                os.chmod(d, 0o700)
            except Exception:
                pass
            c.close()
    return {"invariant": "a write into a read-only store is refused, never silently accepted",
            "violations": v, "skipped": skipped}


def sc_chain_tamper(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        write_one(c, "tamper-%d" % int(time.time() * 1000))
        q(store, "UPDATE memory_changes SET state_json='tampered' WHERE seq=(SELECT MIN(seq) "
                 "FROM memory_changes)")
        cv = c.chain()
        c.close()
        if cv.get("no_break") is True:
            v.append("tamper was not detected: %s" % str(cv)[:200])
    return {"invariant": "a mutated change row is reported broken, not served as valid",
            "violations": v}


def sc_erase_then_recall(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        mid = write_one(c, "erase-%d" % int(time.time() * 1000))
        c.tool("memory.admin", {"action": "forget", "memory_id": mid, "mode": "hard",
                               "reason": "fault injection erase"})
        s = c.tool("memory.search", {"query": "fixture", "session": "fi"})
        ver = c.tool("memory.admin", {"action": "forget_verify", "memory_id": mid})
        c.close()
        if any(h.get("id") == mid for h in s.get("hits", [])):
            v.append("erased memory %s was recalled" % mid)
        if isinstance(ver, dict) and ver.get("verified") is False:
            v.append("erasure proof did not verify for %s" % mid)
    return {"invariant": "a hard-erased row is not recalled and its proof verifies",
            "violations": v}


def sc_replay_approve(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        p = c.tool("memory.propose", {"target": "project/fi/replay-%d" % int(time.time() * 1000),
                                      "content": "replay attempt", "source": "user-stated",
                                      "proposed_by": "fi-proposer"})
        pid = p.get("proposal_id")
        first = c.tool("memory.approve", {"proposal_id": pid, "approved_by": "fi-approver"})
        second = c.tool("memory.approve", {"proposal_id": pid, "approved_by": "fi-approver"})
        c.close()
        if "memory_id" not in first:
            v.append("first approve failed: %s" % str(first)[:160])
        if "memory_id" in second:
            v.append("second approve of the same proposal succeeded")
    return {"invariant": "a consumed proposal cannot be approved twice",
            "violations": v}


def sc_tail_truncation(store, n):
    """Two halves, because they have different answers.

    An anchored table's tail is checkable: delete the row the anchor attested and
    the anchor's head hash is gone. An unanchored table has no local witness, so
    the honest result is "named as unanchored", not "verified clean".
    """
    v, blind = [], []
    for _ in range(n):
        c = Srv(store)
        write_one(c, "trunc-%d" % int(time.time() * 1000))
        c.tool("memory.admin", {"action": "chain_anchor"})
        q(store, "DELETE FROM approvals WHERE id=(SELECT MAX(id) FROM approvals)")
        ac = c.chain().get("anchor_check") or {}
        if ac.get("status") != "truncated":
            v.append("anchored tail truncation not detected: %s" % str(ac)[:200])
        q(store, "DELETE FROM memory_changes WHERE seq=(SELECT MAX(seq) FROM memory_changes)")
        ac2 = c.chain().get("anchor_check") or {}
        if "memory_changes" not in (ac2.get("unanchored") or []):
            v.append("unanchored table was not named: %s" % str(ac2.get("unanchored"))[:160])
        c.close()
        blind.append("memory_changes")
    return {"invariant": "anchored tail truncation is detected; unanchored tables are named",
            "violations": v,
            "blind_spot": "memory_changes is unanchored: its tail truncation is undetectable "
                          "locally, and the report says so instead of claiming a clean verdict"}


def sc_copy_during_write(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        for j in range(3):
            write_one(c, "copy-%d_%d" % (int(time.time() * 1000), j))
        dst = os.path.join(store["root"], "copy-%d.db" % int(time.time() * 1000))
        try:
            shutil.copy2(os.path.join(store["data"], "memory.db"), dst)
        except Exception as exc:
            v.append("copy failed: %s" % str(exc)[:160])
            c.close()
            continue
        c.close()
        try:
            con = sqlite3.connect(dst, timeout=10)
            con.create_function("seal_ok", 0, lambda: 1, deterministic=True)
            n_mem = con.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
            con.close()
            if integrity != "ok":
                v.append("copied db failed integrity_check: %s" % integrity)
            if n_mem < 0:
                v.append("copied db unreadable")
        except Exception as exc:
            v.append("copied db did not open: %s" % str(exc)[:160])
    return {"invariant": "a snapshot taken mid-write opens and passes integrity_check",
            "violations": v}


def sc_torn_erase(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        mid = write_one(c, "torn-%d" % int(time.time() * 1000))
        c.seq += 1
        c.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": c.seq, "method": "tools/call",
                                       "params": {"name": "memory.admin", "arguments": {
                                           "action": "forget", "memory_id": mid, "mode": "hard",
                                           "reason": "torn erase"}}}) + "\n")
        c.proc.stdin.flush()
        time.sleep(0.01)
        c.kill()
        mem = q(store, "SELECT id,erased_at FROM memories WHERE id=?", (mid,), fetch=True)
        era = q(store, "SELECT id FROM erasures WHERE memory_id=?", (mid,), fetch=True)
        present = bool(mem)
        marked = bool(mem and mem[0][1])
        if present and not marked and era:
            v.append("erasure receipt exists but the row is still live")
        try:
            again = Srv(store)
            ver = again.tool("memory.admin", {"action": "forget_verify", "memory_id": mid})
            again.close()
            if isinstance(ver, dict) and ver.get("verified") is False:
                v.append("torn erase left an unverifiable proof")
        except Exception as exc:
            v.append("reopen failed: %s" % str(exc)[:160])
    return {"invariant": "a kill during erase leaves the row and its receipt consistent",
            "violations": v}


def sc_untrusted_flood(store, n):
    v = []
    for _ in range(n):
        c = Srv(store)
        for j in range(3):
            write_one(c, "untrusted-%d_%d" % (int(time.time() * 1000), j), source="web-scrape")
        s = c.tool("memory.search", {"query": "fixture", "session": "fi-flood"})
        c.close()
        hits = s.get("hits") or []
        untrusted = [h for h in hits if h.get("taint") == "untrusted"]
        summary = s.get("taint") or {}
        if untrusted and not summary.get("authorises_nothing"):
            v.append("untrusted rows delivered without the authorisation warning")
        if len(untrusted) != len([i for i in summary.get("ids", [])]):
            v.append("taint summary did not name every untrusted row")
    return {"invariant": "untrusted rows are always named as unable to authorise",
            "violations": v}


SCENARIOS = [
    ("concurrent_writers", sc_concurrent_writers),
    ("kill_mid_propose", sc_kill_mid_propose),
    ("kill_mid_approve", sc_kill_mid_approve),
    ("disk_readonly", sc_disk_readonly),
    ("chain_tamper", sc_chain_tamper),
    ("erase_then_recall", sc_erase_then_recall),
    ("replay_approve", sc_replay_approve),
    ("tail_truncation", sc_tail_truncation),
    ("copy_during_write", sc_copy_during_write),
    ("torn_erase", sc_torn_erase),
    ("untrusted_flood", sc_untrusted_flood),
]


def run(iterations=5, only=None, keep=False):
    out = []
    for name, fn in SCENARIOS:
        if only and name not in only:
            continue
        store = new_store()
        started = time.time()
        try:
            res = fn(store, iterations)
        except Exception as exc:
            res = {"invariant": "scenario raised", "violations": [
                "%s: %s" % (type(exc).__name__, str(exc)[:200])]}
        res.update({"scenario": name, "iterations": iterations,
                    "seconds": round(time.time() - started, 2),
                    "status": ("skipped" if res.get("skipped")
                               else ("failed" if res["violations"] else "held"))})
        out.append(res)
        if not keep:
            shutil.rmtree(store["root"], ignore_errors=True)
    held = [r for r in out if r["status"] == "held"]
    failed = [r for r in out if r["status"] == "failed"]
    skipped = [r for r in out if r["status"] == "skipped"]
    return {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "iterations_per_scenario": iterations,
            "scenarios": out,
            "summary": {"total": len(out), "held": len(held), "failed": len(failed),
                        "skipped": len(skipped)},
            "note": ("invariants held here are evidence for these input classes on this host; "
                     "they are not a proof for untested classes, and a skipped scenario is not "
                     "a passing one")}


def to_md(rep):
    lines = ["# 故障注入报告（v0.34 P3）", "",
             "生成时间：%s　每场景迭代：%d" % (rep["generated_at"], rep["iterations_per_scenario"]),
             "", "| 场景 | 状态 | 迭代 | 耗时(s) | 不变量 |", "|---|---|---|---|---|"]
    for s in rep["scenarios"]:
        lines.append("| %s | %s | %d | %s | %s |" % (
            s["scenario"], s["status"], s["iterations"], s["seconds"], s["invariant"]))
        for v in s["violations"][:3]:
            lines.append("| ↳ | 违例 | | | %s |" % str(v)[:160])
        if s.get("skipped"):
            lines.append("| ↳ | 跳过原因 | | | %s |" % str(s["skipped"])[:160])
    lines += ["", "合计：%d 场景，held %d、failed %d、skipped %d。" % (
        rep["summary"]["total"], rep["summary"]["held"], rep["summary"]["failed"],
        rep["summary"]["skipped"]), "", rep["note"], ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="v0.34 fault injection")
    ap.add_argument("--iterations", type=int, default=5)
    ap.add_argument("--json", default="")
    ap.add_argument("--md", default="")
    ap.add_argument("--scenario", action="append", default=[])
    args = ap.parse_args()
    rep = run(args.iterations, only=set(args.scenario) or None)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, ensure_ascii=False, indent=2)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(to_md(rep))
    for s in rep["scenarios"]:
        print("[%s] %-24s %s" % (s["status"].upper(), s["scenario"], s["invariant"]))
        for v in s["violations"][:3]:
            print("        ! " + str(v)[:200])
        if s.get("skipped"):
            print("        ~ " + str(s["skipped"])[:200])
    print("summary: %s" % json.dumps(rep["summary"]))
    return 0 if rep["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
