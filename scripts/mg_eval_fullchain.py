#!/usr/bin/env python3
"""End-to-end full-chain evaluation after R1-R5 (2026-12-24).

    python scripts/mg_eval_fullchain.py

Runs 7 layers against the REAL system, writing evals/results/fullchain_results.json:
  L1 acceptance baseline (13/13, selftest 7/7, 5-client NEW, 5 eval gates, manifest)
  L2 three-store trust gradient (two truths + one derived, status + rebuild dry-run)
  L3 governance closed loop in an ISOLATED memory.db copy
     (propose -> approve -> search -> policy/atomic denial -> forget -> proof)
  L4 plugins (4 enabled, identity 4-state, dreaming scan, hub status, llm-guard, disable/enable)
  L5 transports (stdio launcher + MCP 2026-07-28 stateless HTTP)
  L6 ops chain (install.ps1 -Mode status, doctor, backup list, checkpoint list)
  L7 quantitative summary with metric_kind labels

Never writes to production memory.db for L3 (isolated copy under a temp dir).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
OUT = os.path.join(ROOT, "evals", "results", "fullchain_results.json")
PY = sys.executable
PROD_DB = os.path.join(DATA, "data", "memory.db")
PROD_POLICY = os.path.join(DATA, "data", "policy.json")
IDENT = "reviewer@dyz-2026-12-20-21-05-15"


def _run(cmd, cwd=None, env=None, timeout=900):
    t = time.time()
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return {"rc": r.returncode, "out": (r.stdout or "").strip(),
            "err": (r.stderr or "").strip(),
            "ms": round((time.time() - t) * 1000, 1)}


def _script(name, *args, env=None, timeout=900):
    return _run([PY, os.path.join(HERE, name)] + [str(a) for a in args], env=env, timeout=timeout)


def _last(r):
    s = r["out"] or r["err"]
    return s.splitlines()[-1] if s else ""


def _check(results, layer, name, ok, detail="", metric_kind="endpoint", ms=None):
    results["layers"][layer].append({"name": name, "pass": bool(ok),
                                     "detail": str(detail)[:240], "metric_kind": metric_kind,
                                     "ms": ms})
    return bool(ok)


def main():
    results = {"metric_kind": "full-chain end-to-end verification (R1-R5)",
               "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
               "layers": {}, "summary": {}}
    L = results["layers"]
    for k in ("L1_acceptance", "L2_three_stores", "L3_governance_loop",
              "L4_plugins", "L5_transports", "L6_ops"):
        L[k] = []

    # ---------- L1 acceptance baseline ----------
    for name, args, kind in [
        ("acceptance_13", ["mg_acceptance.py"], "acceptance"),
        ("selftest_7", ["selftest_all.py"], "selftest"),
        ("clients_5_new", ["mg_verify_clients.py"], "client_handshake"),
        ("eval_gates_5", ["mg_eval_gate.py"], "eval_gate"),
        ("eval_manifest", ["mg_eval_manifest.py"], "integrity"),
        ("latency_gate", ["mg_latency_gate.py"], "latency"),
        ("eval_judge", ["mg_eval_judge.py"], "contract"),
    ]:
        r = _script(*args)
        _check(results, "L1_acceptance", name, r["rc"] == 0, _last(r), kind, r["ms"])

    # ---------- L2 three-store trust gradient ----------
    r = _script("mg_store.py", "status", "--json")
    try:
        st = json.loads(r["out"])
        s3 = st["stores"]
        ok = (s3["conversation"]["events"] > 0 and s3["knowledge"]["items"] > 0
              and s3["memory"]["memories"] > 0 and "2 truths" in st["model"])
        detail = "events=%s items=%s memories=%s" % (
            s3["conversation"]["events"], s3["knowledge"]["items"], s3["memory"]["memories"])
        _check(results, "L2_three_stores", "store_status", ok, detail, "three_store_status", r["ms"])
    except Exception as e:
        _check(results, "L2_three_stores", "store_status", False, str(e)[:160], "three_store_status", r["ms"])
    r = _script("mg_store.py", "rebuild")
    _check(results, "L2_three_stores", "rebuild_dry_run",
           r["rc"] == 0 and "REBUILD_DRY_RUN" in r["out"], _last(r), "derived_rebuild_dry_run", r["ms"])

    # ---------- L3 governance closed loop (ISOLATED DB) ----------
    iso = tempfile.mkdtemp(prefix="mg_fullchain_")
    idir = os.path.join(iso, "data")
    os.makedirs(idir, exist_ok=True)
    shutil.copy2(PROD_DB, os.path.join(idir, "memory.db"))
    shutil.copy2(PROD_POLICY, os.path.join(idir, "policy.json"))
    # mg_cli.call inherits os.environ; isolate explicitly and restore afterwards
    _saved_env = {k: os.environ.get(k) for k in ("MEMORY_GATE_DATA_DIR", "MEMORY_GATE_POLICY")}
    os.environ["MEMORY_GATE_DATA_DIR"] = idir
    os.environ["MEMORY_GATE_POLICY"] = os.path.join(idir, "policy.json")
    sys.path.insert(0, HERE)
    import mg_cli
    unique = "fullchain-%d" % int(time.time())
    # Note mg_cli.call spawns subprocess inheriting env; keys still from ~/.secrets
    try:
        pr = mg_cli.call("memory.propose", {
            "target": "notes/fullchain/" + unique,
            "content": "FULLCHAIN_PROBE_%s: governance closed loop verification" % unique,
            "source": "fullchain-eval", "proposed_by": "workbuddy",
            "reason": "isolated full-chain eval"})
        pid = pr.get("proposal_id")
        _check(results, "L3_governance_loop", "propose", bool(pid and not pr.get("raw")),
               "proposal_id=%s" % pid, "proposal", 0)
    except Exception as e:
        pid, pr = None, {}
        _check(results, "L3_governance_loop", "propose", False, str(e)[:160], "proposal", 0)
    try:
        dn = mg_cli.call("memory.propose", {
            "target": "notes/fullchain/" + unique + "-deny",
            "content": "FULLCHAIN_DENY: unauthorized agent must be rejected",
            "source": "fullchain-eval", "proposed_by": "unauthorized-agent"})
        _check(results, "L3_governance_loop", "default_deny",
               str(dn.get("raw", "")).startswith("ERROR: E_POLICY_DENY"),
               dn.get("raw", "")[:120], "policy_deny", 0)
    except Exception as e:
        _check(results, "L3_governance_loop", "default_deny", False, str(e)[:160], "policy_deny", 0)
    try:
        am = mg_cli.call("memory.propose", {
            "target": "notes/fullchain/" + unique + "-atomic",
            "content": "line one claim\nline two claim\nline three claim",
            "source": "fullchain-eval", "proposed_by": "workbuddy"})
        _check(results, "L3_governance_loop", "atomicity",
               str(am.get("raw", "")).startswith("ERROR: E_NOT_ATOMIC"),
               am.get("raw", "")[:120], "atomicity", 0)
    except Exception as e:
        _check(results, "L3_governance_loop", "atomicity", False, str(e)[:160], "atomicity", 0)
    mid = None
    if pid:
        try:
            ap = mg_cli.call("memory.approve", {"proposal_id": pid, "approved_by": "reviewer"})
            mid = ap.get("memory_id") or ap.get("id")
            _check(results, "L3_governance_loop", "approve",
                   bool(not ap.get("raw")) and bool(mid), str(ap)[:160], "approval", 0)
        except Exception as e:
            _check(results, "L3_governance_loop", "approve", False, str(e)[:160], "approval", 0)
    if mid:
        try:
            sr = mg_cli.call("memory.search", {"query": "FULLCHAIN_PROBE_" + unique, "limit": 5,
                                               "session": "fullchain", "agent": "workbuddy"})
            hit = any(h.get("id") == mid for h in (sr.get("hits") or []))
            _check(results, "L3_governance_loop", "search_after_approve", hit,
                   "returned=%s hit=%s" % (sr.get("returned"), hit), "retrieval", 0)
        except Exception as e:
            _check(results, "L3_governance_loop", "search_after_approve", False, str(e)[:160], "retrieval", 0)
        try:
            fg = mg_cli.call("memory.admin", {"action": "forget", "memory_id": mid, "mode": "hard"})
            _check(results, "L3_governance_loop", "forget",
                   not str(fg.get("raw", "")).startswith("ERROR:"), str(fg)[:160], "erasure", 0)
            fv = mg_cli.call("memory.admin", {"action": "forget_verify",
                                              "memory_id": mid, "mode": "hard"})
            _check(results, "L3_governance_loop", "forget_verify",
                   bool(fv.get("verified")), str(fv)[:160], "erasure_verify", 0)
            import sqlite3
            con = sqlite3.connect(os.path.join(idir, "memory.db"))
            eid = con.execute("select max(id) from erasures").fetchone()[0]
            con.close()
            pv = mg_cli.call("memory.admin", {"action": "proof_verify", "erasure_id": eid})
            _check(results, "L3_governance_loop", "erasure_proof_verify",
                   bool(pv.get("signature_valid")), str(pv)[:160], "erasure_proof", 0)
        except Exception as e:
            _check(results, "L3_governance_loop", "forget", False, str(e)[:160], "erasure", 0)
    for k, v in _saved_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    shutil.rmtree(iso, ignore_errors=True)

    # ---------- L4 plugins ----------
    r = _script("mg_plugins.py", "list")
    n_enabled = r["out"].count("enabled")
    _check(results, "L4_plugins", "plugins_enabled_4", n_enabled == 4,
           "enabled=%d" % n_enabled, "plugin_registry", r["ms"])
    sys.path.insert(0, os.path.join(ROOT, "plugins", "kollab-identity"))
    import mg_identity as I
    tok = I.issue(IDENT, session="fullchain", tool="memory.search")
    forged = tok[:-1] + ("A" if tok[-1] != "A" else "B")
    v1, v2, v3 = I.verify_token(tok), I.verify_token(forged), I.verify_token("")
    _check(results, "L4_plugins", "identity_4_state",
           v1.get("ok") and not v2.get("ok") and not v3.get("ok"),
           "valid=%s forged=%s missing=%s" % (v1.get("ok"), v2.get("reason"), v3.get("reason")),
           "identity_token", 0)
    vdir = os.path.join(HOME, "Documents", "deepseek-harness", "default-workspace",
                        "review_tmp", "crystal_bridge_test", "vault")
    r = _script(os.path.join(ROOT, "plugins", "kollab-dreaming", "mg_crystal_bridge.py"), "scan", "--vault", vdir)
    _check(results, "L4_plugins", "dreaming_scan", r["rc"] == 0 and "CRYSTAL_SCAN" in r["out"],
           _last(r), "propose_only_bridge", r["ms"])
    r = _script(os.path.join(ROOT, "plugins", "kollab-hub", "mg_hub.py"), "status")
    try:
        _hd = json.loads(r["out"])
        _hok = _hd.get("fail_closed") is True and "hub_control" in _hd and "enrolled" in _hd
        _hdetail = "enrolled=%s fail_closed=%s (status probe, no enrolment required)" % (
            _hd.get("enrolled"), _hd.get("fail_closed"))
    except Exception:
        _hok, _hdetail = False, r["err"][:120]
    _check(results, "L4_plugins", "hub_status_probe", _hok, _hdetail, "hub_control", r["ms"])
    r = _script(os.path.join(ROOT, "plugins", "llm-guard", "mg_llm_guard.py"), "status")
    guard_ok = '"ollama_up": true' in r["out"]
    _check(results, "L4_plugins", "llm_guard",
           guard_ok,
           ("ollama_up=true (embedded in HTTP daemon)" if guard_ok else r["out"][:160]),
           "watchdog", r["ms"])
    r1 = _script("mg_plugins.py", "disable", "kollab-identity")
    r2 = _script("mg_plugins.py", "status")
    r3 = _script("mg_plugins.py", "enable", "kollab-identity")
    _check(results, "L4_plugins", "plugin_toggle",
           r1["rc"] == 0 and r3["rc"] == 0 and "enabled" in r2["out"],
           "disable/enable roundtrip", "plugin_lifecycle", r1["ms"] + r3["ms"])

    # ---------- L5 transports ----------
    req = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
           "params": {"name": "memory.search",
                      "arguments": {"query": "治理", "limit": 1, "session": "fullchain", "agent": "workbuddy"}}}
    p = subprocess.run([PY, os.path.join(HERE, "mg_mcp_launcher.py")],
                       input="\n".join(json.dumps(x) for x in [
                           {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                           {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, req]) + "\n",
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    lines = [l for l in p.stdout.splitlines() if l.strip().startswith("{")]
    ok_stdio = len(lines) >= 3 and '"tools"' in lines[1] and '"result"' in lines[2]
    _check(results, "L5_transports", "stdio_launcher", ok_stdio,
           "lines=%d rc=%d" % (len(lines), p.returncode), "stdio_mcp", 0)
    r = _script("mg_http.py", "probe")
    _check(results, "L5_transports", "mcp_2026_07_28_http",
           r["rc"] == 0 and "MG_HTTP_PROBE_OK" in r["out"], _last(r), "stateless_http", r["ms"])

    # ---------- L6 ops ----------
    r = _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
              "-File", os.path.join(ROOT, "install.ps1"), "-Mode", "status"])
    _check(results, "L6_ops", "install_ps1_status",
           "memory-gate" in r["out"] and "STATUS_OK" in r["out"],
           _last(r), "install_entry", r["ms"])
    r = _script("mg_ops.py", "doctor")
    _check(results, "L6_ops", "doctor", r["rc"] == 0 and "DOCTOR_OK" in r["out"],
           _last(r), "doctor", r["ms"])
    r = _script("mg_ops.py", "backup", "list")
    _check(results, "L6_ops", "backup_list", r["rc"] == 0 and "backup-" in r["out"],
           _last(r), "backup", r["ms"])
    r = _script("mg_ops.py", "checkpoint", "list")
    _check(results, "L6_ops", "checkpoint_list", r["rc"] == 0, _last(r), "checkpoint", r["ms"])
    r = _script("mg_chain_incident.py", "check")
    _check(results, "L6_ops", "chain_incident_check",
           r["rc"] == 0 and ("CHAIN_INTACT" in r["out"] or "CHAIN_INCIDENT_DOCUMENTED" in r["out"]),
           _last(r), "audit_chain_monitor", r["ms"])

    # ---------- summary ----------
    allrows = [x for rows in L.values() for x in rows]
    passed = sum(1 for x in allrows if x["pass"])
    results["summary"] = {"total": len(allrows), "passed": passed,
                          "failed": len(allrows) - passed,
                          "pass_rate": round(passed / float(len(allrows)), 4),
                          "verdict": "FULLCHAIN_OK" if passed == len(allrows) else "FULLCHAIN_FAIL"}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)
    print("FULLCHAIN %s %d/%d (%.4f)" % (
        results["summary"]["verdict"], passed, len(allrows), results["summary"]["pass_rate"]))
    for k, rows in L.items():
        p = sum(1 for x in rows if x["pass"])
        print("  %-20s %d/%d" % (k, p, len(rows)))
        for x in rows:
            if not x["pass"]:
                print("    FAIL", x["name"], x["detail"])
    return 0 if passed == len(allrows) else 1


if __name__ == "__main__":
    sys.exit(main())
