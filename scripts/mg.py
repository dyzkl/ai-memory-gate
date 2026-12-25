#!/usr/bin/env python3
"""One friendly entry point for local memory-gate (v0.39.3).

11 mg_* scripts are powerful but hard to discover. This wraps the common
workflows into 4 commands; power users can still call the individual scripts.

  python mg.py quickstart        # one-shot health + config + verify + store check
  python mg.py status            # compact status: governance/config/hooks/auto/stores
  python mg.py remember <text>   # propose a memory (with source + agent)
  python mg.py recall <query>    # search shared memory (graded, with abstain)
  python mg.py review            # pending proposal list (human approval queue)
  python mg.py help              # learn what the 11 power scripts do
"""
import os
import argparse, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
_DOCTOR_ARGS = []
PY = sys.executable


def run(script, *args, capture=True):
    path = script if os.path.isabs(script) else os.path.join(HERE, script)
    cmd = [PY, path] + [str(a) for a in args]
    if capture:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    return 0, "", ""


def _plugin_script(pid):
    try:
        import mg_plugins as PL
        return PL.require_entry(pid)
    except Exception as e:
        print("E_PLUGIN:", str(e)[:200])
        return None


def cmd_plugins(args=()):
    rc, out, err = run("mg_plugins.py", *args)
    print(out or err[:300])
    return rc


def cmd_http(args=()):
    rc, out, err = run("mg_http.py", *args)
    print(out or err[:300])
    return rc


def cmd_package(args=()):
    rc, out, err = run("mg_pack.py", *args)
    print(out or err[:300])
    return rc


def cmd_middleware(args=()):
    rc, out, err = run("mg_middleware.py", *args)
    print(out or err[:300])
    return rc


def cmd_evolve(args=()):
    rc, out, err = run("mg_evolve.py", *args)
    print(out or err[:400])
    return rc


def cmd_export(args=()):
    rc, out, err = run("mg_export_fava.py", *args)
    print(out or err[:400])
    return rc


def cmd_passthrough(script, args=()):
    rc, out, err = run(script, *args)
    print(out or err[:400])
    return rc


def cmd_quickstart():
    print("=== memory-gate quickstart ===")
    steps = [
        ("governance", "mg_sync.py", ["check"]),
        ("config", "mg_config.py", ["check"]),
        ("retrieval regression", "selftest_v38_mcp_diagnostic.py", []),
        ("cli regression", "selftest_v38_mgcli.py", []),
        ("store integrity", "verify_offline.py", ["store",
            os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db"),
            "729e85a45a681f369a7fdfb2de9432664f71c708de053f16b001fcec2d97cca0,ff47ca6480183fbba36e76082b1d414cbc83ae47905dcdbf878cdbe730b8017b"]),
    ]
    ok = True
    for label, script, args in steps:
        rc, out, err = run(script, *args)
        first = out.splitlines()[0] if out else (err.splitlines()[0] if err else "(no output)")
        print("  %-20s %s %s" % (label, "PASS" if rc == 0 else "FAIL", first[:90]))
        ok = ok and rc == 0
    print("QUICKSTART %s" % ("OK" if ok else "HAS_FAILURES"))
    return 0 if ok else 1


def cmd_status_legacy():
    for label, script, args in (
        ("governance", "mg_sync.py", ["check"]),
        ("config", "mg_config.py", ["check"]),
        ("hooks", "mg_hooks.py", ["--status"]),
        ("auto-ingest", "mg_auto_ingest.py", ["--status"]),
    ):
        rc, out, err = run(script, *args)
        print("--- %s ---" % label)
        print(out[:500] if out else (err[:200] or "(no output)"))
    for name, path in (("memory", os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")),
                       ("conversation", os.path.join(os.path.expanduser("~"), ".conv-db", "conversation.db")),
                       ("knowledge", os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db"))):
        if os.path.isfile(path):
            import sqlite3
            c = sqlite3.connect(path)
            t = c.execute("select name from sqlite_master where type='table' limit 1").fetchone()
            size = round(os.path.getsize(path)/1048576, 1)
            print("--- %s: %.1f MB, table %s ---" % (name, size, t[0] if t else "?"))
            c.close()
    return 0


def cmd_status(args=()):
    rc, out, err = run("mg_ops.py", "status", *args)
    print(out or err[:300])
    return rc


def cmd_remember(text, agent="workbuddy", source="mg.py"):
    rc, out, err = run("mg_cli.py", "propose", "notes/quick", text, "--source", source, "--agent", agent)
    print(out or err)
    return rc


def cmd_recall(query, agent="workbuddy"):
    rc, out, err = run("mg_cli.py", "search", query, "--agent", agent, "--session", "mg-recall", "--verbose")
    print(out or err)
    return rc


def cmd_review():
    rc, out, err = run("mg_review.py", "list", "--group", "target")
    print(out or err)
    return rc


def cmd_help():
    print("""START HERE: see START_HERE.md (one page), skills/memory-gate/SKILL.md (Agent guide).
Unified CLI (mg <cmd>):
  status | doctor [--fix] | release [--note] | backup create|list|restore
  checkpoint create|list|restore | access | gateway | llmguard | service
  install | upgrade | uninstall   (or: install.ps1 -Mode host|client|upgrade|uninstall|status)
  store status|rebuild            (three-store trust gradient: two truths + one derived)
  plugins list|enable|disable     (kollab-identity / kollab-dreaming / kollab-hub / llm-guard)
  http start|stop|status|probe    (MCP 2026-07-28 stateless HTTP, optional, 127.0.0.1:8766)
  identity | hub | selfcheck <agent>
  remember | recall | search | review | maintain | quickstart | onboard | compat | migrate

Power scripts (call directly for full options):
  scripts/mg_ops.py  ops dispatcher (status/doctor/release/backup/checkpoint)
  scripts/mg_sync.py governance: init/check/commit/log/status
  scripts/mg_config.py / mg_contract.py  config + frozen tool contract
  scripts/mg_cli.py / mg_review.py / mg_capture.py / mg_hooks.py  CLI + review + capture
  scripts/mg_verify_clients.py / mg_acceptance.py / selftest_all.py  verification
  scripts/verify_offline.py  independent store verifier
  archive/ & research/  non-runtime historical assets (R4)
""")
    return 0


def cmd_maintain(note):
    """One command: mg_sync check -> commit (if drift) -> copy tracked to
    harness-review -> git add/commit -> mg_sync check."""
    import shutil, subprocess
    print("=== maintain ===")
    # 2026-12-23 Phase5c: refuse to run from a non-authoritative copy.
    # The manifest is the single source of truth for where edits must live.
    try:
        _mp = os.path.join(SKILL, "MANIFEST.json")
        _man = json.load(open(_mp, encoding="utf-8")) if os.path.isfile(_mp) else {}
        _auth = _man.get("authoritative_source")
        if _auth and os.path.normcase(os.path.abspath(_auth)) != os.path.normcase(os.path.abspath(SKILL)):
            print("E_NOT_AUTHORITATIVE: maintain must run from the authoritative source.")
            print("  authoritative_source = " + str(_auth))
            print("  current source       = " + SKILL)
            print("  run: python \"%s\\scripts\\mg.py\" maintain --note \"...\"" % _auth)
            return 2
    except Exception:
        pass
    rc, out, err = run("mg_sync.py", "check")
    print(out.splitlines()[0] if out else (err[:200] or "(no output)"))
    if "SYNC_DRIFT" in out:
        rc, out, err = run("mg_sync.py", "commit", "--note", note or "maintenance")
        print(out.splitlines()[0] if out else err[:200])
    elif "SYNC_OK" not in out:
        print("UNEXPECTED check output; stop"); return 1
    try:
        import mg_sync as M
        src = M.SKILL
        targets = [("harness-review", M.CONSUMERS["harness-review"])]
        if "runtime" in M.CONSUMERS:
            targets.append(("runtime", M.CONSUMERS["runtime"]))
        for tname, dst in targets:
            n = 0
            for rel in M.TRACKED:
                s = os.path.join(src, rel.replace("/", os.sep))
                d = os.path.join(dst, rel.replace("/", os.sep))
                if os.path.isfile(s):
                    os.makedirs(os.path.dirname(d), exist_ok=True)
                    if (not os.path.isfile(d)) or open(s, "rb").read() != open(d, "rb").read():
                        shutil.copy2(s, d); n += 1
            print("copied to %s: %d" % (tname, n))
        dst = M.CONSUMERS["harness-review"]
        subprocess.run(["git", "-C", dst, "add", "-A"], check=False)
        st = subprocess.run(["git", "-C", dst, "status", "--porcelain"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if st.stdout.strip():
            r = subprocess.run(["git", "-C", dst, "commit", "-m", note or "maintenance"], capture_output=True, text=True, encoding="utf-8", errors="replace")
            print((r.stdout or r.stderr or "").splitlines()[-1] if (r.stdout or r.stderr) else "git commit done")
        else:
            print("harness-review: nothing to commit")
    except Exception as exc:
        print("copy/git step failed:", str(exc)[:200]); return 1
    rc, out, err = run("mg_sync.py", "check")
    print(out.splitlines()[0] if out else err[:200])
    ok = "SYNC_OK" in out
    if ok:
        # Phase1 W4: automatic memory.db online backup after every maintain
        try:
            run("mg_ops.py", "backup", "create", "--auto")
        except Exception:
            pass
    return 0 if ok else 1


def cmd_onboard():
    """Read-only onboarding check: data dir, Ollama/embedding availability,
    client MCP configs, and the core checks. Prints ONBOARD_READY when usable."""
    import urllib.request
    print("=== memory-gate onboard (read-only) ===")
    dd = os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
    print("data_dir: %s  exists=%s" % (dd, os.path.isdir(dd)))
    model = (os.environ.get("MG_EMBED_MODEL") or "bge-m3").strip()
    url = (os.environ.get("MG_OLLAMA_URL") or "http://127.0.0.1:11434").strip().rstrip("/")
    ollama_ok, models = False, []
    try:
        with urllib.request.urlopen(url + "/api/tags", timeout=2) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        models = [str(x.get("name", "")) for x in (d.get("models") or [])]
        ollama_ok = True
    except Exception:
        pass
    has_model = any(model in x for x in models)
    print("ollama: reachable=%s models=%d has_%s=%s" % (ollama_ok, len(models), model, has_model))
    if ollama_ok and has_model:
        print("HYBRID: recommended ON (embedding model available)")
    elif ollama_ok:
        print("HYBRID: recommended OFF until `ollama pull %s` (lexical-only works now)" % model)
    else:
        print("HYBRID: recommended OFF (Ollama not reachable; FTS lexical-only works)")
    # client MCP registrations
    try:
        wb = json.load(open(os.path.join(os.path.expanduser("~"), ".workbuddy", "mcp.json"), encoding="utf-8"))
        has_wb = "ai-memory-gate" in (wb.get("mcpServers") or {})
    except Exception:
        has_wb = False
    def _has(path, needle="memory-gate"):
        try:
            return needle in open(path, encoding="utf-8", errors="ignore").read()
        except Exception:
            return False
    checks = {
        "workbuddy": has_wb,
        "harness": _has(os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "dsh-memory-gate-bundle", "cordis.patch.yml")),
        "lobsterai": _has(os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "LobsterAI", "dsh-profile", "profiles", "lobsterai", "cordis.patch.yml")),
        "kollab": _has(os.path.join(os.path.expanduser("~"), ".kollab", "mcp", "mcp_settings.json")),
    }
    print("clients: " + "  ".join("%s=%s" % (k, "yes" if v else "no") for k, v in checks.items()))
    ok = True
    for label, script, args in (("config", "mg_config.py", ["check"]), ("contract", "mg_contract.py", [])):
        rc, out, err = run(script, *args)
        line = out.splitlines()[0] if out else (err[:120] or "(no output)")
        print("%-10s %s %s" % (label, "PASS" if rc == 0 else "FAIL", line[:90]))
        ok = ok and rc == 0
    print("ONBOARD_%s" % ("READY" if ok else "NOT_READY"))
    return 0 if ok else 1


def _wiring():
    """Per-client wiring check: config exists / entry exists / command path exists / args path exists."""
    import re as _re
    out = {}
    for name, path, key in (
            ("workbuddy", os.path.join(os.path.expanduser("~"), ".workbuddy", "mcp.json"), "mcpServers"),
            ("kollab", os.path.join(os.path.expanduser("~"), ".kollab", "mcp", "mcp_settings.json"), "servers")):
        try:
            d = json.load(open(path, encoding="utf-8"))
            e = (d.get(key) or {}).get("ai-memory-gate") or {}
            cmd = str(e.get("command") or "").strip().strip('"')
            args = e.get("args") or []
            arg0 = str(args[0]) if args else ""
            out[name] = {"config": os.path.isfile(path), "entry": bool(e),
                         "command": bool(cmd) and os.path.exists(cmd),
                         "args": bool(arg0) and os.path.exists(arg0)}
        except Exception as exc:
            out[name] = {"config": False, "entry": False, "command": False, "args": False, "err": str(exc)[:60]}
    for name, path in (
            ("harness", os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "dsh-memory-gate-bundle", "cordis.patch.yml")),
            ("lobsterai", os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "LobsterAI", "dsh-profile", "profiles", "lobsterai", "cordis.patch.yml"))):
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
            idx = next(i for i, l in enumerate(lines)
                       if "memory_gate_server.py" in l or "mg_mcp_launcher.py" in l)
            arg = lines[idx].strip()
            if arg.startswith("-"):
                arg = arg[1:].strip()
            arg = arg.strip().strip("'\"")
            cmd = ""
            for j in range(idx - 1, -1, -1):
                ls = lines[j].strip()
                if ls.startswith("command:"):
                    cmd = ls.split(":", 1)[1].strip().strip("'\"")
                    break
            out[name] = {"config": True, "entry": True,
                         "command": bool(cmd) and os.path.exists(cmd),
                         "args": bool(arg) and os.path.exists(arg)}
        except Exception as exc:
            out[name] = {"config": os.path.isfile(path), "entry": False, "command": False, "args": False,
                         "err": str(exc)[:60]}
    return out


def cmd_compat():
    """Upgrade gate: compare installed agent runtime versions with the tested
    matrix (COMPAT.json) + run the frozen toolface contract check."""
    import glob as _glob
    try:
        comp = json.load(open(os.path.join(SKILL, "COMPAT.json"), encoding="utf-8"))
    except Exception:
        print("COMPAT.json missing"); return 1
    ct = comp.get("contract") or {}
    print("memory-gate %s | protocol %s | contract v%s %s / %s tools" % (
        comp.get("memory_gate"), comp.get("memory_gate_protocol"), ct.get("version"),
        (ct.get("toolface_sha256") or "")[:12], ct.get("tool_count")))
    print("python %s | mcp handshake %s" % (sys.version.split()[0], comp.get("mcp_protocol_handshake")))
    rc, out, err = run("mg_contract.py")
    print("contract:", (out.splitlines()[0] if out else err[:120]))
    k = (comp.get("tested_runtimes") or {}).get("kollab") or {}
    inst = None
    try:
        for p in _glob.glob(os.path.join(os.path.expanduser("~"), ".kollab-venv314", "Lib", "site-packages", "kollab-*.dist-info")):
            nm = os.path.basename(p)
            if nm.endswith(".dist-info"):
                nm = nm[:-len(".dist-info")]
            inst = nm.split("-", 1)[1] if "-" in nm else None
    except Exception:
        pass
    if inst:
        ok = inst == k.get("version")
        print("kollab installed %s | tested %s -> %s" % (inst, k.get("version"), "COMPAT_OK" if ok else "COMPAT_UNTESTED"))
        if not ok:
            print("  -> agent changed: run the smokes (mg.py quickstart + MCP discovery 9 tools) before trusting it")
    else:
        print("kollab not found in ~/.kollab-venv314 (tested %s)" % k.get("version"))
    wr = _wiring()
    n_ok = 0
    for cname, w in wr.items():
        wok = all(w.get(x) for x in ("config", "entry", "command", "args"))
        n_ok += 1 if wok else 0
        print("wiring %-10s %s  config=%s entry=%s command=%s args=%s" % (
            cname, "WIRING_OK" if wok else "WIRING_BROKEN",
            w.get("config"), w.get("entry"), w.get("command"), w.get("args")))
    print("WIRING_%s (%d/%d)" % ("OK" if n_ok == len(wr) else "BROKEN", n_ok, len(wr)))
    print("auto_upgrade: memory-gate=%s kollab=%s (manual, gated)" % (
        (comp.get("upgrade_policy") or {}).get("auto_upgrade_memory_gate"),
        (comp.get("upgrade_policy") or {}).get("auto_upgrade_kollab")))
    return 0 if (rc == 0 and n_ok == len(wr)) else 1


def cmd_afterupgrade():
    """After any client/agent upgrade: onboard -> compat -> selftest_all."""
    rc1 = cmd_onboard()
    rc2 = cmd_compat()
    rc3, out, err = run("selftest_all.py")
    print((out.splitlines()[-1] if out else err[:120]))
    ok = (rc1 == 0 and rc2 == 0 and rc3 == 0)
    print("AFTERUPGRADE_OK" if ok else "AFTERUPGRADE_FAILED — try: python scripts/install_mcp.py --client all --force")
    return 0 if ok else 1


def cmd_migrate():
    rc, out, err = run("mg_migrate.py")
    print(out or err[:200])
    return rc


def cmd_doctor():
    rc, out, err = run("mg_ops.py", "doctor", *(_DOCTOR_ARGS))
    print(out or err[:300])
    return rc


def cmd_service(action="status", transport=None):
    args = [action] + (["--transport", transport] if transport else [])
    rc, out, err = run("mg_service.py", *args)
    print(out or err[:300])
    return rc


def cmd_backup(action="list", name=None, note=""):
    args = [action]
    if action == "create":
        if note:
            args += ["--note", note]
    elif name:
        args += [name]
    rc, out, err = run("mg_ops.py", "backup", *args)
    print(out or err[:300])
    return rc


def cmd_checkpoint(action="list", name=None, yes=False):
    args = [action]
    if action == "create":
        if name:
            args += ["--name", name]
    elif name:
        args += [name]
    if yes:
        args += ["--yes"]
    rc, out, err = run("mg_ops.py", "checkpoint", *args)
    print(out or err[:300])
    return rc


def cmd_release(note="release", no_restart=False):
    args = ["--note", note] + (["--no-restart"] if no_restart else [])
    rc, out, err = run("mg_ops.py", "release", *args)
    print(out or err[:300])
    return rc


def cmd_install(args=()):
    rc, out, err = run("mg_install.py", *args)
    print(out or err[:300])
    return rc


def cmd_upgrade(args=()):
    rc, out, err = run("mg_upgrade.py", *args)
    print(out or err[:300])
    return rc


def cmd_uninstall(args=()):
    rc, out, err = run("mg_uninstall.py", *args)
    print(out or err[:300])
    return rc


def cmd_identity(args=()):
    p = _plugin_script("kollab-identity")
    if not p:
        return 1
    rc, out, err = run(p, *args)
    print(out or err[:300])
    return rc


def cmd_hub(args=()):
    p = _plugin_script("kollab-hub")
    if not p:
        return 1
    rc, out, err = run(p, *args)
    print(out or err[:300])
    return rc


def cmd_store(args=()):
    rc, out, err = run("mg_store.py", *args)
    print(out or err[:300])
    return rc


def cmd_selfcheck(agent="workbuddy"):
    s = ("【memory-gate 新版本自检 · 只读，不要写任何记忆/配置】\n"
         "你现在是 %s。请只用你的 ai-memory-gate MCP 工具（不要用 shell/文件系统），依次调用 memory.search：\n\n"
         "1. 基线: {\"query\":\"治理\",\"session\":\"selfcheck-%s\",\"agent\":\"%s\",\"limit\":2}\n"
         "2. 加 llm_expand: 同样的参数再加 \"llm_expand\": true\n"
         "3. 加 llm_synthesize: 同样的参数再加 \"llm_synthesize\": true\n"
         "4. 加 role: 同样的参数再加 \"role\": \"Backend\"\n"
         "5. 若能查看 memory.search 的 inputSchema，确认 llm_expand、llm_synthesize、role 三个参数都在。\n\n"
         "只回复下面这几行，不要贴记忆内容：\n"
         "AGENT=%s\nBASELINE_RETURNED=<step1 returned>\nLLM_EXPAND_KEY=<yes/no>\nSYNTHESIS_FIELD=<yes/no>\n"
         "ROLE_FILTER_KEY=<yes/no>\nSCHEMA_HAS_NEW_PARAMS=<yes/no/unknown>\nCALLER_AUTHENTICATED=<yes/no>\n"
         "BUILD_ID=<build_id>\nVERDICT=<NEW/OLD/TOOL_MISSING>\n") % (agent, agent, agent, agent)
    print(s)
    return 0


def cmd_access(action="status", host=None, key=None, remote_cmd=None, http=False, no_http=False):
    args = [action]
    if host:
        args += ["--host", host]
    if key:
        args += ["--key", key]
    if remote_cmd:
        args += ["--remote-cmd", remote_cmd]
    if http:
        args.append("--http")
    if no_http:
        args.append("--no-http")
    rc, out, err = run("mg_access.py", *args)
    print(out or err[:300])
    return rc


def cmd_gateway(action="status"):
    rc, out, err = run("mg_gateway.py", action)
    print(out or err[:300])
    return rc


def cmd_llmguard(action="status"):
    p = _plugin_script("llm-guard")
    if not p:
        return 1
    rc, out, err = run(p, action)
    print(out or err[:300])
    return rc


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("quickstart")
    st = sub.add_parser("status")
    st.add_argument("--json", action="store_true")
    st.add_argument("--watch", action="store_true")
    st.add_argument("--legacy", action="store_true")
    r = sub.add_parser("remember"); r.add_argument("text"); r.add_argument("--agent", default="workbuddy")
    q = sub.add_parser("recall"); q.add_argument("query"); q.add_argument("--agent", default="workbuddy")
    qs = sub.add_parser("search"); qs.add_argument("query"); qs.add_argument("--agent", default="workbuddy")
    sub.add_parser("review")
    mt = sub.add_parser("maintain"); mt.add_argument("--note", default="maintenance")
    sub.add_parser("onboard")
    sub.add_parser("compat")
    sub.add_parser("afterupgrade")
    sub.add_parser("migrate")
    dc = sub.add_parser("doctor")
    dc.add_argument("--fix", action="store_true")
    ac = sub.add_parser("access")
    ac.add_argument("action", nargs="?", default="status", choices=["status", "local", "ssh", "gateway"])
    ac.add_argument("--host", default=None)
    ac.add_argument("--key", default=None)
    ac.add_argument("--remote-cmd", default=None)
    ac.add_argument("--http", action="store_true")
    ac.add_argument("--no-http", action="store_true")
    gw = sub.add_parser("gateway")
    gw.add_argument("action", nargs="?", default="status", choices=["status", "start", "stop"])
    lg = sub.add_parser("llmguard")
    lg.add_argument("action", nargs="?", default="status", choices=["status", "start", "stop", "once"])
    sv = sub.add_parser("service")
    sv.add_argument("action", nargs="?", default="status", choices=["status", "install", "uninstall"])
    sv.add_argument("--transport", choices=["gateway", "http"], default=None)
    bk = sub.add_parser("backup")
    bk.add_argument("action", nargs="?", default="list",
                    choices=["list", "create", "restore", "cold", "cold-list", "cold-status", "all"])
    bk.add_argument("name", nargs="?", default=None)
    bk.add_argument("--note", default="")
    ck = sub.add_parser("checkpoint")
    ck.add_argument("action", nargs="?", default="list", choices=["list", "create", "restore"])
    ck.add_argument("name", nargs="?", default=None)
    ck.add_argument("--name", dest="opt_name", default=None)
    ck.add_argument("--yes", action="store_true")
    rl = sub.add_parser("release")
    rl.add_argument("--note", default="release")
    rl.add_argument("--no-restart", action="store_true")
    ins = sub.add_parser("install")
    ins.add_argument("--noninteractive", action="store_true")
    ins.add_argument("--role", choices=["host", "client"], default=None)
    ins.add_argument("--host", default=None)
    ins.add_argument("--key", default=None)
    ins.add_argument("--service", action="store_true")
    ins.add_argument("--skip-verify", action="store_true")
    up = sub.add_parser("upgrade")
    up.add_argument("action", nargs="?", default="upgrade-from-host", choices=["upgrade-from-host"])
    up.add_argument("--host", default=None)
    up.add_argument("--key", default=None)
    up.add_argument("--remote-skill", default=None)
    un = sub.add_parser("uninstall")
    un.add_argument("--remove-shim-only", action="store_true")
    idp = sub.add_parser("identity")
    idp.add_argument("action", choices=["init", "issue", "verify", "status"])
    idp.add_argument("--identity", default=None)
    idp.add_argument("--agent", default=None)
    idp.add_argument("--device", default=None)
    idp.add_argument("--token", default=None)
    idp.add_argument("--session", default="")
    idp.add_argument("--tool", default="")
    hp = sub.add_parser("hub")
    hp.add_argument("action", choices=["enrol", "token", "status", "verify", "switch-back", "ready"])
    hp.add_argument("--identity", default=None)
    hp.add_argument("--agent", default=None)
    hp.add_argument("--session", default="")
    hp.add_argument("--tool", default="")
    stp = sub.add_parser("store")
    stp.add_argument("action", nargs="?", default="status", choices=["status", "rebuild"])
    stp.add_argument("--json", action="store_true")
    stp.add_argument("--l1-limit", type=int, default=500)
    stp.add_argument("--l2-limit", type=int, default=200)
    stp.add_argument("--l3", action="store_true")
    stp.add_argument("--yes", action="store_true")
    stp.add_argument("--full", action="store_true")
    scp = sub.add_parser("selfcheck")
    scp.add_argument("agent", nargs="?", default="workbuddy")
    plg = sub.add_parser("plugins")
    plg.add_argument("action", nargs="?", default="list", choices=["list", "status", "enable", "disable"])
    plg.add_argument("id", nargs="?", default=None)
    hp2 = sub.add_parser("http")
    hp2.add_argument("action", nargs="?", default="status", choices=["start", "stop", "status", "probe"])
    hp2.add_argument("--port", type=int, default=8766)
    pk = sub.add_parser("package")
    pk.add_argument("action", nargs="?", default="check", choices=["check", "bundle"])
    mw = sub.add_parser("middleware")
    mw.add_argument("action", nargs="?", default="status", choices=["start", "stop", "status", "probe"])
    mw.add_argument("--port", type=int, default=8767)
    mw.add_argument("--downstream", default="http://127.0.0.1:8766/mcp")
    mw.add_argument("--daemon", action="store_true")
    ev = sub.add_parser("evolve")
    ev.add_argument("action", nargs="?", default="scan", choices=["scan", "status", "signal", "compat"])
    ev.add_argument("--commit-baseline", action="store_true")
    ev.add_argument("--url", default=None)
    ev.add_argument("--offline", action="store_true")
    ev.add_argument("--name", default=None)
    ev.add_argument("--text", default=None)
    ev.add_argument("--snapshot", action="store_true")
    ev.add_argument("--probe", action="store_true")
    ev.add_argument("--watch", action="store_true")
    ex = sub.add_parser("export")
    ex.add_argument("--format", default="fava", choices=["fava"])
    ex.add_argument("--out", default=None)
    ex.add_argument("--limit", type=int, default=0)
    for _nm in ("passport", "evidence", "replog", "conformance"):
        _sp = sub.add_parser(_nm); _sp.add_argument("rest", nargs=argparse.REMAINDER)
    sub.add_parser("help")
    ns = ap.parse_args()
    global _DOCTOR_ARGS
    _DOCTOR_ARGS = ["--fix"] if (ns.cmd == "doctor" and ns.fix) else []
    _sargs = []
    if ns.cmd in ("passport", "evidence", "replog", "conformance"):
        _sargs = list(ns.rest)
    if ns.cmd == "status":
        if ns.legacy:
            return cmd_status_legacy()
        if ns.json:
            _sargs.append("--json")
        if ns.watch:
            _sargs.append("--watch")
    if ns.cmd == "install":
        _sargs = []
        for k in ("noninteractive", "role", "host", "key", "service", "skip_verify"):
            v = getattr(ns, k, None)
            if v:
                _sargs.append("--" + k.replace("_", "-"))
                if isinstance(v, str):
                    _sargs.append(v)
    if ns.cmd == "upgrade":
        _sargs = [ns.action]
        for k in ("host", "key", "remote_skill"):
            v = getattr(ns, k, None)
            if v:
                _sargs += ["--" + k.replace("_", "-"), v]
    if ns.cmd == "uninstall":
        _sargs = ["--remove-shim-only"] if ns.remove_shim_only else []
    if ns.cmd == "identity":
        _sargs = [ns.action]
        for k in ("identity", "agent", "device", "token", "session", "tool"):
            v = getattr(ns, k, None)
            if v:
                _sargs += ["--" + k, v]
    if ns.cmd == "hub":
        _sargs = [ns.action]
        for k in ("identity", "agent", "session", "tool"):
            v = getattr(ns, k, None)
            if v:
                _sargs += ["--" + k, v]
    if ns.cmd == "store":
        _sargs = [ns.action]
        if ns.action == "status" and ns.json:
            _sargs.append("--json")
        if ns.action == "rebuild":
            _sargs += ["--l1-limit", str(ns.l1_limit), "--l2-limit", str(ns.l2_limit)]
            if ns.l3:
                _sargs.append("--l3")
            if ns.yes:
                _sargs.append("--yes")
            if ns.full:
                _sargs.append("--full")
    if ns.cmd == "plugins":
        _sargs = [ns.action] + ([ns.id] if ns.id else [])
    if ns.cmd == "middleware":
        _sargs = [ns.action] + (["--port", str(ns.port)] if ns.action != "stop" else [])
        if ns.action == "start":
            if ns.downstream:
                _sargs += ["--downstream", ns.downstream]
            if ns.daemon:
                _sargs.append("--daemon")
    if ns.cmd == "http":
        _sargs = [ns.action, "--port", str(ns.port)]
    if ns.cmd == "evolve":
        _sargs = [ns.action]
        if ns.commit_baseline:
            _sargs.append("--commit-baseline")
        if ns.action == "compat" and getattr(ns, "snapshot", False):
            _sargs.append("--snapshot")
        if ns.action == "compat" and getattr(ns, "probe", False):
            _sargs.append("--probe")
        if ns.action == "compat" and getattr(ns, "watch", False):
            _sargs.append("--watch")
        if ns.action == "signal":
            for k in ("url", "name", "text"):
                v = getattr(ns, k, None)
                if v:
                    _sargs += ["--" + k, v]
            if ns.offline:
                _sargs.append("--offline")
    if ns.cmd == "export":
        _sargs = ["export"]
        if ns.out:
            _sargs += ["--out", ns.out]
        if ns.limit:
            _sargs += ["--limit", str(ns.limit)]
    return {"quickstart": cmd_quickstart, "status": lambda: cmd_status(_sargs),
            "remember": lambda: cmd_remember(ns.text, ns.agent),
            "recall": lambda: cmd_recall(ns.query, ns.agent),
            "search": lambda: cmd_recall(ns.query, ns.agent),
            "review": cmd_review, "maintain": lambda: cmd_maintain(ns.note), "onboard": cmd_onboard, "compat": cmd_compat, "afterupgrade": cmd_afterupgrade, "migrate": cmd_migrate, "doctor": cmd_doctor, "access": lambda: cmd_access(ns.action, ns.host, ns.key, ns.remote_cmd, ns.http, ns.no_http), "gateway": lambda: cmd_gateway(ns.action), "llmguard": lambda: cmd_llmguard(ns.action), "service": lambda: cmd_service(ns.action, ns.transport), "backup": lambda: cmd_backup(ns.action, ns.name, getattr(ns, "note", "")), "checkpoint": lambda: cmd_checkpoint(ns.action, getattr(ns, "opt_name", None) or ns.name, ns.yes), "release": lambda: cmd_release(ns.note, ns.no_restart), "install": lambda: cmd_install(_sargs), "upgrade": lambda: cmd_upgrade(_sargs), "uninstall": lambda: cmd_uninstall(_sargs), "identity": lambda: cmd_identity(_sargs), "hub": lambda: cmd_hub(_sargs), "store": lambda: cmd_store(_sargs), "selfcheck": lambda: cmd_selfcheck(ns.agent), "plugins": lambda: cmd_plugins(_sargs), "http": lambda: cmd_http(_sargs), "package": lambda: cmd_package([ns.action]), "middleware": lambda: cmd_middleware(_sargs), "evolve": lambda: cmd_evolve(_sargs), "export": lambda: cmd_export(_sargs), "passport": lambda: cmd_passthrough("mg_passport.py", _sargs), "evidence": lambda: cmd_passthrough("mg_evidence_graph.py", _sargs), "replog": lambda: cmd_passthrough("mg_replog.py", _sargs), "conformance": lambda: cmd_passthrough("mg_conformance.py", _sargs), "help": cmd_help}[ns.cmd]()


if __name__ == "__main__":
    sys.exit(main())
