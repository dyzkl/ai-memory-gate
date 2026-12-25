#!/usr/bin/env python3
"""Self-evolution detector & proposal generator (R7 / self-evolution loop).

    python scripts/mg_evolve.py scan [--commit-baseline]
    python scripts/mg_evolve.py status
    python scripts/mg_evolve.py signal --url <https://...> [--name topic]
    python scripts/mg_evolve.py signal --offline --name topic --text "..."

Read-only scan across four detector layers; emits structured findings and
proposals, never modifies core governance code or authoritative memory:
  L1 runtime drift (duplicate daemons, state/PID drift, port conflict, audit chain)
  L2 contract integrity (MANIFEST structure, py-modules coverage, CLI last-line contract)
  L3 complexity ratchet (TRACKED / scripts / lines / daemons / lines-per-memory)
  L4 external signal capture (URL fetch or offline note -> research/signals/)

Hooked at the end of `mg release` (scan only; does not change release verdict).
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_sync as M
import mg_http
from mgops.release import _build_id

HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
BASELINE = os.path.join(DATA, "evolution_baseline.json")
PROPOSALS = os.path.join(DATA, "evolution_proposals.jsonl")
LATEST = os.path.join(ROOT, "research", "selfcheck", "latest.json")
SIGNALS = os.path.join(ROOT, "research", "signals")
COMPAT = os.path.join(ROOT, "compat", "compat.json")
COMPAT_SNAP = os.path.join(ROOT, "compat", "toolface.json")
COMPAT_LATEST = os.path.join(ROOT, "research", "selfcheck", "compat_latest.json")
DAEMON_RE = re.compile(r"mg_(?:http|middleware|gateway|llm_guard)\.py")


def _run(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return 1, "", str(e)[:160]


def _finding(findings, detector, severity, metric_kind, title, evidence,
             proposed_change="", expected_gain="", risk="", rollback=""):
    fid = "EV-%s-%03d" % (time.strftime("%Y%m%d"), len(findings) + 1)
    findings.append({"id": fid, "detector": detector, "severity": severity,
                     "metric_kind": metric_kind, "title": title, "evidence": str(evidence)[:300],
                     "proposed_change": proposed_change, "expected_gain": expected_gain,
                     "risk": risk, "rollback": rollback,
                     "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "status": "open"})


def _parse_daemon_rows(out):
    rows = []
    for line in (out or "").splitlines():
        if DAEMON_RE.search(line):
            m = re.search(r"(\d+)", line)
            rows.append((m.group(1) if m else "?", line.strip()[:180]))
    return rows


def _daemons_cim():
    """Windows fallback when wmic is unavailable (removed in recent Windows)."""
    ps = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
          "Get-CimInstance Win32_Process -Filter \"name='python.exe'\" | "
          "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=40)
        data = json.loads((r.stdout or "").strip() or "[]")
        if isinstance(data, dict):
            data = [data]
        rows = []
        for d in data:
            cmd = str(d.get("CommandLine") or "")
            if DAEMON_RE.search(cmd):
                rows.append((str(d.get("ProcessId") or "?"), cmd.strip()[:180]))
        return rows
    except Exception:
        return []


def _daemons():
    """List memory-gate daemon processes: wmic -> PowerShell CIM -> ps."""
    if os.name == "nt":
        out = ""
        try:
            r = subprocess.run(["wmic", "process", "where", "name='python.exe'",
                                "get", "ProcessId,CommandLine", "/FORMAT:CSV"],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=20)
            out = r.stdout or ""
        except Exception:
            out = ""
        if out.strip():
            return _parse_daemon_rows(out)
        return _daemons_cim()
    try:
        r = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=20)
        return _parse_daemon_rows(r.stdout or "")
    except Exception:
        return []


def l1_runtime(findings):
    procs = _daemons()
    by_kind = {}
    for pid, line in procs:
        for name in ("mg_http.py", "mg_middleware.py", "mg_gateway.py", "mg_llm_guard.py"):
            if name in line:
                by_kind.setdefault(name, []).append(pid)
    for name, pids in by_kind.items():
        if len(pids) > 1:
            _finding(findings, "L1_daemon_scan", "P0", "reliability",
                     "E_DUPLICATE_DAEMON: " + name,
                     "pids=" + ",".join(pids),
                     "stop duplicates; keep one daemon; verify E_PORT_IN_USE guard",
                     "常驻进程 -%d" % (len(pids) - 1),
                     "killing wrong pid interrupts live calls", "mg http start --daemon")
    for port, state in ((8766, os.path.join(DATA, "mg_http.json")),
                        (8767, os.path.join(DATA, "mg_middleware.json"))):
        if not os.path.isfile(state):
            continue
        try:
            d = json.load(open(state, encoding="utf-8"))
            owner = mg_http._port_listener_pid(port)
            if owner and owner != int(d.get("pid") or 0):
                _finding(findings, "L1_state_drift", "P0", "reliability",
                         "E_STATE_DRIFT port=%d" % port,
                         "state_pid=%s listener_pid=%s" % (d.get("pid"), owner),
                         "reconcile state file with actual listener; check startup port guard",
                         "消除静默状态漂移", "误判运行中实例", "mg http stop / start --daemon")
        except Exception:
            pass
    rc, out, _ = _run([sys.executable, os.path.join(HERE, "mg_chain_incident.py"), "check"])
    if rc != 0 or "CHAIN_UNEXPECTED_BROKEN" in out:
        _finding(findings, "L1_audit_chain", "P0", "security",
                 "CHAIN_UNEXPECTED_BROKEN", out[:260],
                 "forensic diff before any repair; NEVER rewrite history",
                 "防止篡改/损坏被忽略", "—", "保留离线镜像")
    # P0: raw truth (conversation.db) cold backup age
    try:
        from mgops.backup import cold_status
        cs = cold_status()
        if not cs.get("ok"):
            _finding(findings, "L1_raw_backup", "P0", "reliability",
                     "RAW_TRUTH_NO_COLD_BACKUP",
                     "conversation.db has no cold backup in backups-cold/",
                     "run `mg backup cold`; consider external/offsite copy for 2.2GB raw truth",
                     "保护不可重建原料", "磁盘占用 ~2.2GB/份", "mg backup cold-list")
        elif (cs.get("age_days") or 0) > 7:
            _finding(findings, "L1_raw_backup", "P1", "reliability",
                     "RAW_TRUTH_BACKUP_STALE age=%s days" % cs["age_days"],
                     "latest=" + str((cs.get("latest") or {}).get("name")),
                     "run `mg backup cold`",
                     "恢复原料备份新鲜度", "—", "mg backup cold")
    except Exception:
        pass


def l2_contract(findings):
    mp = os.path.join(ROOT, "MANIFEST.json")
    try:
        m = json.load(open(mp, encoding="utf-8"))
        if "authoritative_source" not in m or "files" not in m:
            _finding(findings, "L2_manifest", "P0", "contract",
                     "MANIFEST.json lost sync metadata",
                     "keys=" + ",".join(list(m.keys())[:6]),
                     "restore sync MANIFEST.json; keep MCPB manifest in MCPB_MANIFEST.json",
                     "避免 mg_sync 崩溃", "—", "git/snapshot restore")
    except Exception as e:
        _finding(findings, "L2_manifest", "P0", "contract", "MANIFEST.json unreadable", str(e))
    rc, out, err = _run([sys.executable, os.path.join(HERE, "mg_pack.py"), "check"])
    if rc != 0 or "PACKAGE_OK" not in out:
        _finding(findings, "L2_package", "P1", "contract",
                 "PACKAGE_CHECK_FAILED", (out or err)[:260],
                 "run mg package check and fix py-modules / entry_point",
                 "保证 uvx/MCPB 可安装", "—", "mg maintain")
    rc, out, _ = _run([sys.executable, os.path.join(HERE, "mg_verify_clients.py")])
    last = out.splitlines()[-1] if out else ""
    if last != "CLIENTS_NEW_OK":
        _finding(findings, "L2_clients", "P1", "contract",
                 "CLIENTS_NEW_OK not last line", "last=" + last,
                 "keep CLIENTS_NEW_OK as final line of mg_verify_clients.py",
                 "避免 metrics.client_verify 误报 FAIL", "—", "restore print order")


def _metrics():
    scripts = [f for f in os.listdir(HERE) if f.endswith(".py") and os.path.isfile(os.path.join(HERE, f))]
    lines = 0
    for root, _, fs in os.walk(HERE):
        for f in fs:
            if f.endswith(".py"):
                try:
                    lines += len(open(os.path.join(root, f), encoding="utf-8", errors="replace").read().splitlines())
                except Exception:
                    pass
    root_md = len([f for f in os.listdir(ROOT) if f.endswith(".md") and os.path.isfile(os.path.join(ROOT, f))])
    tracked = len(M.TRACKED)
    daemons = len([x for x in _daemons() if "mg_http.py" in x[1] or "mg_middleware.py" in x[1]
                   or "mg_gateway.py" in x[1] or "mg_llm_guard.py" in x[1]])
    mem = 0
    try:
        import sqlite3
        c = sqlite3.connect(os.path.join(DATA, "data", "memory.db"))
        mem = c.execute("select count(*) from memories where deleted_at is null and erased_at is null").fetchone()[0]
        c.close()
    except Exception:
        pass
    return {"tracked": tracked, "top_scripts": len(scripts), "python_lines": lines,
            "root_md": root_md, "daemons": daemons, "governed_memories": mem,
            "lines_per_memory": round(lines / float(mem), 1) if mem else None}


def l3_ratchet(findings, commit_baseline=False):
    cur = _metrics()
    if not os.path.isfile(BASELINE) or commit_baseline:
        os.makedirs(DATA, exist_ok=True)
        with open(BASELINE, "w", encoding="utf-8") as f:
            json.dump({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "metrics": cur}, f, indent=1)
        return cur, {"baseline_created": True}
    base = (json.load(open(BASELINE, encoding="utf-8")) or {}).get("metrics") or {}
    deltas = {}
    checks = (("tracked", "TRACKED 文件", "P1"), ("top_scripts", "顶层脚本", "P1"),
              ("python_lines", "Python 行数", "P1"), ("root_md", "根 md", "P1"),
              ("daemons", "常驻守护", "P0"), ("lines_per_memory", "代码行/记忆条", "P2"))
    for key, label, sev in checks:
        if base.get(key) is None or cur.get(key) is None:
            continue
        d = cur[key] - base[key]
        deltas[key] = d
        if d > 0:
            _finding(findings, "L3_ratchet", sev, "complexity",
                     "复杂度回升: %s %s→%s" % (label, base[key], cur[key]),
                     "delta=%+d baseline=%s current=%s" % (d, base[key], cur[key]),
                     "能否复用现有模块/插件/标准？避免新增脚本或常驻进程",
                     "维持/降低维护面", "可能延后功能", "见 GOVERNANCE_CHANGELOG 上一稳定点")
    return cur, deltas


def signal(url=None, name=None, offline=False, text=None):
    os.makedirs(SIGNALS, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", (name or "signal")).strip("-")[:40] or "signal"
    path = os.path.join(SIGNALS, "%s-%s.md" % (stamp, slug))
    if offline:
        body = text or ""
        src = name or "manual"
    else:
        if not url:
            print("E_SIGNAL need --url or --offline")
            return 1
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ai-memory-gate-evolve/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read().decode("utf-8", "replace")
        except Exception as e:
            print("E_SIGNAL fetch failed:", str(e)[:160])
            return 1
        src = url
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
    md = ("# 外部技术信号 · %s\n\n- 来源: %s\n- 采集: %s\n- sha256[:16]: %s\n\n"
          "## 事实摘要（原文摘录，前 2500 字）\n\n%s\n\n"
          "## 与本项目现状的结构化差异（待人工/agent 填写）\n\n"
          "- 相关能力/标准:\n- 本项目现有对应:\n- 影响面（替代/互补/冲突）:\n"
          "- 三个可选方案 + 推荐:\n") % (
        name or slug, src, time.strftime("%Y-%m-%d %H:%M:%S"), digest, body[:2500])
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    print("SIGNAL_CAPTURED %s sha256=%s" % (path, digest))
    return 0


def _probe_external(entry):
    p = (entry or {}).get("probe") or {}
    kind = p.get("kind")
    if kind == "dist":
        try:
            from importlib import metadata
            return metadata.version(p.get("dist", ""))
        except Exception:
            return None
    if kind == "dist_glob":
        import glob
        hits = sorted(glob.glob(os.path.expanduser(p.get("pattern", ""))))
        if not hits:
            return None
        m = re.search(r"-(\d[^-]*)\.dist-info$", os.path.basename(hits[0]))
        return m.group(1) if m else None
    if kind == "npm_global":
        pkg = p.get("package", "")
        for base in (os.environ.get("APPDATA", ""), os.path.join(HOME, "AppData", "Roaming")):
            j = os.path.join(base, "npm", "node_modules", pkg, "package.json")
            if os.path.isfile(j):
                try:
                    return json.load(open(j, encoding="utf-8")).get("version")
                except Exception:
                    pass
        return None
    return None


def _probe_kollab():
    """Executable compat probe: can we still use Kollab's CrystalStore API?"""
    import glob as _glob
    res = {"ok": False, "crystalstore": False, "get_all": False, "rows": None,
           "sp": None, "vault_sample": None, "error": None}
    cands = []
    if os.environ.get("KOLLAB_SP"):
        cands.append(os.environ["KOLLAB_SP"])
    cands += sorted(_glob.glob(os.path.join(HOME, ".kollab-venv*", "Lib", "site-packages")),
                    reverse=True)
    for sp in cands:
        try:
            if sp not in sys.path:
                sys.path.insert(0, sp)
            from plugins.hub import crystal_store as C
            res["crystalstore"] = hasattr(C, "CrystalStore")
            res["get_all"] = hasattr(getattr(C, "CrystalStore", object), "get_all")
            res["sp"] = sp
            hits = _glob.glob(os.path.join(HOME, ".kollab", "**", "crystallized.md"), recursive=True)
            if hits:
                from pathlib import Path
                vd = os.path.dirname(hits[0])
                res["vault_sample"] = vd
                try:
                    res["rows"] = len(C.CrystalStore(Path(vd)).get_all())
                except Exception as e:
                    # the API exists; failure is at the data layer (e.g. cp936
                    # decoding a UTF-8 vault). Stop: no point trying other paths.
                    res["error"] = str(e)[:200]
                    break
            res["ok"] = bool(res["crystalstore"] and res["get_all"])
            break
        except Exception as e:
            res["error"] = str(e)[:200]
    return res


def _compat_state():
    try:
        c = json.load(open(COMPAT, encoding="utf-8"))
    except Exception:
        return None, None
    rows = []
    for name, e in (c.get("external") or {}).items():
        have = _probe_external(e)
        pin = e.get("pin") or ""
        st = ("not_installed" if have is None
              else ("match" if pin and have == pin else ("drift" if pin else "unpinned")))
        rows.append({"name": name, "installed": have, "pin": pin, "status": st,
                     "watch": e.get("watch") or []})
    tf = {}
    try:
        tc = json.load(open(os.path.join(ROOT, "TOOLFACE_CONTRACT.json"), encoding="utf-8"))
        tf["current_sha256"] = tc.get("toolface_sha256")
        tf["current_count"] = tc.get("tool_count")
        try:
            snap = json.load(open(COMPAT_SNAP, encoding="utf-8"))
            tf["snapshot_sha256"] = snap.get("toolface_sha256")
            tf["snapshot_count"] = snap.get("tool_count")
            tf["changed"] = (snap.get("toolface_sha256") != tc.get("toolface_sha256")
                             or snap.get("tool_count") != tc.get("tool_count"))
        except Exception:
            tf["changed"] = None
    except Exception:
        pass
    return rows, tf


def l4_compat(findings):
    rows, tf = _compat_state()
    if rows is None:
        return
    for r in rows:
        if r["status"] == "drift":
            _finding(findings, "L4_compat", "P1", "contract",
                     "VERSION_DRIFT: %s installed %s != pin %s" % (r["name"], r["installed"], r["pin"]),
                     "watch=" + (";".join(r["watch"])[:200]),
                     "read the changelog; run compat contract tests in an isolated copy; update the pin only after review",
                     "avoid breaking the composed integration", "re-validation cost", "pin stays; rollback the product")
    if tf and tf.get("changed"):
        _finding(findings, "L4_compat", "P2", "contract",
                 "TOOLFACE_CHANGED_SINCE_SNAPSHOT",
                 "current=%s/%s snapshot=%s/%s" % (tf.get("current_sha256"), tf.get("current_count"),
                                                    tf.get("snapshot_sha256"), tf.get("snapshot_count")),
                 "review the tool schema change, then run `mg evolve compat --snapshot`",
                 "upgrade guard has a baseline", "-", "old snapshot remains")


def compat_check(verbose=True, probe=False, watch=False):
    rows, tf = _compat_state()
    if rows is None:
        print("COMPAT_MISSING " + COMPAT)
        return 1
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "external": rows, "toolface": tf}
    if probe:
        out["probe"] = {"kollab": _probe_kollab()}
    os.makedirs(os.path.dirname(COMPAT_LATEST), exist_ok=True)
    with open(COMPAT_LATEST, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    n = {s: sum(1 for r in rows if r["status"] == s)
         for s in ("match", "drift", "not_installed", "unpinned")}
    print("EVOLVE_COMPAT installed=%d match=%d drift=%d not_installed=%d unpinned=%d toolface_snapshot=%s" % (
        sum(1 for r in rows if r["installed"]), n["match"], n["drift"], n["not_installed"],
        n["unpinned"],
        "changed" if tf.get("changed") else ("missing" if tf.get("changed") is None else "ok")))
    if verbose:
        for r in rows:
            print("  %-18s %-14s installed=%-10s pin=%s" % (
                r["name"], r["status"], r["installed"], r["pin"] or "(unpinned)"))
        if probe:
            kp = out["probe"]["kollab"]
            print("  KOLLAB_PROBE ok=%s crystalstore=%s get_all=%s rows=%s sp=%s" % (
                kp.get("ok"), kp.get("crystalstore"), kp.get("get_all"), kp.get("rows"),
                kp.get("sp") or "-"))
            if kp.get("error"):
                print("  KOLLAB_PROBE_ERROR " + str(kp["error"]))
        if watch:
            for r in rows:
                for u in (r.get("watch") or []):
                    print("  WATCH %-16s %s" % (r["name"], u))
    return 0


def compat_snapshot():
    tc = json.load(open(os.path.join(ROOT, "TOOLFACE_CONTRACT.json"), encoding="utf-8"))
    rows, _ = _compat_state()
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "build_id": _build_id(),
           "toolface_sha256": tc.get("toolface_sha256"), "tool_count": tc.get("tool_count"),
           "frozen_at": tc.get("frozen_at"), "tools": tc.get("tools"),
           "external_installed": {r["name"]: r["installed"] for r in (rows or [])}}
    os.makedirs(os.path.dirname(COMPAT_SNAP), exist_ok=True)
    with open(COMPAT_SNAP, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("COMPAT_SNAPSHOT_OK sha=%s tools=%s" % (str(tc.get("toolface_sha256"))[:16], tc.get("tool_count")))
    return 0


def scan(commit_baseline=False):
    findings = []
    l1_runtime(findings)
    l2_contract(findings)
    l4_compat(findings)
    cur, deltas = l3_ratchet(findings, commit_baseline)
    if findings:
        os.makedirs(DATA, exist_ok=True)
        with open(PROPOSALS, "a", encoding="utf-8") as f:
            for x in findings:
                f.write(json.dumps(x, ensure_ascii=False) + "\n")
    p0 = sum(1 for x in findings if x["severity"] == "P0")
    report = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "build_id": _build_id(),
              "verdict": "EVOLVE_P0" if p0 else "EVOLVE_OK",
              "p0": p0, "p1": sum(1 for x in findings if x["severity"] == "P1"),
              "p2": sum(1 for x in findings if x["severity"] == "P2"),
              "metrics": cur, "deltas": deltas, "findings": findings}
    os.makedirs(os.path.dirname(LATEST), exist_ok=True)
    with open(LATEST, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print("EVOLVE %s p0=%d p1=%d p2=%d findings=%d" % (
        report["verdict"], p0, report["p1"], report["p2"], len(findings)))
    for x in findings:
        print("  [%s] %s %s" % (x["severity"], x["id"], x["title"]))
    return 0 if p0 == 0 else 1


def status():
    print(json.dumps({"baseline": json.load(open(BASELINE, encoding="utf-8")) if os.path.isfile(BASELINE) else None,
                      "latest": json.load(open(LATEST, encoding="utf-8")) if os.path.isfile(LATEST) else None,
                      "proposals_file": PROPOSALS, "signals_dir": SIGNALS}, ensure_ascii=False, indent=1))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan"); sc.add_argument("--commit-baseline", action="store_true")
    sub.add_parser("status")
    sg = sub.add_parser("signal")
    sg.add_argument("--url", default=None)
    sg.add_argument("--offline", action="store_true")
    sg.add_argument("--name", default=None)
    sg.add_argument("--text", default=None)
    cp = sub.add_parser("compat")
    cp.add_argument("--snapshot", action="store_true")
    cp.add_argument("--probe", action="store_true")
    cp.add_argument("--watch", action="store_true")
    ns = ap.parse_args()
    if ns.cmd == "scan":
        return scan(ns.commit_baseline)
    if ns.cmd == "status":
        return status()
    if ns.cmd == "compat":
        return compat_snapshot() if ns.snapshot else compat_check(probe=ns.probe, watch=ns.watch)
    return signal(ns.url, ns.name, ns.offline, ns.text)


if __name__ == "__main__":
    sys.exit(main())
