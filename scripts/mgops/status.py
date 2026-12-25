#!/usr/bin/env python3
"""One-screen memory-gate status (Phase0 W3, 2026-12-23).

    python scripts/mg_status.py            # one-screen human view
    python scripts/mg_status.py --json     # machine-readable view
    python scripts/mg_status.py --watch    # refresh every 10s

Reads existing state files (no DB writes, no changes to any config):
  ~/.ai-memory-gate/access.json, gateway.json, llm_guard.json,
  ~/.ai-memory-gate/metrics.json, <skill>/DOC_STATE.json,
  <skill>/GOVERNANCE.md; plus one fast MCP handshake through the launcher
  and a TCP probe to Ollama. Writes metrics.json (status snapshot only).
"""
import argparse
import ctypes
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.basename(HERE) == "mgops":
    HERE = os.path.dirname(HERE)
ROOT = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
METRICS = os.path.join(DATA, "metrics.json")
BUILD_FILES = ("memory_gate_server.py", "mg_search.py", "mg_write_gate.py",
               "mg_admin.py", "mg_receipts.py", "mg_llm_assist.py",
               "mg_checkpoint.py", "retrieval_sidecar.py", "ed25519_mini.py")


def _json(path, default=None):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return default if default is not None else {}


def _build_id(d):
    h = hashlib.sha256()
    for n in BUILD_FILES:
        try:
            with open(os.path.join(d, n), "rb") as f:
                h.update(n.encode("utf-8"))
                h.update(f.read().replace(b"\r\n", b"\n"))
        except Exception:
            pass
    return h.hexdigest()[:12]


def _pid_alive(pid):
    if not pid:
        return False
    try:
        if os.name == "nt":
            k = ctypes.windll.kernel32
            h = k.OpenProcess(0x1000, 0, int(pid))
            if not h:
                return False
            k.CloseHandle(h)
            return True
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def _port_open(host, port, timeout=0.7):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def _handshake():
    """One fast MCP initialize + tools/list through the active launcher."""
    p = os.path.join(HERE, "mg_mcp_launcher.py")
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    try:
        q = subprocess.run([sys.executable, p], input="\n".join(json.dumps(r) for r in reqs) + "\n",
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        res = {}
        for line in (q.stdout or "").splitlines():
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("id") in (1, 2):
                res[r["id"]] = r
        si = ((res.get(1) or {}).get("result") or {}).get("serverInfo") or {}
        tools = ((res.get(2) or {}).get("result") or {}).get("tools") or []
        props = (((next((t for t in tools if t.get("name") == "memory.search"), {}) or {})
                  .get("inputSchema") or {}).get("properties") or {})
        need = ("llm_expand", "llm_synthesize", "role")
        try:
            _exp_tools = int(json.load(open(os.path.join(HERE, "..", "TOOLFACE_CONTRACT.json"),
                                            encoding="utf-8")).get("tool_count") or 0)
        except Exception:
            _exp_tools = 0
        return {"ok": bool(si) and len(tools) == _exp_tools and all(k in props for k in need),
                "protocolVersion": ((res.get(1) or {}).get("result") or {}).get("protocolVersion"),
                "instructions": bool(((res.get(1) or {}).get("result") or {}).get("instructions")),
                "build_id": si.get("build_id"), "tools": len(tools),
                "missing_new_params": [k for k in need if k not in props]}
    except Exception as e:
        return {"ok": False, "error": str(e)[:120]}


def collect():
    def _cold_backup_status():
        try:
            from mgops.backup import cold_status
            return cold_status()
        except Exception:
            return {"ok": False}
    import mg_mcp_launcher as L
    try:
        route = L.route_info()
        mode = route.get("mode")
    except Exception as e:
        route, mode = {"error": str(e)[:120]}, "error"
    sb = _build_id(HERE)
    rtd = os.path.join(HOME, ".ai-memory-gate", "runtime", "scripts")
    rb = _build_id(rtd) if os.path.isdir(rtd) else ""
    gw = _json(os.path.join(DATA, "gateway.json"))
    lg = _json(os.path.join(DATA, "llm_guard.json"))
    hp = _json(os.path.join(DATA, "mg_http.json"))
    http_up = _port_open("127.0.0.1", int(route.get("http_port") or 8766)) if route.get("http_transport") else False
    gw_up = _port_open("127.0.0.1", int((route.get("gateway") or {}).get("port") or 8765)) if mode == "gateway" else False
    ol_up = False
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as r:
            ol_up = (r.status == 200)
    except Exception:
        pass
    ds = _json(os.path.join(ROOT, "DOC_STATE.json"))
    prev = _json(METRICS)
    hs = _handshake()
    try:
        gs = subprocess.run([sys.executable, os.path.join(HERE, "mg_sync.py"), "check"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        sync_ok = "SYNC_OK" in (gs.stdout or "")
    except Exception:
        sync_ok = False
    out = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "build_id": sb, "runtime_build_id": rb, "build_match": (sb == rb),
        "access_mode": mode, "access_source": route.get("source"),
        "http_transport": bool(route.get("http_transport")),
        "http": {"running": http_up, "pid": hp.get("pid"), "port": route.get("http_port") or 8766},
        "gateway": {"running": gw_up, "pid": gw.get("pid"),
                    "build_id": gw.get("build_id"), "port": (route.get("gateway") or {}).get("port", 8765)},
        "llm_guard": {"alive": _pid_alive(lg.get("pid")), "pid": lg.get("pid"), "ollama_up": ol_up},
        "handshake": hs,
        "sync_ok": sync_ok,
        "memory": {"total": ds.get("memory_total"), "live": ds.get("memory_live"),
                   "injections": ds.get("injections")},
        "raw_backup": _cold_backup_status(),
        "clients": {"configured": 5, "launcher": os.path.isfile(os.path.join(HERE, "mg_mcp_launcher.py"))},
        "last_metrics": {k: prev.get(k) for k in ("acceptance", "latency100k_p50_ms", "latency100k_p95_ms",
                                                  "eval_gate", "client_verify", "ollama_restarts",
                                                  "acceptance_ts") if k in prev},
    }
    return out


def render(d):
    ok = lambda b: "OK" if b else "FAIL"
    hs = d["handshake"]
    print("memory-gate  build=%s  access=%s  sync=%s" % (d["build_id"], d["access_mode"], ok(d["sync_ok"])))
    if d.get("http_transport"):
        print("  http     %s  pid=%s port=%s (single daemon, in-process watchdog)" % (
            ok(d["http"]["running"]), d["http"]["pid"] or "-", d["http"]["port"]))
        print("  Ollama   %s  (watchdog embedded in HTTP daemon)" % ok(d["llm_guard"]["ollama_up"]))
    else:
        print("  gateway  %s  pid=%s port=%s build=%s" % (
            ok(d["gateway"]["running"]), d["gateway"]["pid"] or "-",
            d["gateway"]["port"], d["gateway"]["build_id"] or "-"))
        print("  llmguard %s  pid=%s  Ollama=%s" % (
            ok(d["llm_guard"]["alive"]), d["llm_guard"]["pid"] or "-",
            ok(d["llm_guard"]["ollama_up"])))
    print("  handshake %s  protocol=%s instructions=%s tools=%s build=%s" % (
        ok(hs.get("ok")), hs.get("protocolVersion") or "-",
        ok(hs.get("instructions")), hs.get("tools") or "-", hs.get("build_id") or "-"))
    m = d["memory"]
    print("  memory   total=%s live=%s injections=%s" % (m["total"], m["live"], m["injections"]))
    rb = d.get("raw_backup") or {}
    if rb.get("ok"):
        print("  raw_bak  OK  age=%s days  events=%s" % (
            rb.get("age_days"), (rb.get("latest") or {}).get("events")))
    else:
        print("  raw_bak  FAIL  (no cold backup of conversation.db -> run: mg backup cold)")
    lm = d["last_metrics"]
    if lm:
        print("  last     acceptance=%s latency=%s/%sms eval=%s clients=%s ollama_restarts=%s" % (
            lm.get("acceptance", "-"), lm.get("latency100k_p50_ms", "-"),
            lm.get("latency100k_p95_ms", "-"), lm.get("eval_gate", "-"), lm.get("client_verify", "-"),
            lm.get("ollama_restarts", "-")))
    issues = []
    if not d["build_match"]:
        issues.append("skill/runtime build mismatch -> mg.py maintain")
    if d.get("http_transport"):
        if not d["http"]["running"]:
            issues.append("http daemon down -> mg http start --daemon")
    else:
        if not d["gateway"]["running"] and d["access_mode"] == "gateway":
            issues.append("gateway down -> mg.py gateway start (or mg.py doctor --fix)")
        if not d["llm_guard"]["ollama_up"]:
            issues.append("Ollama down -> mg.py llmguard start")
    if d.get("http_transport") and not d["llm_guard"]["ollama_up"]:
        issues.append("Ollama down -> embedded watchdog will restart")
    if not hs.get("ok"):
        issues.append("MCP handshake failed -> " + str(hs.get("error") or hs.get("missing_new_params")))
    if not rb.get("ok"):
        issues.append("raw truth (conversation.db) has NO cold backup -> mg backup cold")
    elif rb.get("age_days") is not None and rb["age_days"] > 7:
        issues.append("raw cold backup stale (%s days) -> mg backup cold" % rb["age_days"])
    if issues:
        print("  ISSUES:")
        for i in issues:
            print("    - " + i)
    else:
        print("  STATUS_OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--watch", action="store_true")
    ap.add_argument("--interval", type=float, default=10.0)
    ns = ap.parse_args()
    if ns.watch:
        try:
            while True:
                d = collect()
                if ns.json:
                    print(json.dumps(d, ensure_ascii=False))
                else:
                    print("\033[2J\033[H", end="")
                    render(d)
                time.sleep(ns.interval)
        except KeyboardInterrupt:
            return 0
    d = collect()
    try:
        os.makedirs(DATA, exist_ok=True)
        prev = _json(METRICS)
        prev.update({k: d[k] for k in ("ts", "build_id", "runtime_build_id", "access_mode",
                                       "http_transport", "http", "gateway", "llm_guard",
                                       "handshake", "sync_ok", "memory", "clients")})
        with open(METRICS + ".tmp", "w", encoding="utf-8") as f:
            json.dump(prev, f, ensure_ascii=False, indent=1)
        os.replace(METRICS + ".tmp", METRICS)
    except Exception:
        pass
    if ns.json:
        print(json.dumps(d, ensure_ascii=False, indent=1))
    else:
        render(d)
    daemon_ok = d["http"]["running"] if d.get("http_transport") else (
        d["access_mode"] != "gateway" or d["gateway"]["running"])
    return 0 if (d["handshake"].get("ok") and d["build_match"] and daemon_ok
                 and d["llm_guard"]["ollama_up"]) else 1


if __name__ == "__main__":
    sys.exit(main())
