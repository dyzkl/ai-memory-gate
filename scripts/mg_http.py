#!/usr/bin/env python3
"""MCP 2026-07-28 stateless Streamable HTTP adapter (R5, optional).

    python scripts/mg_http.py start [--port 8766]
    python scripts/mg_http.py stop
    python scripts/mg_http.py status
    python scripts/mg_http.py probe [--port 8766]

Implements the stateless protocol core from MCP 2026-07-28:
  - POST /mcp with MCP-Protocol-Version + Mcp-Method + Mcp-Name headers
  - no initialize handshake, no Mcp-Session-Id, GET /mcp returns 405
  - server/discover, tools/list (with ttlMs/cacheScope), tools/call
  - legacy initialize still answered for 2025-era clients
  - every response carries _meta["io.modelcontextprotocol/serverInfo"] with build_id

Stateless on the wire (no Mcp-Session-Id, every request self-describing), backed
by one long-lived single-writer worker process serialized by a global lock —
no per-request process spawn, no shared session state on the HTTP protocol.
Coexists with the existing TCP gateway (8765); nothing is removed yet.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
import threading
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_cli
from mgops.release import _build_id

HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
STATE = os.path.join(DATA, "mg_http.json")
LOG = os.path.join(DATA, "mg_http.log")
DEFAULT_PORT = 8766
PROTO = "2026-07-28"
_WORKER = {"proc": None, "lock": threading.Lock(), "seq": 0}
try:
    MAX_CONCURRENCY = max(1, int(os.environ.get("MG_HTTP_MAX_CONCURRENCY") or 50))
except Exception:
    MAX_CONCURRENCY = 50
try:
    QUEUE_TIMEOUT = max(1, int(os.environ.get("MG_HTTP_QUEUE_TIMEOUT") or 30))
except Exception:
    QUEUE_TIMEOUT = 30
_GATE = threading.BoundedSemaphore(MAX_CONCURRENCY)


def _worker_env():
    e = dict(os.environ)
    e.setdefault("MEMORY_GATE_DATA_DIR", os.path.join(DATA, "data"))
    e.setdefault("MEMORY_GATE_TENANT", "default")
    e.setdefault("MEMORY_GATE_KEY_PATH", os.path.join(HOME, ".secrets", "mg-agent.seed"))
    e.setdefault("MEMORY_GATE_POLICY", os.path.join(DATA, "data", "policy.json"))
    e.setdefault("MEMORY_GATE_HYBRID", "1")
    e.setdefault("MEMORY_GATE_EMBED_CMD",
                 "python C:/Users/dengy/.workbuddy/skills/memory-gate/scripts/embed_ollama.py")
    e.setdefault("MG_EMBED_MODEL", "bge-m3")
    e.setdefault("MG_OLLAMA_URL", "http://127.0.0.1:11434")
    return e


def _worker_ensure():
    p = _WORKER["proc"]
    if p is not None and p.poll() is None:
        return p
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "memory_gate_server.py")],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         text=True, encoding="utf-8", env=_worker_env(), bufsize=1)
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}) + "\n")
    p.stdin.flush()
    p.stdout.readline()
    _WORKER["proc"] = p
    return p


def _worker_call(method, params):
    """Stateless HTTP wire -> one long-lived single-writer worker (serialized)."""
    with _WORKER["lock"]:
        for _ in (0, 1):
            p = _worker_ensure()
            _WORKER["seq"] += 1
            rid = _WORKER["seq"]
            try:
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid,
                                          "method": method, "params": params}, ensure_ascii=False) + "\n")
                p.stdin.flush()
                line = p.stdout.readline()
                if line:
                    return json.loads(line)
            except Exception:
                pass
            _WORKER["proc"] = None
            try:
                p.kill()
            except Exception:
                pass
        return {"error": "worker unavailable"}


def _server_info():
    return {"name": "ai-memory-gate", "version": "0.40.0", "build_id": _build_id()}


def _port_listener_pid(port):
    """Return the PID actually listening on 127.0.0.1:port (Windows netstat)."""
    try:
        r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=10)
        for line in r.stdout.splitlines():
            if "LISTENING" not in line:
                continue
            m = re.search(r"127\.0\.0\.1:%d\s+.*?LISTENING\s+(\d+)" % port, line)
            if m:
                return int(m.group(1))
    except Exception:
        pass
    return 0


def _watchdog_loop():
    """R6-A: in-process Ollama watchdog; replaces standalone mg_llm_guard.py watch."""
    try:
        import mg_plugins as _PLG
        _ID = _PLG.import_plugin("llm-guard")
        if _ID is None:
            return
    except Exception:
        return
    while True:
        try:
            _ID.once()
        except Exception:
            pass
        time.sleep(15)


def _verify_auth(token):
    """Phase A: fail-closed HMAC auth via kollab-identity plugin."""
    try:
        import mg_plugins as _PLG
        _ID = _PLG.import_plugin("kollab-identity")
        if _ID is None:
            return {"ok": False, "reason": "kollab-identity plugin disabled or missing"}
        return _ID.verify_token(token)
    except Exception as e:
        return {"ok": False, "reason": "auth_error:" + str(e)[:80]}


def _issue_token():
    """Issue a short-lived token for the first trusted identity (probe/CLI)."""
    try:
        import mg_plugins as _PLG
        _ID = _PLG.import_plugin("kollab-identity")
        if _ID is None:
            return None
        tr = _ID._load_trust()
        ids = tr.get("identities") or {}
        if not ids:
            return None
        return _ID.issue(next(iter(ids)))
    except Exception:
        return None


def _instructions():
    return ("ai-memory-gate: local governed shared memory for multiple agents. "
            "Three-store trust gradient: conversation(raw) -> knowledge(derived) -> memory(authoritative). "
            "Call memory.search for approved facts; use propose->approve for writes (never auto-approve). "
            "Read skills/memory-gate/SKILL.md for full guidance.")


def _tools_list():
    r = _worker_call("tools/list", {})
    return (r.get("result") or {}).get("tools") or []


def _wrap_result(req, result, extra_meta=None):
    meta = {"io.modelcontextprotocol/serverInfo": _server_info()}
    if extra_meta:
        meta.update(extra_meta)
    out = {"jsonrpc": "2.0", "id": req.get("id"), "result": result}
    if isinstance(result, dict):
        result["_meta"] = meta
    else:
        out["_meta"] = meta
    return out


def _dispatch(req):
    method = req.get("method") or ""
    params = req.get("params") or {}
    if method == "server/discover":
        return _wrap_result(req, {
            "protocolVersion": PROTO,
            "capabilities": {"tools": {"listChanged": False}, "experimental": {"stateless": True}},
            "serverInfo": _server_info(), "instructions": _instructions(),
            "supportsLegacyInitialize": True})
    if method == "initialize":
        ver = (params.get("protocolVersion") or PROTO)
        return _wrap_result(req, {
            "protocolVersion": ver if str(ver).startswith("202") else PROTO,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": _server_info(), "instructions": _instructions()})
    if method == "tools/list":
        tools = _tools_list()
        return _wrap_result(req, {"tools": tools, "ttlMs": 60000, "cacheScope": "server"},
                            {"io.modelcontextprotocol/cacheHint": {"ttlMs": 60000, "cacheScope": "server"}})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if not name:
            return {"jsonrpc": "2.0", "id": req.get("id"),
                    "error": {"code": -32602, "message": "missing tool name"}}
        r = _worker_call("tools/call", {"name": name, "arguments": args})
        if r.get("error"):
            return {"jsonrpc": "2.0", "id": req.get("id"), "error": r["error"]}
        res = r.get("result") or {}
        raw = "\n".join(c.get("text", "") for c in (res.get("content") or []) if c.get("type") == "text")
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw": raw}
        text = data.get("raw") if isinstance(data, dict) and data.get("raw") else json.dumps(data, ensure_ascii=False)
        return _wrap_result(req, {"content": [{"type": "text", "text": text}],
                                  "structuredContent": data if isinstance(data, dict) else {"value": data},
                                  "isError": bool(res.get("isError") or
                                                  (isinstance(data, dict) and str(data.get("raw", "")).startswith("ERROR:")))})
    return {"jsonrpc": "2.0", "id": req.get("id"),
            "error": {"code": -32601, "message": "method not found: " + method}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.startswith("/health"):
            return self._send(200, json.dumps({"ok": True, "protocol": PROTO,
                                               "stateless": True, "build_id": _build_id()}))
        # 2026-07-28: no SSE GET endpoint, no sessions
        return self._send(405, json.dumps({"error": "METHOD_NOT_ALLOWED: stateless POST /mcp only"}))

    def do_POST(self):
        if self.path.split("?")[0] not in ("/mcp", "/"):
            return self._send(404, json.dumps({"error": "NOT_FOUND"}))
        # Phase A: fail-closed identity token on every /mcp request.
        # /health stays open for liveness probes.
        auth = self.headers.get("Authorization") or ""
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        vr = _verify_auth(tok)
        if not vr.get("ok"):
            return self._send(401, json.dumps({"error": "E_AUTH_INVALID: " + vr.get("reason", "unauthorized"),
                                               "authenticated": False}))
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as e:
            return self._send(400, json.dumps({"error": "BAD_REQUEST: " + str(e)[:120]}))
        # header-based routing per SEP-2243
        hdr_method = self.headers.get("Mcp-Method")
        if hdr_method and hdr_method != req.get("method"):
            return self._send(400, json.dumps({"error": "MCP_HEADER_MISMATCH"}))
        ver = self.headers.get("MCP-Protocol-Version")
        if ver and not str(ver).startswith("202"):
            return self._send(400, json.dumps({"error": "UNSUPPORTED_PROTOCOL_VERSION: " + ver}))
        # Phase C1: bounded concurrency with bounded queue. Excess requests
        # wait up to QUEUE_TIMEOUT seconds, then fail closed with 429.
        if not _GATE.acquire(timeout=QUEUE_TIMEOUT):
            return self._send(429, json.dumps({"error": "E_CONCURRENCY_LIMIT: max=%d queue_timeout=%ds" % (
                MAX_CONCURRENCY, QUEUE_TIMEOUT), "max_concurrency": MAX_CONCURRENCY}))
        try:
            resp = _dispatch(req)
        except Exception as e:
            resp = {"jsonrpc": "2.0", "id": req.get("id"),
                    "error": {"code": -32603, "message": str(e)[:200]}}
        finally:
            _GATE.release()
        return self._send(200, json.dumps(resp, ensure_ascii=False))


class Server(ThreadingHTTPServer):
    # Phase A: default backlog=5 causes WinError 10061 under concurrent bursts.
    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def start(port=DEFAULT_PORT):
    # R6-A: refuse to start if another process already owns the port.
    # Prevents duplicate daemons silently overwriting mg_http.json.
    owner = _port_listener_pid(port)
    if owner and owner != os.getpid():
        print("E_PORT_IN_USE port=%d pid=%d (state untouched)" % (port, owner))
        return 1
    # R6-A: in-process watchdog thread (no separate mg_llm_guard.py watch process)
    try:
        import mg_plugins as _PLG
        _gp = _PLG.entry("llm-guard") if _PLG.is_enabled("llm-guard") else None
        if _gp and hasattr(_PLG.import_plugin("llm-guard"), "once"):
            threading.Thread(target=_watchdog_loop, daemon=True).start()
    except Exception:
        pass
    srv = Server(("127.0.0.1", port), Handler)
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump({"pid": os.getpid(), "port": port, "protocol": PROTO,
                   "ts": time.strftime("%Y-%m-%d %H:%M:%S")}, f)
    print("MG_HTTP_STARTED pid=%d port=%d protocol=%s stateless=true" % (os.getpid(), port, PROTO))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def stop():
    try:
        d = json.load(open(STATE, encoding="utf-8"))
        pid = int(d.get("pid") or 0)
        if pid and pid != os.getpid():
            os.kill(pid, signal.SIGTERM)
            print("MG_HTTP_STOPPED pid=%d" % pid)
        else:
            print("MG_HTTP_NOT_RUNNING")
    except Exception:
        print("MG_HTTP_NOT_RUNNING")
    try:
        wp = _WORKER.get("proc")
        if wp and wp.poll() is None:
            wp.kill()
    except Exception:
        pass
    try:
        os.remove(STATE)
    except Exception:
        pass
    return 0


def status(port=DEFAULT_PORT):
    alive = False
    owner = _port_listener_pid(port)
    drift = False
    try:
        d = json.load(open(STATE, encoding="utf-8"))
        pid = int(d.get("pid") or 0)
        try:
            import socket
            s = socket.create_connection(("127.0.0.1", port), timeout=1)
            s.close()
            alive = True
        except Exception:
            pass
        if alive and owner and pid != owner:
            drift = True
        print(json.dumps({"running": alive, "pid": pid, "port": d.get("port"),
                          "protocol": d.get("protocol"), "stateless": True,
                          "listener_pid": owner, "state_drift": drift,
                          "max_concurrency": MAX_CONCURRENCY, "queue_timeout_sec": QUEUE_TIMEOUT,
                          "build_id": _build_id()}, ensure_ascii=False))
        if alive and not drift:
            return 0
        if drift:
            print("E_STATE_DRIFT state_pid=%d listener_pid=%d" % (pid, owner))
            return 1
    except Exception:
        pass
    try:
        import socket
        s = socket.create_connection(("127.0.0.1", port), timeout=1)
        s.close()
        alive = True
    except Exception:
        pass
    print(json.dumps({"running": alive, "stateless": True,
                      "listener_pid": owner, "state_drift": False,
                      "max_concurrency": MAX_CONCURRENCY, "queue_timeout_sec": QUEUE_TIMEOUT,
                      "build_id": _build_id()}))
    return 0 if alive else 1


def probe(port=DEFAULT_PORT):
    base = "http://127.0.0.1:%d" % port
    tok = _issue_token()
    if not tok:
        print("MG_HTTP_PROBE_FAILED no trusted identity token (run: mg identity init)")
        return 1
    hdrs = {"Content-Type": "application/json", "MCP-Protocol-Version": PROTO,
            "Authorization": "Bearer " + tok}
    def post(obj, method):
        req = urllib.request.Request(base + "/mcp", data=json.dumps(obj).encode("utf-8"),
                                     headers=dict(hdrs, **{"Mcp-Method": method}), method="POST")
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode("utf-8"))
    d = post({"jsonrpc": "2.0", "id": 1, "method": "server/discover",
              "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": PROTO}}},
             "server/discover")["result"]
    tl = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, "tools/list")["result"]
    tc = post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "memory.search", "arguments": {"query": "治理", "limit": 1,
                                                                   "session": "r5-probe", "agent": "workbuddy"}}},
              "tools/call")["result"]
    try:
        _exp_tools = int(json.load(open(os.path.join(HERE, "..", "TOOLFACE_CONTRACT.json"),
                                         encoding="utf-8")).get("tool_count") or 0)
    except Exception:
        _exp_tools = 0
    ok = (d.get("protocolVersion") == PROTO and len(tl.get("tools") or []) == _exp_tools
          and bool(tc.get("structuredContent")) and d.get("serverInfo", {}).get("build_id") == _build_id())
    try:
        bad = urllib.request.Request(base + "/mcp", data=b"{}",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": "Bearer " + tok[:-1] + "X"}, method="POST")
        urllib.request.urlopen(bad, timeout=10)
        auth_ok = False
    except urllib.error.HTTPError as e:
        auth_ok = (e.code == 401)
    except Exception:
        auth_ok = False
    ok = ok and auth_ok
    print("MG_HTTP_PROBE_%s protocol=%s tools=%d build=%s content=%s auth_fail_closed=%s max_concurrency=%d" % (
        "OK" if ok else "FAILED", d.get("protocolVersion"), len(tl.get("tools") or []),
        _build_id(), str(tc.get("structuredContent", {}).get("returned")), auth_ok,
        MAX_CONCURRENCY))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("start"); st.add_argument("--port", type=int, default=DEFAULT_PORT)
    st.add_argument("--daemon", action="store_true", help="detached background start (no console window)")
    sp = sub.add_parser("status"); sp.add_argument("--port", type=int, default=DEFAULT_PORT)
    pb = sub.add_parser("probe"); pb.add_argument("--port", type=int, default=DEFAULT_PORT)
    sub.add_parser("stop")
    ns = ap.parse_args()
    def _start():
        if ns.daemon:
            owner = _port_listener_pid(ns.port)
            if owner:
                print("E_PORT_IN_USE port=%d pid=%d (state untouched)" % (ns.port, owner))
                return 1
            flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0)
                     | getattr(subprocess, "DETACHED_PROCESS", 0)
                     | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)) if os.name == "nt" else 0
            p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "start", "--port", str(ns.port)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 creationflags=flags, close_fds=True)
            for _ in range(40):
                try:
                    import socket
                    s = socket.create_connection(("127.0.0.1", ns.port), timeout=1)
                    s.close()
                    if _port_listener_pid(ns.port) != p.pid:
                        time.sleep(0.25)
                        continue
                    print("MG_HTTP_STARTED_DAEMON pid=%d port=%d" % (p.pid, ns.port))
                    return 0
                except Exception:
                    time.sleep(0.25)
            print("MG_HTTP_DAEMON_TIMEOUT")
            return 1
        return start(ns.port)
    return {"start": _start, "stop": stop,
            "status": lambda: status(ns.port), "probe": lambda: probe(ns.port)}[ns.cmd]()


if __name__ == "__main__":
    sys.exit(main())
