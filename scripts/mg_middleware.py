#!/usr/bin/env python3
"""R6-B1: Zero-intrusion MCP 2026-07-28 governance middleware.

    python scripts/mg_middleware.py start --port 8767 --downstream http://127.0.0.1:8766/mcp
    python scripts/mg_middleware.py stop|status|probe

Aligned with AAIF "Governance as Infrastructure" (2026-07-30):
  1. Permissions: per-request identity (Bearer HMAC via kollab-identity plugin),
     no broad shared standing credential; caller token is propagated downstream.
  2. SEP-2243 edge PDP: Mcp-Method / Mcp-Name headers must match body; mismatch
     is a security event, not a benign 400. Default-deny write-tool whitelist.
  3. Audit: W3C Trace Context (SEP-414) stamped on every allow/deny record;
     durable append-only hash-chained audit log independent of the downstream store.

Works in front of ANY MCP 2026-07-28 HTTP server (our mg_http.py, Kollab, Mem0,
Zep...). Does NOT modify the downstream server or its database.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_http
from mgops.release import _build_id

HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
STATE = os.path.join(DATA, "mg_middleware.json")
AUDIT = os.path.join(DATA, "middleware_audit.jsonl")
DEFAULT_PORT = 8767
DEFAULT_DOWNSTREAM = "http://127.0.0.1:8766/mcp"
PROTO = "2026-07-28"
READONLY_TOOLS = frozenset({
    "memory.search", "knowledge.search", "conversation.search", "handoff.get",
    "health.check", "archive.status", "tools/list", "server/discover"})
_GATE = threading.BoundedSemaphore(mg_http.MAX_CONCURRENCY)


def _chain_head():
    try:
        last = None
        with open(AUDIT, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = json.loads(line)
        return (last or {}).get("chain_hash") or ("0" * 64)
    except Exception:
        return "0" * 64


def _audit(rec):
    prev = _chain_head()
    body = {"prev_hash": prev, **rec}
    ch = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False).encode("utf-8")).hexdigest()
    body["chain_hash"] = ch
    os.makedirs(DATA, exist_ok=True)
    with open(AUDIT, "a", encoding="utf-8") as f:
        f.write(json.dumps(body, ensure_ascii=False) + "\n")
    return ch


def _traceparent():
    return "00-" + secrets.token_hex(16) + "-" + secrets.token_hex(8) + "-01"


def _valid_traceparent(tp):
    return bool(re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}", str(tp or "")))


class MiddlewareServer(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    downstream = DEFAULT_DOWNSTREAM

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.startswith("/health"):
            return self._send(200, json.dumps({"ok": True, "role": "governance_middleware",
                                               "protocol": PROTO, "downstream": self.downstream,
                                               "trace_context": "SEP-414", "build_id": _build_id()}))
        return self._send(405, json.dumps({"error": "METHOD_NOT_ALLOWED: stateless POST /mcp only"}))

    def do_POST(self):
        if self.path.split("?")[0] not in ("/mcp", "/"):
            return self._send(404, json.dumps({"error": "NOT_FOUND"}))
        if not _GATE.acquire(timeout=mg_http.QUEUE_TIMEOUT):
            return self._send(429, json.dumps({"error": "E_CONCURRENCY_LIMIT"}))
        try:
            self._handle()
        finally:
            _GATE.release()

    def _handle(self):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        auth = self.headers.get("Authorization") or ""
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        vr = mg_http._verify_auth(tok)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as e:
            return self._send(400, json.dumps({"error": "BAD_REQUEST: " + str(e)[:120]}))
        method = req.get("method") or ""
        params = req.get("params") or {}
        tool = str(params.get("name") or "") if method == "tools/call" else ""
        meta = params.get("_meta") or {}
        tp = meta.get("traceparent") if isinstance(meta, dict) else None
        if not _valid_traceparent(tp):
            tp = _traceparent()
        actor = vr.get("identity") if vr.get("ok") else "unauthenticated"
        base = {"ts": ts, "caller": actor, "method": method, "tool": tool,
                "traceparent": tp, "build_id": _build_id()}

        # 1) per-request identity (fail-closed)
        if not vr.get("ok"):
            _audit(dict(base, decision="deny", basis="E_AUTH_INVALID:" + vr.get("reason", "")))
            return self._send(401, json.dumps({"error": "E_AUTH_INVALID: " + vr.get("reason", "unauthorized")}))
        # 2) SEP-2243 header/body consistency (security event)
        hdr_method = self.headers.get("Mcp-Method")
        hdr_name = self.headers.get("Mcp-Name")
        if hdr_method and hdr_method != method:
            _audit(dict(base, decision="deny", basis="E_HEADER_MISMATCH:Mcp-Method"))
            return self._send(400, json.dumps({"error": "MCP_HEADER_MISMATCH: Mcp-Method",
                                               "security_event": True}))
        if method == "tools/call" and hdr_name and hdr_name != tool:
            _audit(dict(base, decision="deny", basis="E_HEADER_MISMATCH:Mcp-Name"))
            return self._send(400, json.dumps({"error": "MCP_HEADER_MISMATCH: Mcp-Name",
                                               "security_event": True}))
        # 3) coarse edge PDP: default-deny write tools (server still enforces fine-grained policy)
        allow_all = os.environ.get("MG_MIDDLEWARE_ALLOW_ALL") == "1"
        if not allow_all and method == "tools/call" and tool and tool not in READONLY_TOOLS:
            _audit(dict(base, decision="deny", basis="E_POLICY_DENY:readonly_gateway_whitelist"))
            return self._send(403, json.dumps({"error": "E_POLICY_DENY: tool not in gateway whitelist",
                                               "tool": tool}))
        # 4) forward with caller identity propagated verbatim (no stand-in credential)
        if isinstance(params, dict):
            params["_meta"] = dict(meta, traceparent=tp) if isinstance(meta, dict) else {"traceparent": tp}
        fwd_headers = {"Content-Type": "application/json",
                       "MCP-Protocol-Version": PROTO,
                       "Authorization": "Bearer " + tok,
                       "Mcp-Method": method}
        if tool:
            fwd_headers["Mcp-Name"] = tool
        req = urllib.request.Request(self.downstream, data=json.dumps(req).encode("utf-8"),
                                     headers=fwd_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                body = r.read().decode("utf-8")
                code = r.status
        except urllib.error.HTTPError as e:
            body, code = e.read().decode("utf-8", "replace"), e.code
        except Exception as e:
            body, code = json.dumps({"error": "E_DOWNSTREAM: " + str(e)[:160]}), 502
        try:
            d = json.loads(body)
            res = d.get("result") if isinstance(d, dict) else None
            if isinstance(res, dict):
                res["_meta"] = dict(res.get("_meta") or {},
                                    **{"io.modelcontextprotocol/traceContext": {"traceparent": tp}})
                body = json.dumps(d, ensure_ascii=False)
        except Exception:
            pass
        _audit(dict(base, decision="allow" if 200 <= code < 300 else "downstream_error",
                    basis="gateway_forward", status=code))
        return self._send(200 if 200 <= code < 300 else code, body)


def start(port=DEFAULT_PORT, downstream=DEFAULT_DOWNSTREAM):
    owner = mg_http._port_listener_pid(port)
    if owner and owner != os.getpid():
        print("E_PORT_IN_USE port=%d pid=%d" % (port, owner))
        return 1
    Handler.downstream = downstream
    srv = MiddlewareServer(("127.0.0.1", port), Handler)
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump({"pid": os.getpid(), "port": port, "downstream": downstream,
                   "protocol": PROTO, "ts": time.strftime("%Y-%m-%d %H:%M:%S")}, f)
    print("MG_MIDDLEWARE_STARTED pid=%d port=%d downstream=%s" % (os.getpid(), port, downstream))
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
            print("MG_MIDDLEWARE_STOPPED pid=%d" % pid)
        else:
            print("MG_MIDDLEWARE_NOT_RUNNING")
    except Exception:
        print("MG_MIDDLEWARE_NOT_RUNNING")
    try:
        os.remove(STATE)
    except Exception:
        pass
    return 0


def status(port=DEFAULT_PORT):
    try:
        d = json.load(open(STATE, encoding="utf-8"))
        owner = mg_http._port_listener_pid(port)
        alive = bool(owner)
        print(json.dumps({"running": alive, "pid": d.get("pid"), "listener_pid": owner,
                          "port": port, "downstream": d.get("downstream"),
                          "state_drift": bool(alive and owner != d.get("pid")),
                          "audit_file": AUDIT, "build_id": _build_id()}, ensure_ascii=False))
        return 0 if alive and owner == d.get("pid") else 1
    except Exception:
        print(json.dumps({"running": False, "build_id": _build_id()}))
        return 1


def probe(port=DEFAULT_PORT):
    base = "http://127.0.0.1:%d" % port
    tok = mg_http._issue_token()
    if not tok:
        print("MG_MIDDLEWARE_PROBE_FAILED no trusted identity")
        return 1
    h = {"Content-Type": "application/json", "MCP-Protocol-Version": PROTO,
         "Authorization": "Bearer " + tok, "Mcp-Method": "tools/call", "Mcp-Name": "memory.search"}
    def post(obj, headers=None):
        r = urllib.request.Request(base + "/mcp", data=json.dumps(obj).encode("utf-8"),
                                   headers=headers or h, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=180) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8", "replace"))
    code, d = post({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "memory.search",
                               "arguments": {"query": "治理", "limit": 1,
                                             "session": "mw-probe", "agent": "workbuddy"}}})
    ok_allow = code == 200 and "result" in d
    tp = ((d.get("result") or {}).get("_meta") or {}).get(
        "io.modelcontextprotocol/traceContext", {}).get("traceparent")
    _, d2 = post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "memory.approve", "arguments": {"proposal_id": 1}}},
                 {"Content-Type": "application/json", "Authorization": "Bearer " + tok,
                  "Mcp-Method": "tools/call", "Mcp-Name": "memory.approve"})
    ok_deny = "E_POLICY_DENY" in str(d2.get("error") or "")
    code3, _ = post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "memory.search", "arguments": {}}},
                    dict(h, **{"Mcp-Name": "memory.approve"}))
    ok_hdr = (code3 == 400)
    code4, _ = post({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                     "params": {"name": "memory.search", "arguments": {}}},
                    dict(h, **{"Authorization": "Bearer " + tok[:-1] + "X"}))
    ok_auth = (code4 == 401)
    ok = ok_allow and bool(tp) and ok_deny and ok_hdr and ok_auth
    print("MG_MIDDLEWARE_PROBE_%s allow=%s trace=%s pdp_deny=%s header_guard=%s auth_fail_closed=%s" % (
        "OK" if ok else "FAILED", ok_allow, str(tp)[:24], ok_deny, ok_hdr, ok_auth))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("start")
    st.add_argument("--port", type=int, default=DEFAULT_PORT)
    st.add_argument("--downstream", default=DEFAULT_DOWNSTREAM)
    st.add_argument("--daemon", action="store_true")
    sp = sub.add_parser("status"); sp.add_argument("--port", type=int, default=DEFAULT_PORT)
    pb = sub.add_parser("probe"); pb.add_argument("--port", type=int, default=DEFAULT_PORT)
    sub.add_parser("stop")
    ns = ap.parse_args()
    if ns.cmd == "start" and ns.daemon:
        owner = mg_http._port_listener_pid(ns.port)
        if owner:
            print("E_PORT_IN_USE port=%d pid=%d" % (ns.port, owner))
            return 1
        flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0)
                 | getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)) if os.name == "nt" else 0
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "start",
                              "--port", str(ns.port), "--downstream", ns.downstream],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=flags, close_fds=True)
        for _ in range(40):
            if mg_http._port_listener_pid(ns.port) == p.pid:
                print("MG_MIDDLEWARE_STARTED_DAEMON pid=%d port=%d" % (p.pid, ns.port))
                return 0
            time.sleep(0.25)
        print("MG_MIDDLEWARE_DAEMON_TIMEOUT")
        return 1
    return {"start": lambda: start(ns.port, ns.downstream), "stop": stop,
            "status": lambda: status(ns.port), "probe": lambda: probe(ns.port)}[ns.cmd]()


if __name__ == "__main__":
    sys.exit(main())
