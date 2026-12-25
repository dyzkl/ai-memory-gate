#!/usr/bin/env python3
"""memory-gate single gateway daemon (Phase6 #3, 2026-12-23).

One long-lived process on Host A owns the single memory_gate_server module
(one DB connection, one set of caches). Clients reach it through
mg_mcp_launcher (access mode=gateway): launcher <-> TCP 127.0.0.1:8765 <->
ThreadingTCPServer -> global lock -> memory_gate_server.handle(msg).

    python scripts/mg_gateway.py serve      # foreground (internal / log)
    python scripts/mg_gateway.py start      # detached start, wait for port
    python scripts/mg_gateway.py status     # json-ish state + reachability
    python scripts/mg_gateway.py stop

State: ~/.ai-memory-gate/gateway.json ; log: ~/.ai-memory-gate/gateway.log
Port/host come from effective ACCESS.json -> "gateway": {"host","port"}.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STATE = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "gateway.json")
LOG = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "gateway.log")


def _conf():
    try:
        import mg_mcp_launcher as L
        a = L.load_access()
    except Exception:
        a = {}
    g = a.get("gateway") or {}
    try:
        port = int(g.get("port") or 8765)
    except Exception:
        port = 8765
    return (str(g.get("host") or "127.0.0.1"), port, bool(g.get("autostart", True)))


def _port_open(host, port, timeout=1.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def _read_state():
    try:
        return json.load(open(STATE, encoding="utf-8"))
    except Exception:
        return {}


def _write_state(d):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    tmp = STATE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, STATE)
    except Exception:
        pass


def _del_state():
    try:
        os.remove(STATE)
    except Exception:
        pass


def _ensure_llm_guard():
    try:
        import mg_plugins as _PLG
        g = _PLG.entry("llm-guard") if _PLG.is_enabled("llm-guard") else None
        if os.path.isfile(g):
            subprocess.run([sys.executable, g, "start"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30)
    except Exception:
        pass


def serve(port_override=None):
    host, port, _auto = _conf()
    if port_override:
        port = int(port_override)

    # make the canonical env effective BEFORE importing the server module
    try:
        import mg_mcp_launcher as L
        for k, v in (L.canonical_env() or {}).items():
            os.environ[str(k)] = str(v)
    except Exception:
        pass

    import socketserver
    import memory_gate_server as S

    lock = threading.Lock()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            for raw in self.rfile:
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                try:
                    with lock:
                        resp = S.handle(msg)
                except Exception as exc:  # never kill the daemon for one bad call
                    resp = {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                            "error": {"code": -32603, "message": "gateway handle error: %s" % exc}}
                if resp is not None:
                    try:
                        self.wfile.write((json.dumps(resp, ensure_ascii=True) + "\n").encode("utf-8"))
                        self.wfile.flush()
                    except Exception:
                        break

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 64

    srv = Server((host, port), Handler)
    _write_state({"pid": os.getpid(), "host": host, "port": port,
                  "build_id": getattr(S, "BUILD_ID", ""),
                  "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                  "server_version": getattr(S, "SERVER_VERSION", "")})
    sys.stdout.write("GATEWAY_READY pid=%s host=%s port=%s build=%s\n" % (
        os.getpid(), host, port, getattr(S, "BUILD_ID", "")))
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            st = _read_state()
            if st.get("pid") == os.getpid():
                _del_state()
        except Exception:
            pass
    return 0


def start():
    host, port, _auto = _conf()
    if _port_open(host, port):
        st = _read_state()
        print("GATEWAY_ALREADY_RUNNING pid=%s host=%s port=%s" % (st.get("pid"), host, port))
        _ensure_llm_guard()
        return 0
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    flags = 0
    if os.name == "nt":
        flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0)
                 | getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    log = open(LOG, "ab")
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "serve"],
                         stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                         env=dict(os.environ), creationflags=flags)
    for _ in range(150):
        if _port_open(host, port):
            print("GATEWAY_STARTED pid=%s host=%s port=%s" % (p.pid, host, port))
            _ensure_llm_guard()
            return 0
        if p.poll() is not None:
            print("GATEWAY_START_FAILED rc=%s log=%s" % (p.returncode, LOG))
            return 1
        time.sleep(0.2)
    print("GATEWAY_START_TIMEOUT log=%s" % LOG)
    return 1


def status():
    host, port, auto = _conf()
    st = _read_state()
    up = _port_open(host, port)
    print(json.dumps({"running": up, "host": host, "port": port, "autostart": auto,
                      "state": st}, ensure_ascii=False))
    return 0 if up else 1


def stop():
    host, port, _auto = _conf()
    st = _read_state()
    pid = st.get("pid")
    if not pid:
        if _port_open(host, port):
            print("GATEWAY_STOP_FAILED: port open but no state pid")
            return 1
        print("GATEWAY_NOT_RUNNING")
        return 0
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            os.kill(int(pid), 15)
    except Exception as exc:
        print("GATEWAY_STOP_ERROR", exc)
        return 1
    for _ in range(50):
        if not _port_open(host, port, 0.3):
            _del_state()
            print("GATEWAY_STOPPED pid=%s" % pid)
            return 0
        time.sleep(0.2)
    print("GATEWAY_STOP_TIMEOUT")
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["serve", "start", "status", "stop"])
    ap.add_argument("--port", type=int, default=None)
    ns = ap.parse_args()
    if ns.action == "serve":
        return serve(ns.port)
    if ns.action == "start":
        return start()
    if ns.action == "status":
        return status()
    if ns.action == "stop":
        return stop()
    return 2


if __name__ == "__main__":
    sys.exit(main())
