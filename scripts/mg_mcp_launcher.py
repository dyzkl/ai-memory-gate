#!/usr/bin/env python3
"""memory-gate unified MCP entry (Phase6 P1, 2026-12-23).

Every client (workbuddy / marvis / harness / lobsterai / aipy, both machines)
points its mcpServers.ai-memory-gate entry at this one stable command:

    python <skill>/scripts/mg_mcp_launcher.py

The launcher is a transparent stdio proxy. It reads the routing config:
  1. $MEMORY_GATE_ACCESS_FILE (if set)
  2. ~/.ai-memory-gate/access.json   (machine-level override)
  3. <skill>/ACCESS.json             (template default: mode=local)

mode=local -> run  <python> runtime/scripts/memory_gate_server.py  with env from CLIENT_ENV.json
mode=ssh   -> exec ssh <host> <remote_cmd>  (e.g. Host A's mg_ssh_serve.cmd)

Changing the route = editing ACCESS.json / `mg.py access local|ssh`; per-client
mcp configs never change. Nothing is printed to stdout except the server's
JSON-RPC stream (diagnostics go to stderr; --check prints route JSON).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _load_json(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def override_path():
    p = (os.environ.get("MEMORY_GATE_ACCESS_FILE") or "").strip()
    if p:
        return p
    return os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "access.json")


def load_access():
    """template merged with the machine-level override (nested local/ssh too)."""
    tmpl = os.path.join(ROOT, "ACCESS.json")
    data = _load_json(tmpl) if os.path.isfile(tmpl) else {}
    ovp = override_path()
    src = tmpl
    if os.path.isfile(ovp):
        try:
            ov = _load_json(ovp)
            if isinstance(ov, dict):
                for k in ("local", "ssh"):
                    if isinstance(ov.get(k), dict) and isinstance(data.get(k), dict):
                        d = dict(data.get(k)); d.update(ov[k]); ov[k] = d
                data.update(ov)
                src = ovp
        except Exception:
            pass
    data["_source"] = src
    data["_override"] = ovp
    return data


def canonical_env():
    p = os.path.join(ROOT, "CLIENT_ENV.json")
    d = _load_json(p) if os.path.isfile(p) else {}
    return {k: os.path.expandvars(str(v)) for k, v in (d.get("env") or {}).items()}


def route_info():
    a = load_access()
    mode = str(a.get("mode") or "local").strip().lower()
    if mode == "local":
        loc = a.get("local") or {}
        py = os.path.expandvars(os.path.expanduser(str(loc.get("python") or "")))
        if not (py and os.path.isfile(py)):
            py = sys.executable
        srv = os.path.expandvars(os.path.expanduser(str(loc.get("server") or "")))
        if not srv:
            srv = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "runtime",
                               "scripts", "memory_gate_server.py")
        if not os.path.isfile(srv):
            alt = os.path.join(HERE, "memory_gate_server.py")
            if os.path.isfile(alt):
                srv = alt
        return {"mode": "local", "cmd": [py, srv], "env": canonical_env(),
                "source": a.get("_source"), "override": a.get("_override")}
    if mode == "ssh":
        s = a.get("ssh") or {}
        host = str(s.get("host") or "").strip()
        rcmd = str(s.get("remote_cmd") or "").strip()
        if not host or not rcmd:
            raise RuntimeError("ACCESS.json ssh.host / ssh.remote_cmd missing")
        key = os.path.expandvars(os.path.expanduser(str(s.get("key") or "")))
        try:
            ct = str(int(s.get("connect_timeout", 15) or 15))
        except Exception:
            ct = "15"
        args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=" + ct]
        if key:
            args += ["-i", key]
        args += [host, rcmd]
        return {"mode": "ssh", "cmd": args, "env": None,
                "source": a.get("_source"), "override": a.get("_override")}
    if mode == "gateway":
        g = a.get("gateway") or {}
        try:
            gport = int(g.get("port") or 8765)
        except Exception:
            gport = 8765
        return {"mode": "gateway",
                "gateway": {"host": str(g.get("host") or "127.0.0.1"), "port": gport,
                            "autostart": bool(g.get("autostart", True))},
                "http_transport": bool(a.get("http_transport", False)),
                "http_port": int(a.get("http_port", 8766) or 8766),
                "hub_control": a.get("hub_control") or "",
                "source": a.get("_source"), "override": a.get("_override")}
    raise RuntimeError("unknown access mode: %r (use local|ssh|gateway)" % mode)


def gateway_proxy(info):
    """stdio <-> single gateway daemon (TCP 127.0.0.1:port); autostart if needed."""
    import socket
    import threading
    import time
    g = info.get("gateway") or {}
    host = str(g.get("host") or "127.0.0.1")
    port = int(g.get("port") or 8765)

    def connect():
        try:
            return socket.create_connection((host, port), timeout=2)
        except Exception:
            return None

    sock = connect()
    if sock is None and g.get("autostart", True):
        gw = os.path.join(HERE, "mg_gateway.py")
        if os.path.isfile(gw):
            try:
                subprocess.run([sys.executable, gw, "start"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            except Exception:
                pass
            for _ in range(100):
                sock = connect()
                if sock:
                    break
                time.sleep(0.2)
    if sock is None:
        sys.stderr.write("E_GATEWAY_UNAVAILABLE %s:%s\n" % (host, port))
        return 1
    sock.settimeout(None)  # create_connection's 2s timeout was only for connect

    hub_token = None
    if info.get("hub_control") == "kollab":
        # 建议 D: Kollab Hub is the control plane; the launcher attaches the
        # short-lived HMAC identity token to every tools/call. Fail closed if
        # missing/invalid - never fall back to a local old DB.
        tf = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "hub_token.json")
        try:
            _td = json.load(open(tf, encoding="utf-8"))
            sys.path.insert(0, HERE)
            import mg_plugins as _PLG
            _ID = _PLG.import_plugin("kollab-identity")
            if _ID is not None:
                _vr = _ID.verify_token(_td.get("token") or "")
                if _vr.get("ok"):
                    hub_token = _td["token"]
        except Exception:
            pass
        if hub_token is None:
            sys.stderr.write("E_HUB_CONTROL_UNAVAILABLE: enrol/token missing or invalid; "
                             "run `mg hub enrol` / `mg hub token` (fail-closed)\n")
            try:
                sock.close()
            except Exception:
                pass
            return 1

    def pump():
        try:
            while True:
                data = sys.stdin.buffer.readline()
                if not data:
                    break
                if hub_token:
                    try:
                        _m = json.loads(data.decode("utf-8"))
                        if _m.get("method") == "tools/call" and isinstance(
                                ((_m.get("params") or {}).get("arguments")), dict):
                            _m["params"]["arguments"]["identity_token"] = hub_token
                            data = (json.dumps(_m, ensure_ascii=False) + "\n").encode("utf-8")
                    except Exception:
                        pass
                sock.sendall(data)
        except Exception:
            pass
        try:
            sock.shutdown(socket.SHUT_WR)
        except Exception:
            pass

    threading.Thread(target=pump, daemon=True).start()
    try:
        rf = sock.makefile("rb")
        while True:
            line = rf.readline()
            if not line:
                break
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    except Exception as e:
        sys.stderr.write("E_GATEWAY_IO: %s\n" % e)
        return 1
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return 0


def http_proxy(info):
    """Phase B: stdio <-> MCP 2026-07-28 stateless HTTP (no client config change).

    Legacy stdio clients still receive an initialize response; internally every
    request is translated to POST /mcp with 2026-07-28 headers + Bearer token.
    """
    import json as _json
    import urllib.request as _ur
    import urllib.error as _ue
    import mg_http as _H
    port = int(info.get("http_port") or 8766)
    url = "http://127.0.0.1:%d/mcp" % port
    if not _H._issue_token():
        sys.stderr.write("E_HTTP_PROXY no trusted identity token (run: mg identity init)\n")
        return 1
    hdrs = {"Content-Type": "application/json",
            "MCP-Protocol-Version": _H.PROTO}
    hub_token = None
    if info.get("hub_control") == "kollab":
        tf = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "hub_token.json")
        try:
            hub_token = _json.load(open(tf, encoding="utf-8")).get("token")
        except Exception:
            pass
        if not hub_token:
            sys.stderr.write("E_HUB_CONTROL_UNAVAILABLE (fail-closed)\n")
            return 1

    def _emit(obj):
        sys.stdout.buffer.write((_json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()

    for line in sys.stdin.buffer:
        try:
            req = _json.loads(line.decode("utf-8"))
        except Exception:
            continue
        method = req.get("method") or ""
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            ver = ((req.get("params") or {}).get("protocolVersion") or _H.PROTO)
            _emit({"jsonrpc": "2.0", "id": req.get("id"), "result": {
                "protocolVersion": ver if str(ver).startswith("202") else _H.PROTO,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": _H._server_info(),
                "instructions": _H._instructions(),
                "_meta": {"io.modelcontextprotocol/serverInfo": _H._server_info()}}})
            continue
        if method == "tools/call" and hub_token:
            args = (req.get("params") or {}).get("arguments")
            if isinstance(args, dict):
                args["identity_token"] = hub_token
        # Re-issue a fresh short-lived token for every request: a launcher is
        # long-lived, but tokens expire after max_age_sec (default 300s).
        tok = _H._issue_token()
        if not tok:
            _emit({"jsonrpc": "2.0", "id": req.get("id"),
                   "error": {"code": -32000,
                             "message": "E_HTTP_PROXY no trusted identity token (run: mg identity init)"}})
            continue
        h = dict(hdrs, **{"Authorization": "Bearer " + tok, "Mcp-Method": method})
        if method == "tools/call":
            h["Mcp-Name"] = str((req.get("params") or {}).get("name") or "")
        r = _ur.Request(url, data=_json.dumps(req).encode("utf-8"), headers=h, method="POST")
        try:
            with _ur.urlopen(r, timeout=180) as resp:
                _emit(_json.loads(resp.read().decode("utf-8")))
        except _ue.HTTPError as e:
            _emit({"jsonrpc": "2.0", "id": req.get("id"),
                   "error": {"code": -32000, "message": "E_HTTP_PROXY: %s %s" % (
                       e.code, e.read().decode("utf-8", "replace")[:160])}})
        except Exception as e:
            _emit({"jsonrpc": "2.0", "id": req.get("id"),
                   "error": {"code": -32000, "message": "E_HTTP_PROXY: " + str(e)[:160]}})
    return 0


def main():
    argv = sys.argv[1:]
    if "--check" in argv:
        try:
            info = route_info()
        except Exception as e:
            sys.stderr.write("E_ACCESS: %s\n" % e)
            return 1
        print(json.dumps({k: v for k, v in info.items() if k != "env"}, ensure_ascii=True))
        return 0
    try:
        info = route_info()
    except Exception as e:
        sys.stderr.write("E_ACCESS: %s\n" % e)
        return 1
    if info["mode"] == "gateway":
        return http_proxy(info) if info.get("http_transport") else gateway_proxy(info)
    env = None
    if info["mode"] == "local":
        env = dict(os.environ)
        env.update({str(k): str(v) for k, v in (info.get("env") or {}).items()})
    try:
        return subprocess.call(info["cmd"], env=env)
    except Exception as e:
        sys.stderr.write("E_ACCESS_SPAWN: %s\n" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
