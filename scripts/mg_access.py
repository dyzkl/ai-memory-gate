#!/usr/bin/env python3
"""Machine-level access route selector for mg_mcp_launcher (Phase6 P1).

    python scripts/mg_access.py status
    python scripts/mg_access.py local                 # this machine: run local runtime server
    python scripts/mg_access.py ssh                   # this machine: ssh -> Host A bridge
    python scripts/mg_access.py ssh --host dengy@192.168.1.167 --key <path>

Writes ~/.ai-memory-gate/access.json (or $MEMORY_GATE_ACCESS_FILE); does NOT
modify any client mcp.json. All clients point at mg_mcp_launcher.py already.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TEMPLATE = os.path.join(ROOT, "ACCESS.json")


def override_path():
    p = (os.environ.get("MEMORY_GATE_ACCESS_FILE") or "").strip()
    if p:
        return p
    return os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "access.json")


def read_base():
    base = {}
    if os.path.isfile(TEMPLATE):
        try:
            base = json.load(open(TEMPLATE, encoding="utf-8"))
        except Exception:
            base = {}
    ovp = override_path()
    if os.path.isfile(ovp):
        try:
            ov = json.load(open(ovp, encoding="utf-8"))
            if isinstance(ov, dict):
                base.update(ov)
        except Exception:
            pass
    return base


def write_cfg(cfg):
    p = override_path()
    d = os.path.dirname(p)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    return p


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("local")
    s = sub.add_parser("ssh")
    s.add_argument("--host", default=None)
    s.add_argument("--key", default=None)
    s.add_argument("--remote-cmd", default=None)
    s.add_argument("--connect-timeout", type=int, default=None)
    g = sub.add_parser("gateway")
    g.add_argument("--host", default=None)
    g.add_argument("--port", type=int, default=None)
    g.add_argument("--no-autostart", action="store_true")
    g.add_argument("--http", action="store_true", help="route launcher via MCP 2026-07-28 stateless HTTP (8766)")
    g.add_argument("--no-http", action="store_true", help="route launcher via legacy TCP gateway (8765)")
    ns = ap.parse_args()

    if ns.cmd == "status":
        print("template:", TEMPLATE)
        print("override:", override_path(), "(exists)" if os.path.isfile(override_path()) else "(none)")
        r = subprocess.run([sys.executable, os.path.join(HERE, "mg_mcp_launcher.py"), "--check"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        print("route:", (r.stdout or r.stderr).strip()[:800])
        return 0 if r.returncode == 0 else 1

    cfg = read_base()
    if ns.cmd == "local":
        cfg["mode"] = "local"
        p = write_cfg(cfg)
        print("ACCESS_LOCAL ->", p)
        return 0
    if ns.cmd == "ssh":
        cfg["mode"] = "ssh"
        s = cfg.setdefault("ssh", {})
        if ns.host:
            s["host"] = ns.host
        if ns.key:
            s["key"] = ns.key
        if ns.remote_cmd:
            s["remote_cmd"] = ns.remote_cmd
        if ns.connect_timeout:
            s["connect_timeout"] = ns.connect_timeout
        p = write_cfg(cfg)
        print("ACCESS_SSH ->", p)
        print("  host=%s key=%s remote_cmd=%s" % (s.get("host"), s.get("key"), s.get("remote_cmd")))
        return 0
    if ns.cmd == "gateway":
        cfg["mode"] = "gateway"
        g = cfg.setdefault("gateway", {})
        if ns.host:
            g["host"] = ns.host
        if ns.port:
            g["port"] = ns.port
        if ns.no_autostart:
            g["autostart"] = False
        if ns.http:
            cfg["http_transport"] = True
        if ns.no_http:
            cfg["http_transport"] = False
        p = write_cfg(cfg)
        print("ACCESS_GATEWAY ->", p)
        print("  host=%s port=%s autostart=%s http_transport=%s" % (
            g.get("host"), g.get("port"), g.get("autostart"), bool(cfg.get("http_transport"))))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
