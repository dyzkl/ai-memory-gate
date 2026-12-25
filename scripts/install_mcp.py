#!/usr/bin/env python3
"""Register (or inspect) the ai-memory-gate MCP server in MCP clients.

Supported:
  workbuddy  ~/.workbuddy/mcp.json                    (json, mcpServers)  -> write
  kollab     ~/.kollab/mcp/mcp_settings.json          (json, servers)     -> write
  harness    dsh-memory-gate-bundle/cordis.patch.yml  (DSH patch, detect only)
  lobsterai  LobsterAI dsh-profile cordis.patch.yml   (DSH patch, detect only)
  aipy       ~/.aipyapp/mcp.json  (AiPy Pro, mcpServers, write)  2026-12-23

DSH clients (harness / lobsterai) are composed from a DSH plugin patch; this
script only checks whether the memory-gate row is present and tells you where
the bundle is. It never rewrites a DSH profile YAML.

    python install_mcp.py --client workbuddy --dry-run
    python install_mcp.py --client kollab
    python install_mcp.py --client all --dry-run
"""
import argparse
import json
import os
import shutil
import sys
import time

SERVER_NAME = "ai-memory-gate"
HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(HERE)
SERVER = os.path.join(HERE, "memory_gate_server.py")
HARNESS_PATCH = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "dsh-memory-gate-bundle", "cordis.patch.yml")
LOBSTER_PATCH = os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "LobsterAI", "dsh-profile", "profiles", "lobsterai", "cordis.patch.yml")


def workbuddy_path():
    return os.path.join(os.path.expanduser("~"), ".workbuddy", "mcp.json")


def kollab_path():
    return os.path.join(os.path.expanduser("~"), ".kollab", "mcp", "mcp_settings.json")


def aipy_path():
    """AiPy Pro CONFIG_DIR: AIPY_CONFIG_DIR or default ~/.aipyapp."""
    cfg = os.environ.get("AIPY_CONFIG_DIR") or os.environ.get("AIPYAPP_CONFIG_DIR")
    return os.path.join(cfg or os.path.join(os.path.expanduser("~"), ".aipyapp"), "mcp.json")


def data_dir():
    return os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")


def desired_env():
    try:
        d = json.load(open(workbuddy_path(), encoding="utf-8"))
        env = dict((d.get("mcpServers", {}).get(SERVER_NAME, {}) or {}).get("env", {}) or {})
    except Exception:
        env = {}
    if not env:
        env = {
            "MEMORY_GATE_DATA_DIR": data_dir().replace("\\", "/"),
            "MEMORY_GATE_TENANT": "default",
            "MEMORY_GATE_POLICY": os.path.join(data_dir(), "policy.json").replace("\\", "/"),
            "MEMORY_GATE_KEY_PATH": os.path.join(os.path.expanduser("~"), ".secrets", "mg-agent.seed").replace("\\", "/"),
            "MEMORY_GATE_APPROVAL_KEY_PATH": os.path.join(os.path.expanduser("~"), ".secrets", "mg-approval.seed").replace("\\", "/"),
            "MEMORY_GATE_REQUIRE_DISTINCT_APPROVAL_KEY": "1",
            "MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL": "1",
            "MEMORY_GATE_HYBRID": "1",
            "MEMORY_GATE_EMBED_MIN_COS": "0.45",
            "MEMORY_GATE_EMBED_MARGIN": "0.0",
            "MEMORY_GATE_EMBED_CMD": "python %s" % os.path.join(HERE, "embed_ollama.py").replace("\\", "/"),
            "MG_EMBED_MODEL": "bge-m3",
            "MG_OLLAMA_URL": "http://127.0.0.1:11434",
        }
    # 2026-12-20: toolface pin is single-source (DATA_DIR/toolface_pin.json), not an env key.
    env.pop("MEMORY_GATE_TOOLFACE_PIN", None)
    return env


def desired_entry():
    """WorkBuddy / generic MCP json entry (mcpServers style)."""
    return {"command": sys.executable or "python",
            "args": [SERVER.replace("\\", "/")],
            "env": desired_env()}


def kollab_entry():
    """Kollab mcp_settings.json entry: stdio, quoted forward-slash command, env."""
    e = desired_entry()
    return {"type": "stdio",
            "command": '"%s"' % e["command"].replace("\\", "/"),
            "args": [a.replace("\\", "/") for a in e["args"]],
            "env": {k: str(v).replace("\\", "/") for k, v in e["env"].items()},
            "enabled": True,
            "description": "ai-memory-gate: shared three-store memory (9 tools)"}


def aipy_entry():
    """AiPy Pro mcp.json entry: stdio + env + enabled (per aipy-integrations SKILL)."""
    e = desired_entry()
    rt = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "runtime", "scripts",
                      "memory_gate_server.py")
    if os.path.isfile(rt):
        e["args"] = [rt]
    e["enabled"] = True
    return e


def _load_json(path):
    if not os.path.isfile(path):
        return {}
    try:
        return json.load(open(path, encoding="utf-8"))
    except ValueError as exc:
        print("REFUSING: %s is not valid JSON (%s); fix it first." % (path, exc))
        raise SystemExit(2)


def _register(servers_dict, name, entry, args, target, label):
    existing = servers_dict.get(name)
    if existing is not None and not args.force:
        same = json.dumps(existing, sort_keys=True) == json.dumps(entry, sort_keys=True)
        print("[%s] %s" % (label, "ALREADY REGISTERED (unchanged)" if same else
                           "ALREADY REGISTERED with different values; use --force to replace"))
        return
    if args.dry_run:
        print("[%s] --dry-run would write %s -> %s" % (label, name, target))
        return
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    if os.path.isfile(target):
        b = target + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(target, b)
        print("[%s] backed up %s" % (label, b))
    servers_dict[name] = entry
    print("[%s] written %s" % (label, target))


def _detect(path, label):
    try:
        s = open(path, encoding="utf-8", errors="ignore").read()
    except Exception:
        print("[%s] NOT FOUND (%s)" % (label, path)); return False
    ok = ("memory-gate" in s) or ("ai-memory-gate" in s)
    print("[%s] %s (%s)" % (label, "registered" if ok else "NOT registered", path))
    if ok:
        print("[%s] env PIN key present? %s (should be absent since 2026-12-20 single-source)" %
              (label, "yes" if "MEMORY_GATE_TOOLFACE_PIN" in s else "no"))
    return ok


def main():
    ap = argparse.ArgumentParser(description="Register ai-memory-gate MCP server (workbuddy / kollab) or check DSH harness/lobsterai")
    ap.add_argument("--client", choices=["workbuddy", "kollab", "harness", "lobsterai", "aipy", "all"], default="workbuddy")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--config", default=None, help="alternate workbuddy mcp.json path")
    args = ap.parse_args()

    if not os.path.isfile(SERVER):
        print("MISSING: %s" % SERVER); return 1
    print("server:", SERVER)

    clients = ["workbuddy", "kollab", "harness", "lobsterai", "aipy"] if args.client == "all" else [args.client]
    for c in clients:
        if c == "workbuddy":
            target = args.config or workbuddy_path()
            cfg = _load_json(target)
            servers = cfg.setdefault("mcpServers", {})
            _register(servers, SERVER_NAME, desired_entry(), args, target, "workbuddy")
            if not args.dry_run and (args.force or not os.path.isfile(target) or SERVER_NAME in servers):
                if args.force or servers.get(SERVER_NAME) == desired_entry():
                    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                    json.dump(cfg, open(target, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        elif c == "kollab":
            target = kollab_path()
            cfg = _load_json(target)
            servers = cfg.setdefault("servers", {})
            _register(servers, SERVER_NAME, kollab_entry(), args, target, "kollab")
            if not args.dry_run and servers.get(SERVER_NAME) == kollab_entry():
                os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                json.dump(cfg, open(target, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        elif c == "harness":
            _detect(HARNESS_PATCH, "harness")
        elif c == "lobsterai":
            _detect(LOBSTER_PATCH, "lobsterai")
        elif c == "aipy":
            target = aipy_path()
            cfg = _load_json(target)
            servers = cfg.setdefault("mcpServers", {})
            _register(servers, SERVER_NAME, aipy_entry(), args, target, "aipy")
            if not args.dry_run and servers.get(SERVER_NAME) == aipy_entry():
                os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                if os.path.isfile(target):
                    b = target + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
                    shutil.copy2(target, b)
                json.dump(cfg, open(target, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
                print("[aipy] registered in %s" % target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
