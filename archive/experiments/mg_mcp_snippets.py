#!/usr/bin/env python3
"""Print MCP client configuration snippets for ai-memory-gate (2026-12-21).

  python mg_mcp_snippets.py --list
  python mg_mcp_snippets.py --client claude-desktop
  python mg_mcp_snippets.py --client vscode

Existing install_mcp.py covers the local 4 clients (workbuddy/kollab/harness/lobsterai).
This prints copy-paste config for the wider MCP ecosystem: claude-desktop, cursor,
vscode (servers style), cline, windsurf, zed (context_servers), claude-code.
It only READS the existing env entry (install_mcp.desired_entry) - no files are changed.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import install_mcp


def env_basic():
    e = dict(install_mcp.desired_env())
    return {k: str(v).replace("\\", "/") for k, v in e.items()}


def entry_mcpServers():
    e = install_mcp.desired_entry()
    return {"command": e["command"], "args": e["args"], "env": env_basic()}


def entry_vscode():
    e = entry_mcpServers()
    return {"type": "stdio", "command": e["command"], "args": e["args"], "env": e["env"]}


def snippet(client):
    e = entry_mcpServers()
    if client in ("claude-desktop", "cursor", "cline", "windsurf", "claude-code"):
        doc = {"mcpServers": {"ai-memory-gate": e}}
    elif client == "vscode":
        doc = {"servers": {"ai-memory-gate": entry_vscode()}}
    elif client == "zed":
        doc = {"context_servers": {"ai-memory-gate": {
            "command": {"path": e["command"], "args": e["args"]},
            "env": e["env"], "settings": {}}}}
    elif client == "continue":
        doc = {"mcpServers": [{"name": "ai-memory-gate", "command": e["command"],
                                "args": e["args"], "env": e["env"]}]}
    else:
        raise SystemExit("unknown client: " + client)
    return doc


CLIENT_PATHS = {
    "claude-desktop": "claude_desktop_config.json (Claude Desktop settings)",
    "cursor": "~/.cursor/mcp.json",
    "vscode": ".vscode/mcp.json (workspace; GitHub Copilot Chat)",
    "cline": "cline_mcp_settings.json",
    "windsurf": "~/.codeium/windsurf/mcp_config.json",
    "zed": "~/.config/zed/settings.json -> context_servers",
    "claude-code": ".mcp.json (project root)",
    "continue": "~/.continue/config.yaml -> mcpServers",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", default="")
    ap.add_argument("--list", action="store_true")
    ns = ap.parse_args()
    if ns.list or not ns.client:
        for c, p in CLIENT_PATHS.items():
            print("%-15s %s" % (c, p))
        return 0
    print(json.dumps(snippet(ns.client), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
