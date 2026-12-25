#!/usr/bin/env python3
"""memory-gate explicit schema migrate (Phase5, 2026-12-23).

Normal server import only applies schema DDL when the version marker in
mg_migrations is missing. This command forces that version check to run again:

    python scripts/mg_migrate.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _env():
    env = dict(os.environ)
    if not env.get("MEMORY_GATE_DATA_DIR"):
        try:
            m = json.load(open(os.path.join(os.path.expanduser("~"), ".workbuddy",
                                            "mcp.json"), encoding="utf-8"))
            for k, v in m["mcpServers"]["ai-memory-gate"]["env"].items():
                env.setdefault(k, str(v))
        except Exception:
            pass
    home = os.path.expanduser("~")
    dd = os.path.join(home, ".ai-memory-gate", "data")
    env.setdefault("MEMORY_GATE_DATA_DIR", dd)
    env.setdefault("MEMORY_GATE_POLICY", os.path.join(dd, "policy.json"))
    env.setdefault("MEMORY_GATE_KEY_PATH", os.path.join(home, ".secrets", "mg-agent.seed"))
    env["MEMORY_GATE_FORCE_SCHEMA"] = "1"
    return env


def main():
    code = ("import sys; sys.path.insert(0, %r); import memory_gate_server as s; "
            "print('MIGRATE_OK schema_rev', s._SCHEMA_REV, 'applied', s._schema_rev_applied())") % HERE
    r = subprocess.run([sys.executable, "-c", code], env=_env(), capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=300)
    out = (r.stdout or "").strip()
    print(out or (r.stderr or "")[-500:])
    return 0 if r.returncode == 0 and "MIGRATE_OK" in out else 1


if __name__ == "__main__":
    sys.exit(main())
