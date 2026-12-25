#!/usr/bin/env python3
"""Safe uninstall of the mg shim + login autostart (Phase3 W7).

    python scripts/mg_uninstall.py [--keep-config]

Never deletes memory.db, keys, policy.json, backups, or snapshots.
With --keep-config (default) it also leaves client mcp.json + access.json intact;
pass --remove-shim-only to only remove the PATH shim.
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
SHIM = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps", "mg.cmd")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-config", action="store_true", default=True)
    ap.add_argument("--remove-shim-only", action="store_true")
    ns = ap.parse_args()
    removed = []
    if os.path.isfile(SHIM):
        os.remove(SHIM)
        removed.append("shim " + SHIM)
    if not ns.remove_shim_only:
        try:
            r = subprocess.run([sys.executable, os.path.join(HERE, "mg_service.py"), "uninstall"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
            if "UNINSTALLED" in (r.stdout or ""):
                removed.append("login autostart")
        except Exception:
            pass
    print("UNINSTALL_OK removed=%s" % (", ".join(removed) if removed else "(nothing)"))
    print("  kept: memory.db, keys, policy.json, backups, snapshots, access.json, client mcp.json")
    print("  to fully remove: stop gateway (mg.py gateway stop), then delete the skill directory manually.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
