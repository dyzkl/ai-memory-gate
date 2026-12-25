#!/usr/bin/env python3
"""Interactive one-command installer (Phase3 W7, 2026-12-24).

    python scripts/mg_install.py                       # interactive wizard
    python scripts/mg_install.py --noninteractive --role host
    python scripts/mg_install.py --noninteractive --role client --host dengy@192.168.1.167

Steps: mg PATH shim -> access route (local/gateway/ssh) -> config render ->
service autostart (host) -> verify -> mg status. Never touches memory.db.
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
SHIM = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps", "mg.cmd")


def _run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def _shim():
    try:
        os.makedirs(os.path.dirname(SHIM), exist_ok=True)
        body = '@echo off\r\n"%s" "%s" %%*\r\n' % (sys.executable, os.path.join(HERE, "mg.py"))
        with open(SHIM, "w", encoding="ascii") as f:
            f.write(body)
        print("  shim OK: " + SHIM)
        return True
    except Exception as e:
        print("  shim WARN: " + str(e)[:150])
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--noninteractive", action="store_true")
    ap.add_argument("--role", choices=["host", "client"], default=None)
    ap.add_argument("--host", default="dengy@192.168.1.167")
    ap.add_argument("--key", default=os.path.join(HOME, ".ssh", "id_ed25519"))
    ap.add_argument("--service", action="store_true", help="register login autostart (host)")
    ap.add_argument("--skip-verify", action="store_true")
    ns = ap.parse_args()

    print("=== memory-gate install ===")
    role = ns.role
    if not role:
        if ns.noninteractive:
            role = "host"
        else:
            role = input("这是 Host A（主库所在机器）还是客户端？[host/client, 默认 host]: ").strip().lower() or "host"
    if role not in ("host", "client"):
        print("E_ROLE invalid: " + role)
        return 2
    print("role = " + role)

    _shim()

    if role == "host":
        rc, out, err = _run("mg_access.py", "gateway")
        print("  " + (out or err[:200]).splitlines()[0])
        rc, out, err = _run("mg_config_render.py", "--render")
        print("  " + (out.splitlines()[-1] if out else err[:200]))
        if ns.service or (not ns.noninteractive and
                          input("注册登录自启服务？[Y/n]: ").strip().lower() != "n"):
            rc, out, err = _run("mg_service.py", "install")
            print("  " + (out or err[:200]).splitlines()[0])
    else:
        rc, out, err = _run("mg_access.py", "ssh", "--host", ns.host, "--key", ns.key)
        print("  " + (out or err[:200]).splitlines()[0])
        rc, out, err = _run("mg_config_render.py", "--render")
        print("  " + (out.splitlines()[-1] if out else err[:200]))

    if not ns.skip_verify:
        rc, out, err = _run("mg_verify_clients.py")
        print("  " + (out.splitlines()[-1] if out else err[:200]))
        if rc != 0:
            print("INSTALL_VERIFY_FAILED — check route/ssh/config, then rerun `mg install`")
            return 1
    rc, out, err = _run("mg_ops.py", "status")
    print(out or err[:300])
    print("INSTALL_OK role=%s" % role)
    return 0


if __name__ == "__main__":
    sys.exit(main())
