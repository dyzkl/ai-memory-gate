#!/usr/bin/env python3
r"""Windows login autostart for the memory-gate gateway + llm guard (Phase1 W4).

    python scripts/mg_service.py install|status|uninstall

Primary: HKCU\Software\Microsoft\Windows\CurrentVersion\Run value running
`mg_gateway.py start` (no administrator rights needed; gateway start ensures
`mg_llm_guard.py start`). Optional: Startup folder / schtasks if permitted.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
TASK = "memory-gate-gateway"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_DIR = os.path.join(os.environ.get("APPDATA", ""),
                           "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
STARTUP_CMD = os.path.join(STARTUP_DIR, "memory-gate-gateway.cmd")


def _run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


TRANSPORT = "gateway"  # Phase C: gateway | http


def _entry():
    return "mg_http.py" if TRANSPORT == "http" else "mg_gateway.py"


def _task_cmd():
    return '"%s" "%s" start' % (sys.executable, os.path.join(HERE, _entry()))


def _run_val():
    return "%s %s start%s" % (sys.executable, os.path.join(HERE, _entry()),
                              " --daemon" if TRANSPORT == "http" else "")


def _reg_get():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            return winreg.QueryValueEx(k, TASK)[0]
    except Exception:
        return None


def _reg_set():
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        winreg.SetValueEx(k, TASK, 0, winreg.REG_SZ, _run_val())


def _reg_del():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, TASK)
        return True
    except Exception:
        return False


def install():
    # 1) HKCU Run (no admin, no ACL surprises)
    try:
        _reg_set()
        print("SERVICE_INSTALLED HKCU\\Run\\%s" % TASK)
    except Exception as e:
        print("SERVICE_INSTALL_FAILED registry: " + str(e)[:200])
        return 1
    # 2) optional Startup folder (.cmd) and schtasks (best-effort)
    try:
        os.makedirs(STARTUP_DIR, exist_ok=True)
        with open(STARTUP_CMD, "w", encoding="ascii") as f:
            f.write('@echo off\r\n"%s" "%s" start%s\r\n' % (
                sys.executable, os.path.join(HERE, _entry()),
                " --daemon" if TRANSPORT == "http" else ""))
        print("  also startup=%s" % STARTUP_CMD)
    except Exception:
        pass
    rc, out, err = _run(["schtasks", "/Create", "/TN", TASK, "/TR", _task_cmd(),
                         "/SC", "ONLOGON", "/RL", "LIMITED", "/F"])
    if rc == 0:
        print("  also scheduled task=%s trigger=ONLOGON" % TASK)
    # start now
    rc2, out2, err2 = _run([sys.executable, os.path.join(HERE, _entry()), "start"]
                           + (["--daemon"] if TRANSPORT == "http" else []))
    print(out2 or err2[:300])
    return rc2


def uninstall():
    removed = False
    if _reg_del():
        removed = True
        print("SERVICE_UNINSTALLED HKCU\\Run\\%s" % TASK)
    if os.path.isfile(STARTUP_CMD):
        os.remove(STARTUP_CMD)
        removed = True
        print("SERVICE_UNINSTALLED startup=%s" % STARTUP_CMD)
    rc, out, err = _run(["schtasks", "/Delete", "/TN", TASK, "/F"])
    if rc == 0:
        removed = True
        print("SERVICE_UNINSTALLED task=%s" % TASK)
    if not removed:
        print("SERVICE_NOT_INSTALLED")
    return 0


def status():
    rc, out, err = _run(["schtasks", "/Query", "/TN", TASK, "/FO", "LIST"])
    task_ok = (rc == 0)
    startup_ok = os.path.isfile(STARTUP_CMD)
    run_val = _reg_get()
    reg_ok = bool(run_val)
    gw = _run([sys.executable, os.path.join(HERE, "mg_gateway.py"), "status"])
    hp = _run([sys.executable, os.path.join(HERE, "mg_http.py"), "status"])
    try:
        import mg_plugins as _PLG
        _gp = _PLG.entry("llm-guard")
    except Exception:
        _gp = None
    guard = _run([sys.executable, _gp, "status"]) if _gp else (1, "", "")
    def _j(s):
        try:
            return json.loads(s)
        except Exception:
            return {}
    print(json.dumps({"transport": "http" if (run_val and "mg_http.py" in run_val) else "gateway",
                      "hkcu_run": run_val, "startup_cmd": STARTUP_CMD if startup_ok else None,
                      "task": TASK, "task_installed": task_ok, "installed": (reg_ok or startup_ok or task_ok),
                      "gateway": _j(gw[1]), "http": _j(hp[1]), "llm_guard": _j(guard[1])}, ensure_ascii=False))
    return 0 if (reg_ok or startup_ok or task_ok) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["install", "status", "uninstall"])
    ap.add_argument("--transport", choices=["gateway", "http"], default="gateway",
                    help="autostart entry: gateway (8765 TCP) or http (8766 MCP 2026-07-28)")
    ns = ap.parse_args()
    global TRANSPORT
    TRANSPORT = ns.transport
    return {"install": install, "status": status, "uninstall": uninstall}[ns.action]()


if __name__ == "__main__":
    sys.exit(main())
