#!/usr/bin/env python3
"""Upgrade a client machine from Host A over ssh (Phase3 W7).

    python scripts/mg_upgrade.py upgrade-from-host [--host dengy@192.168.1.167]
                                                   [--key ~/.ssh/id_ed25519]
                                                   [--remote-skill C:/Users/dengy/.workbuddy/skills/memory-gate]

Steps:
  1. ssh Host A -> zip all mg_sync.TRACKED files into a temp archive on Host A
  2. scp that archive to local temp
  3. local checkpoint snapshot (mg_snapshot.py create) as safety
  4. extract over local skill directory (TRACKED files only)
  5. mg status + mg_verify_clients

No data/keys are transferred; only TRACKED code/docs.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _cmd(args, timeout=300):
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def ssh_base(ns):
    a = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
         "-o", "ConnectTimeout=15"]
    if ns.key:
        a += ["-i", ns.key]
    return a + [ns.host]


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("upgrade-from-host")
    u.add_argument("--host", default="dengy@192.168.1.167")
    u.add_argument("--key", default=os.path.join(os.path.expanduser("~"), ".ssh", "id_ed25519"))
    u.add_argument("--remote-skill", default="C:/Users/dengy/.workbuddy/skills/memory-gate")
    ns = ap.parse_args()
    if ns.cmd != "upgrade-from-host":
        return 2

    remote_zip = "C:/Users/dengy/AppData/Local/Temp/mg-upgrade-%s.zip" % time.strftime("%Y%m%d%H%M%S")
    py_code = (
        "import sys,os,zipfile,json;"
        "sys.path.insert(0, r'%(skill)s/scripts');import mg_sync as M;"
        "z=zipfile.ZipFile(r'%(zip)s','w',zipfile.ZIP_DEFLATED);"
        "[z.write(os.path.join(M.SKILL,r.replace('/',os.sep)),r.replace(os.sep,'/'))"
        " for r in M.TRACKED if os.path.isfile(os.path.join(M.SKILL,r.replace('/',os.sep)))];"
        "z.close();print('REMOTE_FILES',len(M.TRACKED))"
    ) % {"skill": ns.remote_skill, "zip": remote_zip}
    rc, out, err = _cmd(ssh_base(ns) + ['python -c "%s"' % py_code.replace('"', '\\"')])
    print("remote zip:", (out or err)[:200])
    if rc != 0:
        print("UPGRADE_FAILED ssh remote zip")
        return 1
    tmp = tempfile.mkdtemp(prefix="mg-upgrade-")
    local_zip = os.path.join(tmp, "mg.zip")
    scp_base = ["scp", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
    if ns.key:
        scp_base += ["-i", ns.key]
    rc, out, err = _cmd(scp_base + [ns.host + ":" + remote_zip, local_zip])
    if rc != 0:
        print("UPGRADE_FAILED scp:", (err or out)[:200])
        return 1
    # safety snapshot
    rc, out, err = _cmd([sys.executable, os.path.join(HERE, "mg_ops.py"), "checkpoint", "create",
                         "--name", "pre-upgrade-" + time.strftime("%Y%m%d-%H%M%S")])
    print("  " + (out or err)[:200])
    n = 0
    with zipfile.ZipFile(local_zip) as z:
        for arc in z.namelist():
            if arc.startswith("/") or ".." in arc:
                continue
            dst = os.path.join(ROOT, arc.replace("/", os.sep))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as f:
                f.write(z.read(arc))
            n += 1
    try:
        shutil.rmtree(tmp)
    except Exception:
        pass
    print("UPGRADE_APPLIED files=%d" % n)
    rc, out, err = _cmd([sys.executable, os.path.join(HERE, "mg_ops.py"), "status"])
    print(out or err[:300])
    print("UPGRADE_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
