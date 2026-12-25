#!/usr/bin/env python3
"""Release checkpoint: snapshot / restore TRACKED files + machine config (Phase1 W5).

    python scripts/mg_snapshot.py create [--name tag]
    python scripts/mg_snapshot.py list
    python scripts/mg_snapshot.py restore <name> [--yes]

Snapshots live in ~/.ai-memory-gate/snapshots/<name>.zip and contain:
  tracked/<rel>   every file in mg_sync.TRACKED
  config/<name>   ~/.ai-memory-gate/{access.json,gateway.json,llm_guard.json,policy.json}
  SNAPSHOT_META.json  ts, build_id, file list + sha256
Restore makes a safety backup first; caller should restart gateway after.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.basename(HERE) == "mgops":
    HERE = os.path.dirname(HERE)
ROOT = os.path.dirname(HERE)
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
SDIR = os.path.join(DATA, "snapshots")
CFG_NAMES = ("access.json", "gateway.json", "llm_guard.json", "policy.json")


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _build_id():
    h = hashlib.sha256()
    for n in ("memory_gate_server.py", "mg_search.py", "mg_write_gate.py",
              "mg_admin.py", "mg_receipts.py", "mg_llm_assist.py",
              "mg_checkpoint.py", "retrieval_sidecar.py", "ed25519_mini.py"):
        try:
            with open(os.path.join(HERE, n), "rb") as f:
                h.update(n.encode("utf-8")); h.update(f.read().replace(b"\r\n", b"\n"))
        except Exception:
            pass
    return h.hexdigest()[:12]


def create(name=None):
    sys.path.insert(0, HERE)
    import mg_sync as M
    os.makedirs(SDIR, exist_ok=True)
    name = name or ("snap-" + time.strftime("%Y%m%d-%H%M%S"))
    path = os.path.join(SDIR, name + ".zip")
    files = []
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in M.TRACKED:
            p = os.path.join(ROOT, rel.replace("/", os.sep))
            if os.path.isfile(p):
                b = open(p, "rb").read()
                arc = "tracked/" + rel.replace("\\", "/")
                z.writestr(arc, b)
                files.append({"arc": arc, "sha256": _sha(b), "bytes": len(b)})
        for cn in CFG_NAMES:
            p = os.path.join(DATA, cn)
            if os.path.isfile(p):
                b = open(p, "rb").read()
                arc = "config/" + cn
                z.writestr(arc, b)
                files.append({"arc": arc, "sha256": _sha(b), "bytes": len(b)})
        p = os.path.join(DATA, "data", "policy.json")
        if os.path.isfile(p):
            b = open(p, "rb").read()
            z.writestr("config/data/policy.json", b)
            files.append({"arc": "config/data/policy.json", "sha256": _sha(b), "bytes": len(b)})
        meta = {"name": name, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "build_id": _build_id(), "files": files}
        z.writestr("SNAPSHOT_META.json", json.dumps(meta, ensure_ascii=False, indent=1))
    print("SNAPSHOT_OK %s files=%d build=%s bytes=%d" % (name, len(files), meta["build_id"], os.path.getsize(path)))
    return 0


def list_snaps():
    if not os.path.isdir(SDIR):
        print("(no snapshots)")
        return 0
    for fn in sorted(os.listdir(SDIR), reverse=True):
        if not fn.endswith(".zip"):
            continue
        p = os.path.join(SDIR, fn)
        try:
            with zipfile.ZipFile(p) as z:
                m = json.loads(z.read("SNAPSHOT_META.json"))
            print("%-26s %-20s build=%s files=%d %d B" % (
                m.get("name"), m.get("ts"), m.get("build_id"), len(m.get("files") or []), os.path.getsize(p)))
        except Exception as e:
            print(fn, "(bad snapshot: %s)" % str(e)[:80])
    return 0


def restore(name, yes=False):
    if not name or "/" in name or "\\" in name or ".." in name:
        print("RESTORE_FAILED invalid name")
        return 2
    p = os.path.join(SDIR, name + ".zip")
    if not os.path.isfile(p):
        print("RESTORE_FAILED not found: " + name)
        return 1
    if not yes:
        print("RESTORE_ABORTED pass --yes to confirm overwriting skill + config")
        return 1
    # safety snapshot of current state
    create("pre-restore-" + time.strftime("%Y%m%d-%H%M%S"))
    with zipfile.ZipFile(p) as z:
        meta = json.loads(z.read("SNAPSHOT_META.json"))
        for e in meta.get("files") or []:
            arc = e["arc"]
            if arc.startswith("tracked/"):
                dst = os.path.join(ROOT, arc[len("tracked/"):].replace("/", os.sep))
            elif arc.startswith("config/"):
                dst = os.path.join(DATA, arc[len("config/"):].replace("/", os.sep))
            else:
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            b = z.read(arc)
            if _sha(b) != e["sha256"]:
                print("RESTORE_FAILED sha256 mismatch: " + arc)
                return 1
            with open(dst, "wb") as f:
                f.write(b)
    print("RESTORE_OK <- %s (build=%s) ; run `mg.py gateway stop && mg.py gateway start` then `mg status`" % (
        name, meta.get("build_id")))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("--name", default=None)
    sub.add_parser("list")
    r = sub.add_parser("restore"); r.add_argument("name"); r.add_argument("--yes", action="store_true")
    ns = ap.parse_args()
    if ns.cmd == "create":
        return create(ns.name)
    if ns.cmd == "list":
        return list_snaps()
    if ns.cmd == "restore":
        return restore(ns.name, ns.yes)
    return 2


if __name__ == "__main__":
    sys.exit(main())
