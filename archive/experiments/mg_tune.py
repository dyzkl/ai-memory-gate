#!/usr/bin/env python3
"""Retrieval tuning with one source of truth (v0.38.6).

RETRIEVAL.json is authoritative. `apply` writes it, then patches direct-launch
configs by JSON structure (mcp.json) or a targeted env-block insertion
(bundle patch), never by relying on "the line after MIN_COS".

  python mg_tune.py show
  python mg_tune.py noise-guard
  python mg_tune.py apply --config <path> [--margin 0.10] [--min-cos 0.40]
"""
import argparse, datetime, json, os, shutil, sys
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(SCRIPTS)  # same base mg_cli uses
CFG = os.path.join(SKILL, "RETRIEVAL.json")

DEFAULT = {"version": 1, "MEMORY_GATE_EMBED_MIN_COS": "0.40",
           "MEMORY_GATE_EMBED_MARGIN": "0.10"}


def read_cfg():
    if os.path.isfile(CFG):
        d = json.load(open(CFG, encoding="utf-8"))
        return {**DEFAULT, **d}
    return dict(DEFAULT)


def write_cfg(min_cos, margin):
    d = read_cfg()
    d.update({"MEMORY_GATE_EMBED_MIN_COS": str(min_cos),
              "MEMORY_GATE_EMBED_MARGIN": str(margin),
              "updated": "2026-12-16",
              "_note": "Single source of truth; mg_cli reads this, mg_tune patches configs."})
    json.dump(d, open(CFG, "w", encoding="utf-8"), ensure_ascii=True, indent=2)
    return d


def patch_json(path, d):
    data = json.load(open(path, encoding="utf-8"))
    n = 0
    for srv in (data.get("mcpServers") or {}).values():
        env = srv.get("env") or {}
        if "MEMORY_GATE_DATA_DIR" in env or "MEMORY_GATE_HYBRID" in env:
            env["MEMORY_GATE_EMBED_MIN_COS"] = str(d["MEMORY_GATE_EMBED_MIN_COS"])
            env["MEMORY_GATE_EMBED_MARGIN"] = str(d["MEMORY_GATE_EMBED_MARGIN"])
            srv["env"] = env
            n += 1
    json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=True, indent=2)
    return n


def patch_yaml(path, d):
    lines = open(path, encoding="utf-8").read().splitlines()
    out, in_env_block, patched = [], False, {"cos": False, "margin": False}
    for line in lines:
        stripped = line.strip()
        indent = line[:len(line)-len(line.lstrip())]
        if stripped.startswith("env:"):
            in_env_block = True
            out.append(line); continue
        if in_env_block and stripped and not stripped.startswith("#") and \
           not line.startswith(indent + "  ") and not stripped.startswith("- "):
            in_env_block = False
        if in_env_block and "MEMORY_GATE_EMBED_MIN_COS:" in stripped:
            # De-duplicate: keep only the first occurrence, updated. Older
            # bundles had the key twice, and a later duplicate silently won.
            if patched["cos"]:
                continue
            out.append("%sMEMORY_GATE_EMBED_MIN_COS: '%s'" % (indent, d["MEMORY_GATE_EMBED_MIN_COS"]))
            patched["cos"] = True; continue
        if in_env_block and "MEMORY_GATE_EMBED_MARGIN:" in stripped:
            if patched["margin"]:
                continue
            out.append("%sMEMORY_GATE_EMBED_MARGIN: '%s'" % (indent, d["MEMORY_GATE_EMBED_MARGIN"]))
            patched["margin"] = True; continue
        out.append(line)
    if not patched["margin"]:  # insert into the env block, after HYBRID if present
        for i,l in enumerate(out):
            if "MEMORY_GATE_HYBRID:" in l:
                ind = l[:len(l)-len(l.lstrip())]
                out.insert(i+1, "%sMEMORY_GATE_EMBED_MARGIN: '%s'" % (ind, d["MEMORY_GATE_EMBED_MARGIN"]))
                patched["margin"] = True; break
    if not patched["cos"]:
        for i,l in enumerate(out):
            if "MEMORY_GATE_HYBRID:" in l:
                ind = l[:len(l)-len(l.lstrip())]
                out.insert(i+1, "%sMEMORY_GATE_EMBED_MIN_COS: '%s'" % (ind, d["MEMORY_GATE_EMBED_MIN_COS"]))
                patched["cos"] = True; break
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(out)+"\n")
    return patched


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show")
    sub.add_parser("noise-guard")
    a = sub.add_parser("apply")
    a.add_argument("--config", required=True)
    a.add_argument("--margin", type=float, default=None)
    a.add_argument("--min-cos", type=float, default=None)
    a.add_argument("--dry-run", action="store_true", help="print intended changes, write nothing")
    a.add_argument("--no-backup", action="store_true", help="skip the automatic .bak-<ts> (not recommended)")
    ns = ap.parse_args()
    if ns.cmd == "show":
        print(json.dumps(read_cfg(), ensure_ascii=True, indent=2)); return 0
    if ns.cmd == "noise-guard":
        print("# RETRIEVAL.json is authoritative; apply patches configs from it")
        print("# Caution: with <5 live candidates, margin may cause false negatives.")
        return 0
    d = read_cfg()
    if ns.min_cos is not None: d["MEMORY_GATE_EMBED_MIN_COS"] = str(ns.min_cos)
    if ns.margin is not None: d["MEMORY_GATE_EMBED_MARGIN"] = str(ns.margin)
    # Fail loudly if the target has no ai-memory-gate env block, instead of
    # a silent zero-change "success" (Marvis r3).
    if not os.path.isfile(ns.config):
        print("E_CONFIG_NOT_FOUND", ns.config); return 2
    if ns.config.endswith(".json"):
        data = json.load(open(ns.config, encoding="utf-8"))
        n = sum(1 for s in (data.get("mcpServers") or {}).values()
                if "MEMORY_GATE_DATA_DIR" in (s.get("env") or {}))
        if n == 0:
            print("E_NO_MEMORY_GATE_ENV no server with MEMORY_GATE_DATA_DIR in", ns.config); return 2
    else:
        txt = open(ns.config, encoding="utf-8").read()
        if "MEMORY_GATE_DATA_DIR" not in txt:
            print("E_NO_MEMORY_GATE_ENV no env block in", ns.config); return 2
    if ns.dry_run:
        print("DRY_RUN would set", json.dumps({k:d[k] for k in
              ("MEMORY_GATE_EMBED_MIN_COS","MEMORY_GATE_EMBED_MARGIN")}), "in", ns.config)
        return 0
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if not ns.no_backup:
        bak = "%s.bak-%s" % (ns.config, ts)
        shutil.copy2(ns.config, bak)
        print("BACKUP", bak)
    write_cfg(d["MEMORY_GATE_EMBED_MIN_COS"], d["MEMORY_GATE_EMBED_MARGIN"])
    if ns.config.endswith(".json"):
        n = patch_json(ns.config, d); print("PATCHED json servers=%d" % n)
    else:
        r = patch_yaml(ns.config, d); print("PATCHED yaml %s" % r)
    print("SOURCE", CFG, json.dumps({k:d[k] for k in ("MEMORY_GATE_EMBED_MIN_COS","MEMORY_GATE_EMBED_MARGIN")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
