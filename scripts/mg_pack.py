#!/usr/bin/env python3
"""R6-C standard packaging: MCPB 0.3 bundle + uvx/PyPI readiness check.

    python scripts/mg_pack.py check
    python scripts/mg_pack.py bundle [--out dist/ai-memory-gate-0.40.1.mcpb]

MCPB (.mcpb) is a ZIP containing a lowercase `manifest.json` (MCPB 0.3 spec),
`server/` (all runtime Python modules + mgops package), `plugins/`, `skills/`,
and config JSON. One-click install for Claude Desktop / Windows MCP Registry.
PyPI/uvx wheel ships the same CLI + Python modules via pyproject.toml.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_sync as M

# Core runtime files: TRACKED scripts + mgops package + plugins + skills + configs
CONFIGS = ["AGENTS.md", "README.md", "START_HERE.md", "GOVERNANCE.md", "SKILL.md",
           "ACCESS.json", "CLIENT_ENV.json", "CONFIG_TEMPLATE.json", "COMPAT.json",
           "RETRIEVAL.json", "TOOLFACE_CONTRACT.json", "server.json", "MCPB_MANIFEST.json",
           "install.ps1", "install.cmd", "pyproject.toml", "evals/EVAL_MANIFEST.json",
           "evals/SCORECARD.md", "evals/README.md"]


def _bundle_files():
    files = []
    for t in M.TRACKED:
        if t.startswith("scripts/") and os.path.isfile(os.path.join(ROOT, t)):
            files.append((t, "server/" + os.path.basename(t)))
    mgops = os.path.join(HERE, "mgops")
    for f in sorted(os.listdir(mgops)):
        if f.endswith(".py"):
            files.append(("scripts/mgops/" + f, "server/mgops/" + f))
    for root, _, fs in os.walk(os.path.join(ROOT, "plugins")):
        for f in sorted(fs):
            rel = os.path.relpath(os.path.join(root, f), ROOT).replace("\\", "/")
            files.append((rel, rel))
    for root, _, fs in os.walk(os.path.join(ROOT, "skills")):
        for f in sorted(fs):
            rel = os.path.relpath(os.path.join(root, f), ROOT).replace("\\", "/")
            files.append((rel, rel))
    for c in CONFIGS:
        if os.path.isfile(os.path.join(ROOT, c)):
            files.append((c, c))
    return sorted(set(files))


def check():
    issues = []
    pp = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    # parse only the py-modules array (metadata like keywords/classifiers also
    # contain quoted words; a whole-file regex would misread them as modules)
    _pm = re.search(r"py-modules\s*=\s*\[(.*?)\]", pp, re.S)
    mods = set(re.findall(r'"(\w+)"', _pm.group(1))) if _pm else set()
    for req in ("license", "authors", "readme", "classifiers", "keywords"):
        if req not in pp:
            issues.append("pyproject metadata missing: " + req)
    top = {os.path.basename(t)[:-3] for t in M.TRACKED
           if t.startswith("scripts/") and t.endswith(".py")
           and os.path.basename(t)[:-3] not in ("__init__", "status", "doctor",
                                                "backup", "release", "snapshot")}
    missing = sorted(top - mods)
    for req in ("mg", "mg_sync", "memory_gate_server", "mg_mcp_launcher"):
        if req not in mods:
            missing.append(req)
    if missing:
        issues.append("py-modules missing: " + ", ".join(missing))
    # flat py-modules must resolve under package-dir = scripts/
    for m in sorted(mods):
        if not os.path.isfile(os.path.join(HERE, m + ".py")):
            issues.append("py-module not in scripts/: " + m)
    for key in ("[project.scripts]", "[tool.setuptools.packages.find]", "[tool.setuptools.data-files]"):
        if key not in pp:
            issues.append("pyproject missing " + key)
    mf = json.load(open(os.path.join(ROOT, "MCPB_MANIFEST.json"), encoding="utf-8"))
    for k in ("manifest_version", "name", "version", "server"):
        if k not in mf:
            issues.append("MANIFEST missing " + k)
    sv = mf.get("server") or {}
    if sv.get("type") != "python" or not sv.get("entry_point"):
        issues.append("MANIFEST server.type/entry_point invalid")
    ep_rel = sv.get("entry_point", "")
    if ep_rel.startswith("server/"):
        ep_rel = "scripts/" + ep_rel[len("server/"):]
    ep = os.path.join(ROOT, ep_rel)
    if not os.path.isfile(ep):
        issues.append("MANIFEST entry_point missing: " + ep_rel)
    files = _bundle_files()
    for src, _ in files:
        if not os.path.isfile(os.path.join(ROOT, src)):
            issues.append("bundle source missing: " + src)
    print(json.dumps({"PACKAGE_OK" if not issues else "PACKAGE_CHECK_FAILED": True,
                      "py_modules": len(mods), "tracked_scripts": len(top),
                      "bundle_files": len(files), "manifest_version": mf.get("manifest_version"),
                      "entry_point": sv.get("entry_point"), "issues": issues},
                     ensure_ascii=False, indent=1))
    return 0 if not issues else 1


def bundle(out=None):
    m = json.load(open(os.path.join(ROOT, "MCPB_MANIFEST.json"), encoding="utf-8"))
    files = _bundle_files()
    out = out or os.path.join(ROOT, "dist", "ai-memory-gate-%s.mcpb" % m["version"])
    os.makedirs(os.path.dirname(out), exist_ok=True)
    digests = {}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for src, arc in files:
            data = open(os.path.join(ROOT, src), "rb").read()
            z.writestr(arc, data)
            digests[arc] = hashlib.sha256(data).hexdigest()
        z.writestr("manifest.json", json.dumps(m, ensure_ascii=False, indent=1).encode("utf-8"))
        digests["manifest.json"] = hashlib.sha256(
            json.dumps(m, ensure_ascii=False, indent=1).encode("utf-8")).hexdigest()
        z.writestr("BUNDLE_MANIFEST.json", json.dumps(
            {"version": m["version"], "files": digests}, ensure_ascii=False, indent=1).encode("utf-8"))
    print("MCPB_BUILT %s files=%d bytes=%d" % (out, len(digests) + 1, os.path.getsize(out)))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    b = sub.add_parser("bundle"); b.add_argument("--out", default=None)
    ns = ap.parse_args()
    return check() if ns.cmd == "check" else bundle(ns.out)


if __name__ == "__main__":
    sys.exit(main())
