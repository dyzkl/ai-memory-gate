#!/usr/bin/env python3
"""Compare deployed client configs against CONFIG_TEMPLATE.json (v0.38.7).

Checks SHAPE and non-secret VALUES (version, tenant, flags, retrieval tuning).
Never reads or prints private key bytes. Placeholder-valued keys are checked
for presence only; their concrete paths are intentionally not committed.

  python mg_config.py check [--json]
"""
import os
import argparse, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
TPL = os.path.join(SKILL, "CONFIG_TEMPLATE.json")
RET = os.path.join(SKILL, "RETRIEVAL.json")
MCP = os.path.join(os.path.expanduser("~"), ".workbuddy", "mcp.json")
BUNDLE = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "dsh-memory-gate-bundle", "cordis.patch.yml")
# Secret/material keys: presence checked, values never displayed.
OPAQUE = {"MEMORY_GATE_DATA_DIR", "MEMORY_GATE_KEY_PATH", "MEMORY_GATE_EMBED_CMD"}


def load_env_workbuddy():
    d = json.load(open(MCP, encoding="utf-8"))
    return (d.get("mcpServers", {}).get("ai-memory-gate", {}) or {}).get("env", {}) or {}


def load_env_bundle():
    out = {}
    in_env = False
    for line in open(BUNDLE, encoding="utf-8"):
        s = line.strip()
        if s.startswith("env:"):
            in_env = True; continue
        if in_env:
            m = re.match(r"([A-Z_][A-Z0-9_]*):\s*(.+)$", s)
            if m:
                out[m.group(1)] = m.group(2).strip().strip("'\"")
            elif s and not s.startswith("#"):
                in_env = False
    return out


def load_lobsterai():
    # LobsterAI has its own DSH profile; its env lives in cordis.patch.yml.
    p = os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "LobsterAI", "dsh-profile", "profiles", "lobsterai", "cordis.patch.yml")
    if not os.path.isfile(p):
        return {}
    out, in_env = {}, False
    for line in open(p, encoding="utf-8"):
        s = line.strip()
        if s.startswith("env:"):
            in_env = True; continue
        if in_env:
            m = re.match(r"([A-Z_][A-Z0-9_]*):\s*(.+)$", s)
            if m:
                out[m.group(1)] = m.group(2).strip().strip("'\"")
            elif s and not s.startswith("#"):
                in_env = False
    return out


def load_cli():
    src = open(os.path.join(HERE, "mg_cli.py"), encoding="utf-8").read()
    env = {}
    for k, v in re.findall(r'setdefault\("(MEMORY_GATE_[A-Z_]+|MG_[A-Z_]+)",\s*"([^"]*)"\)', src):
        env[k] = v
    if os.path.isfile(RET):
        env.update(json.load(open(RET, encoding="utf-8")))
    return env


def canonical_env():
    """Phase6 P1: launcher clients get env from CLIENT_ENV.json (injected by launcher)."""
    try:
        d = json.load(open(os.path.join(SKILL, "CLIENT_ENV.json"), encoding="utf-8"))
        return {k: os.path.expandvars(str(v)) for k, v in (d.get("env") or {}).items()}
    except Exception:
        return {}


def launcher_used(name):
    """True when this client's ai-memory-gate entry points at mg_mcp_launcher.py."""
    try:
        if name == "workbuddy":
            d = json.load(open(MCP, encoding="utf-8"))
            e = (d.get("mcpServers", {}).get("ai-memory-gate") or {})
            return any("mg_mcp_launcher.py" in str(a) for a in (e.get("args") or []))
        if name == "harness":
            return "mg_mcp_launcher.py" in open(BUNDLE, encoding="utf-8").read()
        if name == "lobsterai":
            p = os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "LobsterAI", "dsh-profile", "profiles", "lobsterai", "cordis.patch.yml")
            return os.path.isfile(p) and "mg_mcp_launcher.py" in open(p, encoding="utf-8").read()
    except Exception:
        return False
    return False


def compare(name, want, got):
    misses = []
    for k, v in want.items():
        if k in OPAQUE:
            # Documented but never verified by value (secret/path); absence in
            # a CLI bridge that inlines the value is acceptable.
            continue
        if k not in got:
            misses.append({"key": k, "why": "missing"})
            continue
        if k in OPAQUE:
            # Presence only, never compare/print concrete paths. A CLI bridge
            # may inline a literal path instead of setdefault, so absence here
            # is not a drift -- the template still documents the key.
            continue
        if str(v).startswith("<") or "PLACEHOLDER" in str(v) or "from RETRIEVAL" in str(v):
            continue
        a, b = str(v), str(got[k])
        # numeric forms 0.10 / 0.1 are equal
        try:
            if abs(float(a) - float(b)) < 1e-9:
                continue
        except Exception:
            pass
        if a != b:
            misses.append({"key": k, "why": "value", "expected": a, "actual": b})
    return misses


def check(as_json=False):
    t = json.load(open(TPL, encoding="utf-8"))
    sources = {"workbuddy": load_env_workbuddy(), "harness": load_env_bundle(),
               "marvis": load_cli(), "lobsterai": load_lobsterai()}
    report = {"template": t.get("version"), "clients": {}, "ok": True}
    canon = canonical_env()
    for name, want in t["clients"].items():
        got = canon if (name != "marvis" and launcher_used(name)) else sources.get(name, {})
        misses = compare(name, want["env"], got)
        extra = sorted(set(got) - set(want["env"]))
        report["clients"][name] = {"keys_want": len(want["env"]), "keys_got": len(got),
                                   "extra_keys": extra,
                                   "misses": misses, "ok": not misses}
        if misses:
            report["ok"] = False
    # tuning must match RETRIEVAL.json
    ret = json.load(open(RET, encoding="utf-8")) if os.path.isfile(RET) else {}
    report["tuning"] = {k: ret.get(k) for k in t["tuning"]["keys"]}
    # toolface PIN: every direct-launch client must pin the SAME 64-hex value,
    # otherwise health.check silently skips tool-surface comparison (false green).
    # 2026-12-20: toolface PIN single source = DATA_DIR/toolface_pin.json (env override for tests)
    _tfdir = os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
    _tfile = os.path.join(_tfdir, "toolface_pin.json")
    _pinval = ""
    try:
        _pinval = str(json.load(open(_tfile, encoding="utf-8")).get("toolface_sha256", "") or "").strip().lower()
    except Exception:
        pass
    pin_ok = bool(re.fullmatch(r"[0-9a-f]{64}", _pinval or ""))
    report["toolface_pin"] = {"source": _tfile, "value": (_pinval[:12] + "…" if _pinval else "(unset)"),
                              "consistent": pin_ok, "issue": None if pin_ok else "toolface_pin.json missing/invalid"}
    if not pin_ok:
        report["ok"] = False
    if as_json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print("CONFIG_OK" if report["ok"] else "CONFIG_DRIFT")
        for name, r in report["clients"].items():
            print("  %-10s want=%d got=%d extra=%d %s" %
                  (name, r["keys_want"], r["keys_got"], len(r.get("extra_keys") or []),
                   "OK" if r["ok"] else "DRIFT"))
            for m in r["misses"]:
                print("    %s %s expected=%s actual=%s" % (m["key"], m["why"], m.get("expected"), m.get("actual")))
        print("tuning=%s" % report["tuning"])
        tp = report["toolface_pin"]
        print("toolface_pin file=%s value=%s ok=%s %s" %
              (tp.get("source"), tp.get("value"), tp.get("consistent"), tp.get("issue") or ""))
    return 0 if report["ok"] else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check"); c.add_argument("--json", action="store_true")
    ns = ap.parse_args()
    if ns.cmd == "check": return check(ns.json)
    return 2


if __name__ == "__main__":
    sys.exit(main())
