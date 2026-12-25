#!/usr/bin/env python3
"""Minimal plugin loader for memory-gate (R2 pluginization).

    mg plugins list
    mg plugins enable <id>
    mg plugins disable <id>
    mg plugins status

Plugins live at <skill>/plugins/<id>/ with a plugin.json:
  {"id": "...", "name": "...", "version": "...", "entry": "file.py",
   "description": "...", "default_enabled": true}
Machine-level enable state: ~/.ai-memory-gate/plugins.json {"disabled": ["id", ...]}.
Core code resolves optional capabilities via entry(id) / import_plugin(id);
a disabled plugin is skipped (graceful), not a crash.
"""
import argparse
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PLUGINS_DIR = os.path.join(ROOT, "plugins")
STATE = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "plugins.json")


def _state():
    try:
        return json.load(open(STATE, encoding="utf-8"))
    except Exception:
        return {"disabled": []}


def _save(st):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE + ".tmp", "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(STATE + ".tmp", STATE)


def discover():
    out = {}
    if not os.path.isdir(PLUGINS_DIR):
        return out
    for d in sorted(os.listdir(PLUGINS_DIR)):
        pj = os.path.join(PLUGINS_DIR, d, "plugin.json")
        if os.path.isfile(pj):
            try:
                m = json.load(open(pj, encoding="utf-8"))
                m = dict(m)
                m["id"] = m.get("id") or d
                m["_dir"] = os.path.join(PLUGINS_DIR, d)
                out[m["id"]] = m
            except Exception:
                pass
    return out


def is_enabled(pid):
    return pid in discover() and pid not in (_state().get("disabled") or [])


def entry(pid):
    """Absolute path to the plugin entry script (may be None if unknown)."""
    m = discover().get(pid)
    if not m:
        return None
    return os.path.join(m["_dir"], m.get("entry") or "")


def require_entry(pid):
    p = entry(pid)
    if not p or not os.path.isfile(p):
        raise RuntimeError("plugin not found: " + pid)
    if not is_enabled(pid):
        raise RuntimeError("plugin disabled: %s (run: mg plugins enable %s)" % (pid, pid))
    return p


def import_plugin(pid):
    """Import a plugin entry as a module (None if missing or disabled)."""
    if not is_enabled(pid):
        return None
    p = entry(pid)
    if not p or not os.path.isfile(p):
        return None
    try:
        d = os.path.dirname(p)
        if d not in sys.path:
            sys.path.insert(0, d)
        spec = importlib.util.spec_from_file_location("mgplugin_" + pid.replace("-", "_"), p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def enable(pid):
    if pid not in discover():
        print("PLUGIN_UNKNOWN " + pid); return 1
    st = _state()
    dis = [x for x in (st.get("disabled") or []) if x != pid]
    st["disabled"] = dis
    _save(st)
    print("PLUGIN_ENABLED " + pid)
    return 0


def disable(pid):
    if pid not in discover():
        print("PLUGIN_UNKNOWN " + pid); return 1
    st = _state()
    dis = list(st.get("disabled") or [])
    if pid not in dis:
        dis.append(pid)
    st["disabled"] = dis
    _save(st)
    print("PLUGIN_DISABLED " + pid)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list"); sub.add_parser("status")
    for a in ("enable", "disable"):
        p = sub.add_parser(a); p.add_argument("id")
    ns = ap.parse_args()
    if ns.cmd in ("list", "status"):
        ds = discover(); st = _state(); dis = set(st.get("disabled") or [])
        for pid, m in ds.items():
            print("%-18s %-8s v%-8s %s" % (
                pid, "enabled" if pid not in dis else "disabled",
                m.get("version", "?"), m.get("description", "")[:70]))
        if not ds:
            print("(no plugins)")
        return 0
    return enable(ns.id) if ns.cmd == "enable" else disable(ns.id)


if __name__ == "__main__":
    sys.exit(main())
