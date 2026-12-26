#!/usr/bin/env python3
"""Render/check the four memory-gate client env blocks from CLIENT_ENV.json (Phase5f).

    python scripts/mg_config_render.py            # check only (exit 1 on drift)
    python scripts/mg_config_render.py --render   # backup + rewrite all 4 clients

CLIENT_ENV.json is the single source of truth. JSON clients (workbuddy,
marvis) get their ai-memory-gate env replaced. YAML clients (harness,
lobsterai) get the env block under `id: ai-memory-gate` rewritten with
consistent single-quoted single-line values. Backups go to
review_tmp/phase5_backup_configs_20261223 (override: MG_BACKUP_DIR).
"""
import argparse
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CANON = os.path.join(ROOT, "CLIENT_ENV.json")
BACKUP_DIR = (os.environ.get("MG_BACKUP_DIR")
              or os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "phase5_backup_configs_20261223"))


def canon():
    d = json.load(open(CANON, encoding="utf-8"))
    env = {k: os.path.expandvars(str(v)) for k, v in d["env"].items()}
    clients = {k: {"kind": v["kind"], "path": os.path.expandvars(v["path"])}
               for k, v in d["clients"].items()}
    return env, clients


def check_required_ok():
    missing = [k for k in ("MEMORY_GATE_DATA_DIR", "MEMORY_GATE_POLICY",
                           "MEMORY_GATE_KEY_PATH", "MEMORY_GATE_EMBED_CMD")
               if k not in json.load(open(CANON, encoding="utf-8")).get("env", {})]
    return missing


def _read_text(path):
    return open(path, encoding="utf-8-sig").read()


def _yaml_env(s):
    i = s.find("ai-memory-gate")
    j = s.find("env:", i) if i >= 0 else -1
    if i < 0 or j < 0:
        return {}
    lines = s[j:].splitlines()
    env_indent = len(lines[0]) - len(lines[0].lstrip())
    out = {}
    k = 1
    while k < len(lines):
        ln = lines[k]
        if not ln.strip():
            k += 1
            continue
        ind = len(ln) - len(ln.lstrip())
        if ind <= env_indent:
            break
        m = re.match(r"\s+([A-Za-z0-9_]+):\s*(.*)$", ln)
        if m:
            key, rest = m.group(1), m.group(2).strip()
            if rest.startswith("'") and not (len(rest) >= 2 and rest.endswith("'")):
                parts = [rest[1:]]
                k += 1
                while k < len(lines):
                    nxt = lines[k]
                    parts.append(nxt.strip())
                    if nxt.rstrip().endswith("'"):
                        parts[-1] = parts[-1][:-1]
                        break
                    k += 1
                out[key] = " ".join(parts).replace("''", "'")
                k += 1
                continue
            if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in "'\"":
                rest = rest[1:-1]
            out[key] = rest
        k += 1
    return out


def parse_client_env(name, path, kind):
    s = _read_text(path)
    if kind == "json":
        d = json.loads(s)
        return dict(d["mcpServers"]["ai-memory-gate"].get("env", {}))
    return _yaml_env(s)


def norm_value(key, value):
    """Normalise for comparison only (never written back): quoting, slashes, numbers."""
    v = str(value).strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    if ("CMD" in key) or ("DIR" in key) or ("PATH" in key) or ("KEYRING" in key):
        v = v.replace("/", "\\").lower()
    try:
        return "num:%g" % float(v)
    except Exception:
        return v.strip()


def diff_against_canonical(envs, env):
    """Return (per-client missing, per-client diff, global mismatched keys)."""
    missing, diffs, mism = {}, {}, {}
    for name, e in envs.items():
        missing[name] = [k for k in env if k not in e]
        diffs[name] = [k for k in env if k in e and norm_value(k, e[k]) != norm_value(k, env[k])]
        for k in diffs[name]:
            mism.setdefault(k, {})[name] = e.get(k)
    return missing, diffs, mism


def backup(path, name=None):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    dst = os.path.join(BACKUP_DIR, ("%s_%s" % (name, os.path.basename(path)))
                       if name else os.path.basename(path))
    if os.path.isfile(path) and not os.path.exists(dst):
        shutil.copy2(path, dst)
    return dst


LAUNCHER = os.path.join(HERE, "mg_mcp_launcher.py")


def launcher_entry():
    """The one stable client entry (Phase6 P1): python + mg_mcp_launcher.py."""
    return {"command": sys.executable or "python",
            "args": [LAUNCHER],
            "env": {}}


def parse_client_entry(name, path, kind):
    """Return {'command','args','env'} from a client's ai-memory-gate entry."""
    if kind == "json":
        d = json.loads(_read_text(path))
        e = d["mcpServers"]["ai-memory-gate"]
        return {"command": e.get("command"), "args": list(e.get("args") or []),
                "env": dict(e.get("env") or {})}
    s = _read_text(path)
    lines = s.splitlines()
    try:
        idx = next(i for i, l in enumerate(lines) if "id: ai-memory-gate" in l)
    except StopIteration:
        raise RuntimeError("no ai-memory-gate block in " + path)
    end = len(lines)
    for k in range(idx + 1, len(lines)):
        if lines[k].startswith("- "):
            end = k
            break
    block = lines[idx:end]
    command, args = None, []
    for k, l in enumerate(block):
        m = re.match(r"\s*command:\s*(.+)$", l)
        if m and command is None:
            command = m.group(1).strip().strip("'\"")
        if re.match(r"\s*args:\s*$", l):
            t = k + 1
            while t < len(block) and block[t].strip().startswith("- "):
                args.append(block[t].strip()[2:].strip().strip("'\""))
                t += 1
            break
    return {"command": command, "args": args, "env": _yaml_env("\n".join(block))}


def is_launcher_entry(entry):
    return any(str(a).replace("\\", "/").lower().endswith("/mg_mcp_launcher.py")
               for a in (entry.get("args") or []))


def render_json_client(path, env=None):
    raw = open(path, "rb").read()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    d = json.loads(raw.decode("utf-8-sig"))
    # Merge instead of replace: preserve client-specific fields such as
    # description / timeout / _meta (e.g. MiniMax Code's timeout: 180000).
    old = d["mcpServers"].get("ai-memory-gate")
    entry = dict(old) if isinstance(old, dict) else {}
    entry.update(launcher_entry())
    d["mcpServers"]["ai-memory-gate"] = entry
    text = json.dumps(d, ensure_ascii=False, indent=2) + "\n"
    with open(path, "w", encoding="utf-8-sig" if has_bom else "utf-8", newline="\n") as f:
        f.write(text)


def render_yaml_client(path, env=None):
    """Rewrite command/args/env of the ai-memory-gate item to the launcher entry."""
    s = open(path, encoding="utf-8").read()
    lines = s.splitlines(keepends=True)
    try:
        idx = next(i for i, l in enumerate(lines) if "id: ai-memory-gate" in l)
    except StopIteration:
        raise RuntimeError("no ai-memory-gate block in " + path)
    end = len(lines)
    for k in range(idx + 1, len(lines)):
        if lines[k].startswith("- "):
            end = k
            break
    block = lines[idx:end]
    ent = launcher_entry()

    ci = None
    for i, l in enumerate(block):
        if l.strip().startswith("command:"):
            ci = i
            break
    if ci is None:
        raise RuntimeError("no command: line in " + path)
    ind = len(block[ci]) - len(block[ci].lstrip())
    block[ci] = " " * ind + "command: '" + str(ent["command"]).replace("'", "''") + "'\n"

    ai = None
    for i, l in enumerate(block):
        if l.strip() == "args:":
            ai = i
            break
    if ai is None:
        raise RuntimeError("no args: line in " + path)
    ind_a = len(block[ai]) - len(block[ai].lstrip())
    j = ai + 1
    while j < len(block):
        ln = block[j]
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= ind_a:
            break
        j += 1
    arglines = [" " * (ind_a + 2) + "- '" + str(a).replace("'", "''") + "'\n"
                for a in ent["args"]]
    block[ai:j] = [" " * ind_a + "args:\n"] + arglines

    ei = None
    for i, l in enumerate(block):
        if l.strip().startswith("env:"):
            ei = i
            break
    if ei is None:
        raise RuntimeError("no env: block in " + path)
    ind_e = len(block[ei]) - len(block[ei].lstrip())
    j = ei + 1
    while j < len(block):
        ln = block[j]
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= ind_e:
            break
        j += 1
    block[ei:j] = [" " * ind_e + "env: {}\n"]
    lines[idx:end] = block
    open(path, "w", encoding="utf-8", newline="").write("".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--render", action="store_true")
    ap.add_argument("--only", default="")
    ns = ap.parse_args()
    env, clients = canon()
    bad = check_required_ok()
    if bad:
        print("CANON_MISSING", bad); return 2
    if ns.only:
        clients = {k: v for k, v in clients.items() if k == ns.only}
    if not ns.render:
        entries = {}
        for name, c in clients.items():
            if not os.path.isfile(c["path"]):
                print("MISSING_CONFIG", name, c["path"]); return 2
            entries[name] = parse_client_entry(name, c["path"], c["kind"])
        if all(is_launcher_entry(e) for e in entries.values()):
            ok = os.path.isfile(LAUNCHER)
            if ok:
                print("CONFIG_MATCH (launcher entry, %d/%d clients)" % (len(clients), len(clients)))
                return 0
            print("CONFIG_DRIFT launcher file missing:", LAUNCHER); return 1
        # legacy env-canonical check (for migration / non-launcher states)
        envs = {n: (e.get("env") or {}) for n, e in entries.items()}
        missing, diffs, mism = diff_against_canonical(envs, env)
        any_bad = False
        for name in clients:
            if missing[name] or diffs[name]:
                any_bad = True
                print("DRIFT %-10s missing=%s diff=%s" % (name, missing[name], diffs[name]))
        if any_bad:
            print("CONFIG_DRIFT — run: python scripts/mg_config_render.py --render")
            return 1
        print("CONFIG_MATCH (%d/%d clients, %d canonical keys)" % (len(clients), len(clients), len(env)))
        return 0
    for name, c in clients.items():
        if not os.path.isfile(c["path"]):
            print("MISSING_CONFIG", name, c["path"]); continue
        backup(c["path"], name)
        if c["kind"] == "json":
            render_json_client(c["path"], env)
        else:
            render_yaml_client(c["path"], env)
        print("RENDERED", name, c["path"])
    # verify: all clients now point to the stable launcher entry
    entries = {n: parse_client_entry(n, c["path"], c["kind"]) for n, c in clients.items()}
    bad = (not all(is_launcher_entry(e) for e in entries.values())) or (not os.path.isfile(LAUNCHER))
    print("CONFIG_RENDER_%s (launcher entry, %d clients)" % ("FAILED" if bad else "OK", len(clients)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
