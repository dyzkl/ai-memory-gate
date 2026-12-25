#!/usr/bin/env python3
"""Verify every configured memory-gate client really gets the NEW server schema.

For each client in CLIENT_ENV.json (workbuddy / marvis / harness / lobsterai /
aipy) this reads the client's own config, spawns the exact command+args+env it
would spawn, runs an MCP handshake (initialize -> tools/list -> a plain
memory.search), and checks that memory.search's inputSchema exposes the Phase5
opt-in params: llm_expand, llm_synthesize, role.

    python scripts/mg_verify_clients.py            # all clients
    python scripts/mg_verify_clients.py --client aipy --no-search
Exit 0 = every checked client served the new schema (CLIENTS_NEW_OK).
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_config_render as CR

NEW_PARAMS = ("llm_expand", "llm_synthesize", "role")

try:
    _EXP_TOOLS = int(json.load(open(os.path.join(HERE, "..", "TOOLFACE_CONTRACT.json"),
                                    encoding="utf-8")).get("tool_count") or 0)
except Exception:
    _EXP_TOOLS = 12


def _yaml_entry(path):
    s = CR._read_text(path)
    lines = s.splitlines()
    try:
        i = next(k for k, l in enumerate(lines) if "id: ai-memory-gate" in l)
    except StopIteration:
        raise RuntimeError("no ai-memory-gate block")
    j = len(lines)
    for k in range(i + 1, len(lines)):
        if lines[k].startswith("- "):
            j = k
            break
    block = lines[i:j]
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
    env = CR._yaml_env("\n".join(block))
    return {"command": command, "args": args, "env": env}


def client_entry(name, c):
    if c["kind"] == "json":
        d = json.loads(CR._read_text(c["path"]))
        e = d["mcpServers"]["ai-memory-gate"]
        return {"command": e["command"], "args": list(e.get("args") or []),
                "env": dict(e.get("env") or {})}
    return _yaml_entry(c["path"])


def handshake(entry, agent, do_search=True):
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    if do_search:
        reqs.append({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "memory.search",
            "arguments": {"query": "治理", "limit": 2,
                          "session": "verify-clients-" + agent, "agent": agent}}})
    env = dict(os.environ)
    env.update({str(k): str(v) for k, v in (entry.get("env") or {}).items()})
    p = subprocess.Popen([entry["command"]] + list(entry.get("args") or []),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, encoding="utf-8",
                         errors="replace", env=env)
    try:
        out, err = p.communicate(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in reqs) + "\n", timeout=150)
    except subprocess.TimeoutExpired:
        p.kill()
        return {"error": "timeout"}
    res = {"returned": None, "rpc_error": None}
    for line in (out or "").splitlines():
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("id") == 1:
            res["server"] = (r.get("result") or {}).get("serverInfo")
            res["build_id"] = (res["server"] or {}).get("build_id")
        elif r.get("id") == 2:
            tools = (r.get("result") or {}).get("tools") or []
            res["tool_count"] = len(tools)
            res["tool_names_ok"] = ("memory.search" in [t.get("name") for t in tools])
            t = next((x for x in tools if x.get("name") == "memory.search"), None)
            props = ((t or {}).get("inputSchema") or {}).get("properties") or {}
            res["missing_new_params"] = [x for x in NEW_PARAMS if x not in props]
        elif r.get("id") == 3:
            c0 = ((r.get("result") or {}).get("content") or [{}])[0]
            try:
                d = json.loads(c0.get("text", "{}"))
                res["returned"] = d.get("returned")
                res["ids"] = [h.get("id") for h in (d.get("hits") or [])][:3]
                res["policy_denied"] = (d.get("policy_denied") or [])[:3]
                res["search_build_id"] = d.get("build_id")
            except Exception:
                res["rpc_error"] = str(c0)[:120]
    if p.returncode not in (0, None) and "error" not in res:
        res["error"] = "rc=%s %s" % (p.returncode, (err or "")[-160:])
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", default="")
    ap.add_argument("--no-search", action="store_true")
    ns = ap.parse_args()
    env, clients = CR.canon()
    names = [ns.client] if ns.client else list(clients)
    import hashlib as _hl
    _names = ("memory_gate_server.py", "mg_search.py", "mg_write_gate.py",
              "mg_admin.py", "mg_receipts.py", "mg_llm_assist.py", "mg_checkpoint.py",
              "retrieval_sidecar.py", "ed25519_mini.py", "mg_server_ext_tools.py")
    _h = _hl.sha256()
    for _n in _names:
        try:
            with open(os.path.join(HERE, _n), "rb") as _f:
                _h.update(_n.encode("utf-8"))
                _h.update(_f.read().replace(b"\r\n", b"\n"))
        except Exception:
            pass
    expected_build = _h.hexdigest()[:12]
    print("expected build_id (skill source):", expected_build)
    all_ok = True
    for name in names:
        c = clients.get(name)
        if not c:
            print("%-10s FAIL unknown client" % name); all_ok = False; continue
        if not os.path.isfile(c["path"]):
            print("%-10s FAIL config missing: %s" % (name, c["path"])); all_ok = False; continue
        try:
            entry = client_entry(name, c)
            r = handshake(entry, name, do_search=not ns.no_search)
        except Exception as exc:
            print("%-10s FAIL %s" % (name, str(exc)[:120])); all_ok = False; continue
        missing = r.get("missing_new_params")
        ok = (not r.get("error")) and r.get("tool_count") == _EXP_TOOLS and missing == [] \
             and not r.get("rpc_error") \
             and r.get("build_id") == expected_build
        if not ns.no_search:
            ok = ok and r.get("returned") is not None and r.get("search_build_id") == expected_build
        all_ok = all_ok and ok
        print("%-10s %s tools=%s missing_new=%s build=%s search_returned=%s (%s)" % (
            name, "NEW" if ok else "FAIL", r.get("tool_count"),
            missing, r.get("build_id"), r.get("returned"), entry.get("args")))
    # Phase B dual-track: verify MCP 2026-07-28 stateless HTTP endpoint too.
    http_ok = False
    try:
        import mg_http as _H
        rc = _H.probe()
        http_ok = (rc == 0)
    except Exception as e:
        print("HTTP_STATELESS_FAIL", str(e)[:120])
    print("HTTP_STATELESS_OK" if http_ok else "HTTP_STATELESS_FAIL")
    # CLIENTS_NEW_OK must stay the last line: mg_acceptance.py reads the last
    # line as the clients-dyn detail and writes metrics.client_verify from it.
    print("CLIENTS_NEW_OK" if all_ok else "CLIENTS_VERIFY_FAILED")
    return 0 if (all_ok and http_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
