#!/usr/bin/env python3
"""Kollab Hub control-plane adapter for memory-gate (建议 D, 稳妥档).

    python scripts/mg_hub.py enrol --identity reviewer@dyz-... --agent remote-DYZ
    python scripts/mg_hub.py token [--session s --tool t]
    python scripts/mg_hub.py status
    python scripts/mg_hub.py verify
    python scripts/mg_hub.py switch-back

Control plane (Kollab Hub): device discovery, `agent@device` identity,
short-lived HMAC identity token (mg_identity.py, 建议 C), authorization mapping.
Data plane (unchanged): Host A gateway daemon (single writer).

Why this design:
  - No fixed IP / ssh private key on the second machine to reach the truth DB;
    identity is bound to the Kollab hub identity, not to an ssh channel.
  - Fail-closed: if hub enrolment or token is missing/invalid, launcher refuses
    to forward; NEVER falls back to a local old memory-gate DB.
  - All clients on the enrolled machine use the same launcher; no per-client
    MCP config change once access=mode=gateway + hub_control=kollab.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(os.path.dirname(HERE))
SCRIPTS = os.path.join(SKILL_ROOT, "scripts")
IDENTITY_DIR = os.path.join(SKILL_ROOT, "plugins", "kollab-identity")
IDENTITY_SCRIPT = os.path.join(IDENTITY_DIR, "mg_identity.py")
for _p in (SCRIPTS, IDENTITY_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
ENROL = os.path.join(DATA, "hub_enrol.json")
TOKEN_FILE = os.path.join(DATA, "hub_token.json")
ACCESS = os.path.join(DATA, "access.json")


def _run(script, *args):
    p = script if os.path.isabs(script) else os.path.join(HERE, script)
    r = subprocess.run([sys.executable, p] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def _read(path, default=None):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return default if default is not None else {}


def _write(path, d, secret=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(path + ".tmp", path)
    if secret:
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass


def _hub_reachable():
    """Kollab hub network/presence check (local presence files or relay config)."""
    k = os.path.join(HOME, ".kollab")
    nd = os.path.join(k, "network")
    sd = os.path.join(k, "hub-sockets")
    en = os.path.join(k, "engine-network.json")
    try:
        nets = (_read(en) or {}).get("networks") or {}
    except Exception:
        nets = {}
    return {"network_dir_present": os.path.isdir(nd),
            "network_files": len(os.listdir(nd)) if os.path.isdir(nd) else 0,
            "sockets_present": os.path.isdir(sd) and bool(os.listdir(sd)),
            "configured_networks": len(nets)}


def enrol(identity=None, agent=None):
    e = _read(ENROL) or {}
    identity = identity or e.get("identity")
    agent = agent or e.get("agent")
    if not identity:
        print("E_ENROL need --identity <agent@device>")
        return 2
    agent = agent or identity.split("@", 1)[0]
    # 1) register trusted identity via 建议 C
    rc, out, err = _run(IDENTITY_SCRIPT, "init", "--identity", identity, "--agent", agent)
    print("  " + (out or err[:200]))
    # 2) write enrolment record
    rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "identity": identity, "agent": agent,
           "control_plane": "kollab-hub", "data_plane": "gateway",
           "fail_closed": True, "hub_state": _hub_reachable()}
    _write(ENROL, rec)
    # 3) set machine access to gateway + kollab hub control
    a = _read(ACCESS) or {}
    a["mode"] = "gateway"
    a["hub_control"] = "kollab"
    a["hub"] = {"enrol_file": ENROL, "fail_closed": True}
    _write(ACCESS, a)
    # 4) issue initial token
    rc, out, err = _run(IDENTITY_SCRIPT, "issue", "--identity", identity)
    if rc == 0 and out:
        _write(TOKEN_FILE, {"token": out.strip(),
                            "ts": int(time.time()), "identity": identity}, secret=True)
    print("HUB_ENROL_OK identity=%s agent=%s (data_plane=gateway, fail_closed=true)" % (identity, agent))
    print("  next: mg config_render --render (point clients at launcher), then mg hub verify")
    return 0


def token(session="", tool=""):
    e = _read(ENROL)
    if not e.get("identity"):
        print("E_HUB_NOT_ENROLLED run `mg hub enrol` first")
        return 1
    rc, out, err = _run(IDENTITY_SCRIPT, "issue", "--identity", e["identity"],
                        *([x for x in ("--session", session, "--tool", tool) if x]))
    if rc != 0:
        print("HUB_TOKEN_FAILED", out or err[:200]); return 1
    t = out.strip()
    _write(TOKEN_FILE, {"token": t, "ts": int(time.time()), "identity": e["identity"]}, secret=True)
    print("HUB_TOKEN_OK identity=%s session=%s tool=%s" % (e["identity"], session or "-", tool or "-"))
    return 0


def status():
    e = _read(ENROL)
    a = _read(ACCESS)
    tf = _read(TOKEN_FILE)
    tok_ok = False
    reason = ""
    if tf.get("token"):
        sys.path.insert(0, HERE)
        import mg_identity as I
        r = I.verify_token(tf["token"])
        tok_ok, reason = bool(r.get("ok")), r.get("reason", "")
    print(json.dumps({"enrolled": bool(e.get("identity")), "identity": e.get("identity"),
                      "agent": e.get("agent"), "access_mode": a.get("mode"),
                      "hub_control": a.get("hub_control"),
                      "token_valid": tok_ok, "token_reason": reason,
                      "hub_state": _hub_reachable(), "fail_closed": True}, ensure_ascii=False, indent=1))
    return 0 if (e.get("identity") and tok_ok) else 1


def verify():
    """End-to-end: call memory.search with the hub identity token, assert authenticated=true."""
    e = _read(ENROL)
    tf = _read(TOKEN_FILE)
    if not e.get("identity") or not tf.get("token"):
        print("HUB_VERIFY_FAILED not enrolled or no token")
        return 1
    sys.path.insert(0, HERE)
    import mg_identity as I
    r = I.verify_token(tf["token"])
    if not r.get("ok"):
        print("HUB_VERIFY_FAILED token:", r.get("reason"))
        return 1
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "memory.search", "arguments": {
               "query": "治理", "limit": 1, "session": "hub-verify", "agent": "workbuddy",
               "identity_token": tf["token"]}}}
    q = subprocess.run([sys.executable, os.path.join(SCRIPTS, "mg_mcp_launcher.py")],
                       input=json.dumps(req) + "\n", capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=180)
    try:
        resp = json.loads(q.stdout.strip().splitlines()[-1])
        d = json.loads(resp["result"]["content"][0]["text"])
        b = d.get("agent_binding") or {}
        caller = d.get("caller") or {}
        ok = b.get("authenticated") and caller.get("authenticated") and b.get("source") == "kollab-hub"
        print("HUB_VERIFY_%s identity=%s bound=%s source=%s" % (
            "OK" if ok else "FAILED", b.get("identity"), b.get("bound"), b.get("source")))
        return 0 if ok else 1
    except Exception as ex:
        print("HUB_VERIFY_FAILED", str(ex)[:160], q.stderr[:200])
        return 1


def switch_back():
    a = _read(ACCESS) or {}
    a.pop("hub_control", None)
    a.pop("hub", None)
    _write(ACCESS, a)
    print("HUB_SWITCH_BACK_OK hub_control removed; access mode=%s" % a.get("mode"))
    return 0


def ready():
    """Phase C Go/No-Go probe for Kollab Hub 443 control plane. Never fakes online."""
    e = _read(ENROL)
    a = _read(ACCESS)
    hs = _hub_reachable()
    # Only an actually joined network counts as Hub 443 online; local socket
    # cache files are not proof of a live relay connection.
    hub_online = hs["configured_networks"] > 0
    checks = {
        "hub_443_online": hub_online,
        "hub_enrolled": bool(e.get("identity")),
        "access_http_transport": bool(a.get("http_transport")),
        "hub_control_enabled": a.get("hub_control") == "kollab",
        "fail_closed": True,
    }
    go = all((checks["hub_443_online"], checks["hub_enrolled"],
              checks["access_http_transport"], checks["hub_control_enabled"]))
    print(json.dumps({"GATE_C": "GO" if go else "NO_GO", "checks": checks,
                      "hub_state": hs,
                      "note": ("External Kollab Hub 443 must be joined on both machines first; "
                               "then run `mg hub enrol` + `mg hub verify`.") if not go else
                              "Ready for Phase C activation and gateway retirement evaluation."},
                     ensure_ascii=False, indent=1))
    return 0 if go else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enrol")
    e.add_argument("--identity", default=None)
    e.add_argument("--agent", default=None)
    t = sub.add_parser("token")
    t.add_argument("--session", default="")
    t.add_argument("--tool", default="")
    sub.add_parser("status")
    sub.add_parser("verify")
    sub.add_parser("switch-back")
    sub.add_parser("ready")
    ns = ap.parse_args()
    return {"enrol": lambda: enrol(ns.identity, ns.agent),
            "token": lambda: token(ns.session, ns.tool),
            "status": status, "verify": verify, "switch-back": switch_back,
            "ready": ready}[ns.cmd]()


if __name__ == "__main__":
    sys.exit(main())
