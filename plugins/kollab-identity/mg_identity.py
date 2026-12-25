#!/usr/bin/env python3
"""Kollab `agent@device` trusted identity bridge for memory-gate (建议 C).

    python scripts/mg_identity.py init [--identity reviewer@dyz-... --agent remote-DYZ]
    python scripts/mg_identity.py issue --identity reviewer@dyz-... [--session s --tool t]
    python scripts/mg_identity.py verify --token <token> [--session s --tool t]
    python scripts/mg_identity.py status

Design:
  - Shared secret ~/.ai-memory-gate/identity.key (32 random bytes hex, mode 0600).
  - Trust map ~/.ai-memory-gate/trusted_identities.json:
      {"version":1,"max_age_sec":300,"identities":{"<agent@device>":{"agent":"<policy agent>"}}}
  - Token = base64url(payload_json) + "." + base64url(HMAC_SHA256(secret, payload_json))
    payload = {"id","ts","nonce","session","tool"}
  - Server verifies token on tools/call; a *present but invalid* token FAILS CLOSED
    (E_AUTH_INVALID), never silently downgrades to self-asserted.
  - No token -> existing behavior unchanged (self-asserted / ssh bound agent).
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time

HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
KEY_FILE = os.path.join(DATA, "identity.key")
TRUST_FILE = os.path.join(DATA, "trusted_identities.json")
DEFAULT_MAX_AGE = 300


def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _ub64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _load_key(path=None):
    p = path or KEY_FILE
    if not os.path.isfile(p):
        return None
    return open(p, "r", encoding="ascii").read().strip().encode("ascii")


def _load_trust(path=None):
    p = path or TRUST_FILE
    if not os.path.isfile(p):
        return {}
    try:
        return json.load(open(p, encoding="utf-8"))
    except Exception:
        return {}


def _sign(payload_bytes, key):
    return _b64u(hmac.new(key, payload_bytes, hashlib.sha256).digest())


def issue(identity, key=None, session="", tool="", max_age_sec=None, out=None):
    k = _load_key(key)
    if not k:
        raise RuntimeError("identity.key missing; run `mg identity init` first")
    payload = {"id": identity, "ts": int(time.time()),
               "nonce": secrets.token_hex(8), "session": session or "", "tool": tool or ""}
    pb = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _b64u(pb) + "." + _sign(pb, k)


def verify_token(token, session="", tool="", trust=None, key=None, now=None):
    """Return {'ok':True,'identity':...,'agent':...,'source':'kollab-hub'}
    or {'ok':False,'reason':...}. Never raises."""
    try:
        k = _load_key(key)
        if not k:
            return {"ok": False, "reason": "no_trust_key"}
        tr = _load_trust(trust)
        ids = tr.get("identities") or {}
        if not ids:
            return {"ok": False, "reason": "no_trusted_identities"}
        if isinstance(token, (list, tuple)):
            token = token[0] if token else ""
        if not isinstance(token, str) or "." not in token:
            return {"ok": False, "reason": "malformed_token"}
        data_b64, sig_b64 = token.rsplit(".", 1)
        pb = _ub64u(data_b64)
        want = _sign(pb, k)
        if not hmac.compare_digest(want, sig_b64):
            return {"ok": False, "reason": "bad_signature"}
        p = json.loads(pb.decode("utf-8"))
        ident = str(p.get("id") or "")
        if ident not in ids:
            return {"ok": False, "reason": "untrusted_identity"}
        age = int(now or time.time()) - int(p.get("ts") or 0)
        max_age = int(tr.get("max_age_sec") or DEFAULT_MAX_AGE)
        if age < -30 or age > max_age:
            return {"ok": False, "reason": "expired_or_future"}
        if session and p.get("session") and str(p["session"]) != str(session):
            return {"ok": False, "reason": "session_mismatch"}
        if tool and p.get("tool") and str(p["tool"]) != str(tool):
            return {"ok": False, "reason": "tool_mismatch"}
        return {"ok": True, "identity": ident,
                "agent": str(ids[ident].get("agent") or ident.split("@", 1)[0]),
                "source": "kollab-hub"}
    except Exception as e:
        return {"ok": False, "reason": "verify_error:" + str(e)[:80]}


def _kollab_device():
    p = os.path.join(HOME, ".kollab", "device", "machine-id")
    if os.path.isfile(p):
        return open(p, encoding="utf-8", errors="replace").read().strip()
    try:
        c = json.load(open(os.path.join(HOME, ".kollab", "config.json"), encoding="utf-8"))
        return str(c.get("device") or c.get("device_id") or "").strip()
    except Exception:
        return ""


def init(identity=None, agent=None, device=None):
    os.makedirs(DATA, exist_ok=True)
    if not os.path.isfile(KEY_FILE):
        with open(KEY_FILE, "w", encoding="ascii") as f:
            f.write(secrets.token_hex(32))
        try:
            os.chmod(KEY_FILE, 0o600)
        except Exception:
            pass
        print("IDENTITY_KEY_CREATED " + KEY_FILE)
    dev = device or _kollab_device()
    ident = identity or ("default@" + dev if dev else None)
    if ident:
        tr = _load_trust()
        tr.setdefault("version", 1)
        tr.setdefault("max_age_sec", DEFAULT_MAX_AGE)
        tr.setdefault("identities", {})[ident] = {"agent": agent or ident.split("@", 1)[0]}
        with open(TRUST_FILE + ".tmp", "w", encoding="utf-8") as f:
            json.dump(tr, f, ensure_ascii=False, indent=1)
        os.replace(TRUST_FILE + ".tmp", TRUST_FILE)
        print("TRUSTED_IDENTITY %s -> agent=%s" % (ident, tr["identities"][ident]["agent"]))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--identity", default=None)
    i.add_argument("--agent", default=None)
    i.add_argument("--device", default=None)
    s = sub.add_parser("issue")
    s.add_argument("--identity", required=True)
    s.add_argument("--session", default="")
    s.add_argument("--tool", default="")
    s.add_argument("--key", default=None)
    v = sub.add_parser("verify")
    v.add_argument("--token", required=True)
    v.add_argument("--session", default="")
    v.add_argument("--tool", default="")
    v.add_argument("--trust", default=None)
    v.add_argument("--key", default=None)
    sub.add_parser("status")
    ns = ap.parse_args()
    if ns.cmd == "init":
        return init(ns.identity, ns.agent, ns.device)
    if ns.cmd == "issue":
        try:
            print(issue(ns.identity, key=ns.key, session=ns.session, tool=ns.tool))
            return 0
        except Exception as e:
            print("ISSUE_FAILED", str(e)[:160]); return 1
    if ns.cmd == "verify":
        r = verify_token(ns.token, ns.session, ns.tool, ns.trust, ns.key)
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r.get("ok") else 1
    if ns.cmd == "status":
        tr = _load_trust()
        print(json.dumps({"key_present": os.path.isfile(KEY_FILE),
                          "trust_file": TRUST_FILE,
                          "max_age_sec": tr.get("max_age_sec", DEFAULT_MAX_AGE),
                          "identities": tr.get("identities") or {}}, ensure_ascii=False, indent=1))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
