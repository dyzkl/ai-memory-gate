#!/usr/bin/env python3
"""memory-gate one-command doctor (Phase5g, 2026-12-23).

One pass checks:
  1. env      : 4 client env blocks vs CLIENT_ENV.json (normalised values)
  2. Ollama   : /api/tags has required models; /api/ps shows loaded + expires_at
  3. ports    : Ollama port reachable (optional 8080 info)
  4. permissions: data dir writable, db/policy/keys readable, .pub status

Exit 0 when no FAIL (WARN allowed): DOCTOR_OK (fail=0 warn=N) / DOCTOR_FAIL.
Run: python scripts/mg_doctor.py   (or: python scripts/mg.py doctor)
"""
import json
import os
import socket
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.basename(HERE) == "mgops":
    HERE = os.path.dirname(HERE)
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_config_render as CR


_BUILD_FILES = ("memory_gate_server.py", "mg_search.py", "mg_write_gate.py",
                "mg_admin.py", "mg_receipts.py", "mg_llm_assist.py", "mg_checkpoint.py",
                "retrieval_sidecar.py", "ed25519_mini.py")


def _build_id_dir(d):
    import hashlib as _hl
    h = _hl.sha256()
    for n in _BUILD_FILES:
        try:
            with open(os.path.join(d, n), "rb") as f:
                h.update(n.encode("utf-8"))
                h.update(f.read().replace(b"\r\n", b"\n"))
        except Exception:
            pass
    return h.hexdigest()[:12]


def _http_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _tcp(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _auto_fix():
    """Phase1 W4: best-effort automatic repair before the read-only checks."""
    import subprocess as _sp
    fixes = []

    def _call(script, *args):
        try:
            r = _sp.run([sys.executable, os.path.join(HERE, script)] + list(args),
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=180)
            return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
        except Exception as e:
            return 1, "", str(e)[:120]

    # 1) config drift -> render canonical launcher entries
    rc, out, _ = _call("mg_config_render.py")
    if rc != 0:
        rc2, out2, _ = _call("mg_config_render.py", "--render")
        fixes.append("config render: " + (out2.splitlines()[-1] if out2 else "rc=%s" % rc2))

    # 2) skill/runtime build mismatch -> maintain
    try:
        import mg_mcp_launcher as _L
        info = _L.route_info()
        mode = info.get("mode")
    except Exception:
        mode = "local"
    _sb = _build_id_dir(HERE)
    _rrd = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "runtime", "scripts")
    if os.path.isdir(_rrd) and _build_id_dir(_rrd) != _sb:
        rc, out, _ = _call("mg.py", "maintain", "--note", "doctor --fix: sync skill/runtime build")
        fixes.append("maintain: " + (out.splitlines()[-1] if out else "rc=%s" % rc))

    # 3) Ollama / llm guard
    try:
        import mg_plugins as _PLG
        _guard = _PLG.entry("llm-guard") if _PLG.is_enabled("llm-guard") else None
    except Exception:
        _guard = None
    if _guard:
        rc, out, _ = _call(_guard, "once")
        if "up=True" in out:
            fixes.append("ollama ensure: " + out)
        rc, out, _ = _call(_guard, "start")
        if "STARTED" in out:
            fixes.append("llm_guard: " + out)

    # 4) gateway: start if down, restart if build mismatch
    if mode == "gateway":
        rc, out, _ = _call("mg_gateway.py", "status")
        need_start = '"running": true' not in out
        mismatch = _sb not in out
        if need_start or mismatch:
            if not need_start:
                _call("mg_gateway.py", "stop")
            rc2, out2, _ = _call("mg_gateway.py", "start")
            fixes.append("gateway restart: " + (out2 or "rc=%s" % rc2))

    print("[doctor --fix] " + ("; ".join(fixes) if fixes else "nothing to fix"))


def main():
    fix = "--fix" in sys.argv[1:]
    if fix:
        sys.argv.remove("--fix")
        _auto_fix()
    fails = 0
    warns = 0

    def fail(msg):
        nonlocal fails
        fails += 1
        print("  FAIL " + msg)

    def warn(msg):
        nonlocal warns
        warns += 1
        print("  WARN " + msg)

    print("=== memory-gate doctor ===")
    env, clients = CR.canon()
    gen_model = "qwen3-8b-16k"
    try:
        gen_model = json.load(open(CR.CANON, encoding="utf-8")).get("generation_model") or gen_model
    except Exception:
        pass

    print("[1/4] env / launcher access")
    entries = {}
    for name, c in clients.items():
        if not os.path.isfile(c["path"]):
            fail("config missing %s: %s" % (name, c["path"]))
            continue
        try:
            entries[name] = CR.parse_client_entry(name, c["path"], c["kind"])
        except Exception as exc:
            fail("parse %s: %s" % (name, str(exc)[:120]))
    if entries:
        if all(CR.is_launcher_entry(e) for e in entries.values()):
            print("  launcher OK: %d clients -> %s" % (len(entries), CR.LAUNCHER))
            _sb = _build_id_dir(HERE)
            _rrd = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "runtime", "scripts")
            _rb = _build_id_dir(_rrd) if os.path.isdir(_rrd) else ""
            print("  build_id skill=%s runtime=%s" % (_sb, _rb or "(missing)"))
            if _rb and _rb != _sb:
                fail("build_id skill/runtime mismatch: %s != %s" % (_sb, _rb))
            try:
                import mg_mcp_launcher as _L
                info = _L.route_info()
                print("  access mode=%s source=%s" % (info.get("mode"), info.get("source")))
                if info.get("mode") == "local" and not os.path.isfile(info["cmd"][1]):
                    fail("launcher local server missing: " + info["cmd"][1])
                if info.get("mode") == "ssh":
                    print("  access ssh host=%s remote_cmd=%s" % (
                        info["cmd"][-2] if len(info["cmd"]) >= 2 else "?",
                        info["cmd"][-1]))
                if info.get("mode") == "gateway":
                    gw = info.get("gateway") or {}
                    print("  access gateway host=%s port=%s autostart=%s" % (
                        gw.get("host"), gw.get("port"), gw.get("autostart")))
                    if info.get("http_transport"):
                        # R6-A: 8766 stateless HTTP daemon is the live transport;
                        # the legacy 8765 TCP gateway is retired and down is normal.
                        print("  http_transport=true port=%s (legacy 8765 probe skipped)" %
                              info.get("http_port"))
                    else:
                        try:
                            import socket as _sk
                            _s = _sk.create_connection((str(gw.get("host") or "127.0.0.1"),
                                                       int(gw.get("port") or 8765)), timeout=1)
                            _s.close()
                            print("  gateway reachable")
                        except Exception:
                            print("  WARN gateway not running yet (autostart on first client connect)")
            except Exception as exc:
                fail("launcher route: " + str(exc)[:120])
        else:
            envs = {n: (e.get("env") or {}) for n, e in entries.items()}
            missing, diffs, _mism = CR.diff_against_canonical(envs, env)
            clean = True
            for n in envs:
                if missing[n] or diffs[n]:
                    clean = False
                    fail("env %s missing=%s diff=%s" % (n, missing[n], diffs[n]))
            if clean:
                print("  env OK: %d clients, %d canonical keys" % (len(envs), len(env)))

    print("[2/4] Ollama models + keep_alive")
    url = (env.get("MG_OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
    u = urllib.parse.urlparse(url)
    host, port = (u.hostname or "127.0.0.1"), (u.port or 11434)
    if not _tcp(host, port):
        fail("Ollama port %s:%d not reachable" % (host, port))
    else:
        print("  Ollama reachable at %s" % url)
        try:
            tags = _http_json(url + "/api/tags")
            names = [m.get("name", "") for m in (tags.get("models") or [])]
            need = [env.get("MG_EMBED_MODEL", "bge-m3"), gen_model]
            for m in need:
                if any(n == m or n.startswith(m + ":") for n in names):
                    print("  tag OK: %s" % m)
                else:
                    fail("model tag missing: %s" % m)
        except Exception as exc:
            fail("GET /api/tags: %s" % str(exc)[:120])
        try:
            ps = _http_json(url + "/api/ps")
            loaded = ps.get("models") or []
            lnames = []
            for m in loaded:
                nm = m.get("name", "")
                lnames.append(nm)
                print("  loaded: %-28s expires_at=%s" % (nm, m.get("expires_at", "?")))
            for m in need:
                if not any(n == m or n.startswith(m + ":") for n in lnames):
                    warn("model not loaded (will cold-load on first use): %s" % m)
        except Exception as exc:
            warn("GET /api/ps: %s" % str(exc)[:120])

    print("[3/4] ports")
    if _tcp(host, port):
        print("  OK   %s:%d (Ollama)" % (host, port))
    else:
        fail("port %s:%d closed" % (host, port))
    for p in (8080,):
        print("  info %s:%d %s (optional kollab web-ui)" % (host, p, "open" if _tcp(host, p, 0.5) else "closed"))

    print("[4/4] permissions")
    dd = env.get("MEMORY_GATE_DATA_DIR", "")

    def chk(path, label, want_write=False):
        if not path or not os.path.exists(path):
            fail("%s missing: %s" % (label, path))
            return
        if not os.access(path, os.R_OK):
            fail("%s not readable: %s" % (label, path))
            return
        if want_write and not os.access(path, os.W_OK):
            fail("%s not writable: %s" % (label, path))
            return
        print("  OK   %s: %s" % (label, path))

    chk(dd, "data dir", want_write=True)
    chk(os.path.join(dd, "memory.db"), "memory.db")
    chk(env.get("MEMORY_GATE_POLICY", ""), "policy")
    for k, lab in (("MEMORY_GATE_KEY_PATH", "signing key"),
                   ("MEMORY_GATE_APPROVAL_KEY_PATH", "approval key"),
                   ("MEMORY_GATE_KEYRING", "keyring")):
        chk(env.get(k, ""), lab)
    pub = env.get("MEMORY_GATE_KEY_PATH", "") + ".pub"
    if os.path.isfile(pub):
        chk(pub, "pub key file")
    else:
        warn("pub key file missing (lazy-created on initialize): " + pub)
    srv_py = os.path.join(HERE, "memory_gate_server.py")
    if os.path.isfile(srv_py):
        print("  OK   server script: %s" % srv_py)
    else:
        fail("server script missing: " + srv_py)

    print("DOCTOR_%s (fail=%d warn=%d)" % ("OK" if fails == 0 else "FAIL", fails, warns))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
