#!/usr/bin/env python3
"""LLM resource guard for memory-gate (Backlog #7, 2026-12-23).

The Ollama daemon had silently died twice (11434 unreachable), turning
semantic search into lexical fallback and making self-checks look OLD.
This watchdog:

  - probes http://127.0.0.1:11434/api/tags every interval (default 15s)
  - on failure starts `ollama serve` (detached, appends to llm_guard.log)
  - optionally warms bge-m3 via /api/embed (default: on) and qwen3 via a
    1-token /api/generate (default: off; enable with llm_guard.warm_qwen=true)
  - records state in ~/.ai-memory-gate/llm_guard.json

    python scripts/mg_llm_guard.py start|stop|status|once|watch
"""
import argparse
import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(os.path.dirname(HERE))
SCRIPTS = os.path.join(SKILL_ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
HOME = os.path.expanduser("~")
STATE = os.path.join(HOME, ".ai-memory-gate", "llm_guard.json")
LOG = os.path.join(HOME, ".ai-memory-gate", "llm_guard.log")
LLM_LOG = os.path.join(HOME, ".ai-memory-gate", "llm_guard.ollama.log")
URL = "http://127.0.0.1:11434"


def _conf():
    try:
        import mg_mcp_launcher as L
        return (L.load_access().get("llm_guard") or {})
    except Exception:
        return {}


def _log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("[%Y-%m-%d %H:%M:%S] ") + msg + "\n")
    except Exception:
        pass


def _port_ok(timeout=1.5):
    try:
        urllib.request.urlopen(URL + "/api/tags", timeout=timeout).read(64)
        return True
    except Exception:
        return False


def _ollama_exe():
    w = shutil.which("ollama")
    if w:
        return w
    p = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Ollama", "ollama.exe")
    return p if os.path.isfile(p) else None


def _flags():
    if os.name == "nt":
        return (getattr(subprocess, "CREATE_NO_WINDOW", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    return 0


def _start_ollama():
    exe = _ollama_exe()
    if not exe:
        return False
    try:
        os.makedirs(os.path.dirname(LLM_LOG), exist_ok=True)
        f = open(LLM_LOG, "ab")
        subprocess.Popen([exe, "serve"], stdin=subprocess.DEVNULL, stdout=f,
                         stderr=subprocess.STDOUT, creationflags=_flags())
    except Exception as e:
        _log("OLLAMA_START_ERROR " + str(e)[:200])
        return False
    for _ in range(60):
        if _port_ok(1.0):
            return True
        time.sleep(0.5)
    return False


def _http_post(path, payload, timeout=120):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(URL + path, data=data,
                                 headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=timeout).read()


def _warm(conf):
    out = {}
    if conf.get("warm_bge", True):
        try:
            _http_post("/api/embed", {"model": "bge-m3", "input": ["memory-gate warmup"]})
            out["bge"] = True
        except Exception:
            out["bge"] = False
    if conf.get("warm_qwen", False):
        try:
            _http_post("/api/generate", {"model": "qwen3-8b-16k", "prompt": "ping",
                                         "stream": False, "options": {"num_predict": 1}})
            out["qwen"] = True
        except Exception:
            out["qwen"] = False
    return out


def _read_state():
    try:
        return json.load(open(STATE, encoding="utf-8"))
    except Exception:
        return {}


def _write_state(**kw):
    try:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        st = _read_state()
        st.update(kw)
        with open(STATE + ".tmp", "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(STATE + ".tmp", STATE)
    except Exception:
        pass


def _pid_alive(pid):
    if not pid:
        return False
    try:
        if os.name == "nt":
            k = ctypes.windll.kernel32
            h = k.OpenProcess(0x1000, 0, int(pid))
            if not h:
                return False
            k.CloseHandle(h)
            return True
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def watch():
    conf = _conf()
    try:
        interval = max(2, int(conf.get("interval_sec") or 15))
    except Exception:
        interval = 15
    _write_state(pid=os.getpid(), ts=time.strftime("%Y-%m-%d %H:%M:%S"), up=None)
    _log("GUARD_START pid=%s interval=%s" % (os.getpid(), interval))
    warmed = False
    while True:
        up = _port_ok(1.5)
        restarted = False
        if not up:
            _log("OLLAMA_DOWN -> starting")
            ok = _start_ollama()
            _log("OLLAMA_START " + ("OK" if ok else "FAIL"))
            up = ok
            restarted = ok
        if up and (restarted or not warmed):
            warm = _warm(conf)
            _log("WARM " + json.dumps(warm))
            warmed = True
        _write_state(pid=os.getpid(), ts=time.strftime("%Y-%m-%d %H:%M:%S"),
                     up=bool(up), interval_sec=interval)
        time.sleep(interval)


def start():
    st = _read_state()
    if _pid_alive(st.get("pid")):
        print("LLM_GUARD_ALREADY_RUNNING pid=%s" % st.get("pid"))
        return 0
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "watch"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=_flags())
    for _ in range(100):
        st = _read_state()
        if st.get("pid") == p.pid:
            break
        time.sleep(0.1)
    print("LLM_GUARD_STARTED pid=%s" % p.pid)
    return 0


def stop():
    st = _read_state()
    pid = st.get("pid")
    if not _pid_alive(pid):
        print("LLM_GUARD_NOT_RUNNING")
        return 0
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            os.kill(int(pid), 15)
    except Exception as e:
        print("LLM_GUARD_STOP_ERROR", e)
        return 1
    try:
        os.remove(STATE)
    except Exception:
        pass
    print("LLM_GUARD_STOPPED pid=%s" % pid)
    return 0


def status():
    st = _read_state()
    alive = _pid_alive(st.get("pid"))
    up = _port_ok(2)
    print(json.dumps({"pid": st.get("pid"), "alive": alive, "ollama_up": up,
                      "state": st}, ensure_ascii=False))
    return 0 if alive and up else 1


def once():
    conf = _conf()
    up = _port_ok(2)
    if not up:
        _log("ONCE: OLLAMA_DOWN -> starting")
        up = _start_ollama()
    warm = _warm(conf) if up else {}
    print("LLM_GUARD_ONCE up=%s warm=%s" % (up, warm))
    return 0 if up else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["watch", "start", "stop", "status", "once"])
    ns = ap.parse_args()
    if ns.action == "watch":
        return watch()
    if ns.action == "start":
        return start()
    if ns.action == "stop":
        return stop()
    if ns.action == "status":
        return status()
    if ns.action == "once":
        return once()


if __name__ == "__main__":
    sys.exit(main())
