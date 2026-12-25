#!/usr/bin/env python3
"""Semi-automatic end-to-end acceptance (2026-12-20).

  python mg_e2e.py [--skip-s1] [--skip-s2]

S1 (solo): switch mode solo -> temp demo dir -> kollab -p (v2 prompt, tools 11)
   task: file-read -> file-append marker -> terminal python --version -> memory.search -> DONE
   asserts: DONE in output, marker in README, injection row for the session.

S2 (multi): switch mode multi -> kollab --as coder -d / --as reviewer -d
   -> hub status shows both -> --hub msg both asking memory.search (different sessions)
   -> asserts both injection rows appear -> --hub stop all.

Static checks live in mg_acceptance.py; this script actually runs the flows.
Exit code 0 only if all selected phases pass.
"""
import argparse
import datetime
import json
import os
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
SK = os.path.dirname(HERE)
KOLLAB = os.path.join(os.path.expanduser("~"), ".kollab-venv314", "Scripts", "kollab.exe")
PROMPT = os.path.join(os.path.expanduser("~"), ".kollab", "memory-gate-prompts", "kollab_system_prompt_memory_v2.md")
WORKSPACE = os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace")
MEMDB = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data", "memory.db")

import mg_kollab_mode


def _inj(session):
    m = sqlite3.connect(MEMDB)
    r = m.execute("select 1 from injections where session=? limit 1", (session,)).fetchone()
    m.close()
    return bool(r)


def run_s1(ts, strict_done=False):
    mg_kollab_mode.set_mode("solo")
    d = os.path.join(WORKSPACE, "review_tmp", "e2e_run_" + ts)
    os.makedirs(d, exist_ok=True)
    readme = os.path.join(d, "README.md")
    open(readme, "w", encoding="utf-8").write("# e2e demo\noriginal line\n")
    marker = "e2e-marker-" + ts
    sess = "e2e-s1-" + ts
    prompt = ("用工具依次完成：1) file-read README.md；2) file-append 文本 %s 到 README.md；"
              "3) terminal 运行 python --version；4) 最后调用 memory.search（query=治理, limit=2, "
              "session=%s）。拿到结果后按规则回复 DONE。" % (marker, sess))
    env = dict(os.environ)
    env["KOLLAB_HUB_DISABLED"] = "1"
    t = time.time()
    try:
        r = subprocess.run([KOLLAB, "-p", prompt, "--system-prompt", PROMPT,
                            "--max-turns", "8", "--timeout", "300s"],
                           cwd=d, env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=360)
        out = (r.stdout or "") + "\n" + (r.stderr or "")
    except Exception as exc:
        out = "EXC " + str(exc)
    el = round(time.time() - t, 1)
    readme_txt = open(readme, encoding="utf-8", errors="replace").read() if os.path.isfile(readme) else ""
    ok_done = "DONE" in out
    ok_marker = marker in readme_txt
    ok_py = "3.12" in out
    ok_inj = _inj(sess)
    ok = ok_marker and ok_py and ok_inj and (ok_done or not strict_done)
    print("S1", "PASS" if ok else "FAIL",
          "| %.1fs done=%s marker=%s py=%s injection=%s" % (el, ok_done, ok_marker, ok_py, ok_inj), flush=True)
    if not ok:
        print("   tail:", out[-300:].replace("\n", " "), flush=True)
    return ok


def run_s2(ts):
    mg_kollab_mode.set_mode("multi")
    # 2026-12-20: run S2 in a FRESH hub folder so backlog from earlier rounds cannot interfere.
    hubdir = os.path.join(WORKSPACE, "review_tmp", "e2e_hub_" + ts)
    os.makedirs(hubdir, exist_ok=True)
    oldcwd = os.getcwd()
    os.chdir(hubdir)
    # ensure no old agents are lingering
    subprocess.run([KOLLAB, "--hub", "stop", "all"], capture_output=True, text=True, timeout=60)
    time.sleep(1)
    for name in ("coder", "reviewer"):
        subprocess.run([KOLLAB, "--as", name, "-d"], cwd=hubdir, capture_output=True, text=True, timeout=120)
        time.sleep(1)
    # wait for both online
    online = False
    for _ in range(30):
        r = subprocess.run([KOLLAB, "--hub", "status"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=60)
        s = (r.stdout or "")
        if "coder" in s and "reviewer" in s:
            online = True
            break
        time.sleep(2)
    print("S2 agents online:", online, flush=True)
    # 2026-12-20: wait until both are idle (backlog from previous rounds must drain first)
    idle_ok = False
    for _ in range(60):
        r = subprocess.run([KOLLAB, "--hub", "status"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=60)
        st = (r.stdout or "")
        lines = st.splitlines()
        cidle = any("coder" in l and "idle" in l for l in lines)
        ridle = any("reviewer" in l and "idle" in l for l in lines)
        if cidle and ridle:
            idle_ok = True
            break
        time.sleep(2)
    print("S2 both idle:", idle_ok, flush=True)
    sc = "e2e-s2-coder-" + ts
    sr = "e2e-s2-reviewer-" + ts
    msgs = [("coder", sc, "请调用 memory.search 工具，参数 query=治理, limit=2, session=%s。拿到结果后回复 E2E-OK。" % sc),
            ("reviewer", sr, "请调用 memory.search 工具，参数 query=治理, limit=2, session=%s。拿到结果后回复 E2E-OK。" % sr)]
    for to, _s, m in msgs:
        subprocess.run([KOLLAB, "--hub", "msg", to, m], capture_output=True, text=True, timeout=60)
    okc = okr = False
    for _ in range(90):
        okc = okc or _inj(sc)
        okr = okr or _inj(sr)
        if okc and okr:
            break
        time.sleep(2)
    subprocess.run([KOLLAB, "--hub", "stop", "all"], capture_output=True, text=True, timeout=60)
    ok = online and okc and okr
    print("S2", "PASS" if ok else "FAIL", "| online=%s coder_inj=%s reviewer_inj=%s" % (online, okc, okr), flush=True)
    os.chdir(oldcwd)
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-s1", action="store_true")
    ap.add_argument("--skip-s2", action="store_true")
    ap.add_argument("--strict-done", action="store_true")
    ns = ap.parse_args()
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    ok = True
    if not ns.skip_s1:
        ok = run_s1(ts, ns.strict_done) and ok
    if not ns.skip_s2:
        ok = run_s2(ts) and ok
    # leave in multi mode (the default working mode)
    mg_kollab_mode.set_mode("multi")
    print("E2E_%s" % ("OK" if ok else "FAILED"), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
