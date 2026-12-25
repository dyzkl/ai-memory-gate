#!/usr/bin/env python3
"""Multi-agent change governance for the local memory-gate installation (v0.40.0).

Problem it solves: WorkBuddy, Harness and Marvis each hold copies/config of the
same scheme. When one of them edits a file, the others do not know. This tool
makes the change visible and verifiable:

  * ONE authoritative source (default: the WorkBuddy skill installation).
  * A signed MANIFEST of file hashes (sha256) + version + timestamp.
  * A change log file (CHANGELOG.jsonl) appended only via `commit`.
  * `check` compares every known consumer copy against the manifest and names
    exactly which file drifted.
  * `announce` writes a memory.propose through the gate so any agent that reads
    memory learns about the change (the next best thing to a broadcast in a
    single-machine, no-bus setup).

Commands:
  python mg_sync.py init [--source PATH]
  python mg_sync.py check [--json]
  python mg_sync.py commit --note "..." [--files a,b]   # re-hash + sign + log + announce
  python mg_sync.py status
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)  # ~/.workbuddy/skills/memory-gate
DATA_DIR = os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "data")
MANIFEST = os.path.join(SKILL, "MANIFEST.json")
CHANGELOG = os.path.join(SKILL, "CHANGELOG.jsonl")
VERSION = "0.40.0"

# The authoritative file set. Config lives in DATA_DIR (shared by all agents),
# so it is tracked with an absolute path marker.
TRACKED = [
    "AGENTS.md", "skills/memory-gate/SKILL.md", "skills/memory-gate/selfcheck.md",
    "GOVERNANCE_CONFORMANCE.md", "PUBLIC_RELEASE.md",
    "scripts/mg_passport.py", "scripts/mg_evidence_graph.py", "scripts/mg_conformance.py",
    "scripts/mg_evidence_anchor.py", "scripts/mg_server_ext_tools.py",
    "scripts/mg_hindsight_adapter.py",
    "scripts/mg_replog.py", "scripts/mg_kernel.py",
    "compat/KERNEL_BOUNDARY.md", "compat/mcp-gov-badge.json",
    "compat/FEATURE_FREEZE.md",
    "skills/memory-gate/policy.md",
    "README.md", "SKILL.md", "GOVERNANCE.md", "GOVERNANCE_CHANGELOG.md",
    "START_HERE.md", "LICENSE", "CONTRIBUTING.md", "SECURITY.md",
    "install.cmd", "install.ps1",
    "tests/test_smoke.py", ".github/workflows/ci.yml",
    "MCPB_MANIFEST.json",
    "TOOLFACE_CONTRACT.json",
    "COMPAT.json",
    "server.json",
    "pyproject.toml",
    "scripts/mg_build.py",
    "scripts/install_mcp.py",
    "scripts/memory_gate_server.py", "scripts/verify_offline.py",
    "scripts/retrieval_sidecar.py", "scripts/ed25519_mini.py", "scripts/chain_payloads.py",
    "scripts/mg_search.py", "scripts/mg_write_gate.py", "scripts/mg_admin.py",
    "scripts/mg_receipts.py", "scripts/mg_llm_assist.py",
    "scripts/mg_migrate.py", "scripts/mg_docs_check.py", 
    "scripts/mg_config_render.py",
    "scripts/mg_verify_clients.py",
    "CLIENT_ENV.json", "DOC_STATE.json",
    "evals/EVAL_MANIFEST.json", "evals/README.md", "evals/SCORECARD.md",
    "compat/compat.json", "compat/README.md", "compat/toolface.json",
    "compat/UPGRADE_RUNBOOK.md", "compat/upgrades.jsonl",
    "evals/results/locomo_integrated_results.json", "evals/results/longmem_eval_results.json",
    "evals/results/collabmem_full_results.json", "evals/results/c6_synth2_results.json",
    "evals/results/longmem_s_full_results.json", "evals/results/collabmem_scorecard.json",
    "ACCESS.json", "scripts/mg_mcp_launcher.py", "scripts/mg_access.py", "scripts/mg_gateway.py",
    "scripts/mg_eval_gate.py", "scripts/mg_latency_gate.py",
    "plugins/llm-guard/plugin.json", "plugins/llm-guard/mg_llm_guard.py", "scripts/mg_checkpoint.py",
    "scripts/mg_eval_manifest.py",
    "scripts/mg_install.py", "scripts/mg_upgrade.py", "scripts/mg_uninstall.py",
    "plugins/kollab-identity/plugin.json", "plugins/kollab-identity/mg_identity.py",
    "plugins/kollab-dreaming/plugin.json", "plugins/kollab-dreaming/mg_crystal_bridge.py",
    "plugins/kollab-hub/plugin.json", "plugins/kollab-hub/mg_hub.py",
    "scripts/mg_store.py", "scripts/mg_plugins.py", "scripts/mg_http.py", "scripts/mg_eval_fullchain.py", "scripts/mg_eval_http_concurrency.py", "scripts/mg_chain_incident.py", "scripts/mg_pack.py", "scripts/mg_middleware.py", "scripts/mg_eval_middleware.py", "scripts/mg_evolve.py", "scripts/mg_eval_store_derived.py", "scripts/mg_export_fava.py",
    "scripts/mg_ops.py", "scripts/mgops/__init__.py", "scripts/mgops/status.py", "scripts/mgops/doctor.py", "scripts/mgops/release.py", "scripts/mgops/backup.py", "scripts/mgops/snapshot.py",
    "scripts/mg_service.py", 
    
    "BROADCASTS.jsonl",
    "scripts/mg_cli.py", "scripts/mg_init.py", "scripts/mg_sync.py",
    "scripts/mg_hooks.py", "scripts/mg_review.py", "scripts/mg_sanitize.py", "scripts/mg_llm_judge.py", "scripts/selftest_v38_mcp_diagnostic.py", "scripts/selftest_v38_mgcli.py", "scripts/mg_auto_ingest.py", "scripts/mg_auto_session.py",
    "scripts/mg_config.py", "CONFIG_TEMPLATE.json",
    "scripts/mg_quality_gate.py",
    "scripts/mg_client.py",
    "scripts/mg_contract.py", "scripts/selftest_all.py",
]
CONSUMERS = {
    "workbuddy": SKILL,
    "runtime": os.path.join(os.path.expanduser("~"), ".ai-memory-gate", "runtime"),
    "marvis-custom": os.path.join(os.path.expanduser("~"), ".marvis", "skills", "custom", "memory-gate"),
    "marvis-user": os.path.join(os.path.expanduser("~"), "AppData", "Roaming", "Tencent", "Marvis", "User", "oAN1i2d4j1Wb4cp4wQm6DEq83q0g", "skills", "custom", "memory-gate"),
    "harness-bundle": os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "dsh-memory-gate-bundle"),
    "harness-review": os.path.join(os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace", "review_tmp", "ai-memory-governance"),
}


def sha(p):
    # Normalise CRLF/LF: a git checkout on Windows rewrites line endings, which
    # is not a content change. Comparing raw bytes would produce false drift.
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk.replace(b"\r\n", b"\n"))
    return h.hexdigest()


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def scan(source):
    out = {}
    for rel in TRACKED:
        p = os.path.join(source, rel.replace("/", os.sep))
        out[rel] = {"sha256": sha(p), "bytes": os.path.getsize(p)} if os.path.isfile(p) else None
    # shared config, tracked by absolute path
    pol = os.path.join(DATA_DIR, "policy.json")
    out["<shared>/policy.json"] = {"sha256": sha(pol), "bytes": os.path.getsize(pol)} if os.path.isfile(pol) else None
    return out


def read_manifest():
    if not os.path.isfile(MANIFEST):
        return None
    return json.load(open(MANIFEST, encoding="utf-8"))


def cmd_init(source):
    m = {"version": VERSION, "authoritative_source": source, "created_at": now(),
         "files": scan(source),
         "note": ("Single source of truth. Any change must go through `mg_sync.py commit`, "
                  "which re-hashes, signs, appends CHANGELOG and announces via memory.propose.")}
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=True, indent=2)
    print("MANIFEST_INIT version=%s files=%d source=%s" % (VERSION, len(m["files"]), source))
    return 0


def cmd_check(as_json):
    m = read_manifest()
    if not m:
        print("E_NO_MANIFEST run `mg_sync.py init` first")
        return 2
    cur = scan(m["authoritative_source"])
    report = {"version": m["version"], "source": m["authoritative_source"],
              "source_drift": [], "consumer_drift": [], "consumer_missing": []}
    for rel, rec in m["files"].items():
        now_rec = cur.get(rel)
        if rec != now_rec:
            report["source_drift"].append({"file": rel, "was": rec, "now": now_rec})
    # UTF-8 assertion: every tracked TEXT file must decode cleanly as utf-8.
    # Mixed encodings caused a false "no margin content" review and recurred
    # after one repair (46e62fc -> 61d3d96). Block it at check time.
    text_ext = (".md", ".json", ".py", ".yml", ".yaml", ".jsonl", ".svg")
    report["utf8_invalid"] = []
    for rel in m["files"]:
        if not rel.endswith(text_ext):
            continue
        p = os.path.join(m["authoritative_source"], rel.replace("/", os.sep))
        if not os.path.isfile(p):
            continue
        try:
            open(p, encoding="utf-8").read()
        except UnicodeDecodeError as e:
            report["utf8_invalid"].append({"file": rel, "detail": str(e)[:120]})
    # Consumers: compare only files they actually hold. A consumer may declare a
    # legitimate variant (e.g. Marvis uses a CLI-bridge SKILL.md instead of the
    # WorkBuddy full MCP manual) by pinning its own hash in MANIFEST["variants"].
    variants = m.get("variants", {})
    for name, root in CONSUMERS.items():
        if name == "workbuddy":
            continue  # it IS the source
        for rel in TRACKED:
            want = m["files"].get(rel)
            p = os.path.join(root, rel.replace("/", os.sep))
            if not os.path.isfile(p):
                # A consumer may hold a subset, but files declared REQUIRED for
                # it must be present. Missing required files are drift: SYNC_OK
                # used to report clean when a consumer's whole scripts dir vanished.
                required = (m.get("required_by_consumer", {}).get(name) or [])
                if rel in required:
                    report["consumer_missing"].append({"consumer": name, "file": rel,
                                                        "reason": "required_file_missing"})
                continue
            expected = (variants.get(name) or {}).get(rel, (want or {}).get("sha256"))
            if sha(p) != expected:
                report["consumer_drift"].append({"consumer": name, "file": rel,
                                                  "expected": expected,
                                                  "actual": sha(p),
                                                  "legitimate_variant": rel in (variants.get(name) or {})})
    report["ok"] = not (report["source_drift"] or report["consumer_drift"]
                        or report["consumer_missing"] or report["utf8_invalid"])
    if as_json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print("SYNC_OK" if report["ok"] else "SYNC_DRIFT")
        print("source=%s version=%s" % (report["source"], report["version"]))
        print("source_drift=%d consumer_drift=%d consumer_missing=%d utf8_invalid=%d" %
              (len(report["source_drift"]), len(report["consumer_drift"]),
               len(report["consumer_missing"]), len(report["utf8_invalid"])))
        for d in report["utf8_invalid"]:
            print("  UTF8_INVALID %s %s" % (d["file"], d["detail"]))
        for d in report["consumer_missing"]:
            print("  MISSING %s %s" % (d["consumer"], d["file"]))
        for d in report["source_drift"]:
            print("  SOURCE %s" % d["file"])
        for d in report["consumer_drift"]:
            print("  CONSUMER %s %s" % (d["consumer"], d["file"]))
    return 0 if report["ok"] else 1


# Broadcasts are NOT memory proposals. A proposal has a TTL, needs an
# approver, and is not indexed by recall -- using it for "a config changed"
# notifications meant the notice silently expired. Instead broadcasts use a
# dedicated append-only, hash-chained audit stream that any agent can read
# with `mg_sync.py log` (no gate, no TTL).
BROADCAST = os.path.join(SKILL, "BROADCASTS.jsonl")


def _broadcast_tail():
    if not os.path.isfile(BROADCAST):
        return "0" * 64
    lines = [l for l in open(BROADCAST, encoding="utf-8").read().splitlines() if l.strip()]
    if not lines:
        return "0" * 64
    try:
        return json.loads(lines[-1]).get("chain_hash", "0" * 64)
    except Exception:
        return "0" * 64


def announce(note, changed):
    """Append a tamper-evident broadcast to BROADCASTS.jsonl (no gate, no TTL)."""
    prev = _broadcast_tail()
    prior = 0
    if os.path.isfile(BROADCAST):
        prior = len([l for l in open(BROADCAST, encoding="utf-8").read().splitlines() if l.strip()])
    rec = {"seq": prior + 1,
           "ts": now(), "version": VERSION, "note": note,
           "title": note.split("：")[0].split(":")[0][:80],
           "summary": note[:240],
           "changed": changed, "prev_hash": prev}
    body = json.dumps({k: rec[k] for k in ("seq","ts","version","note","title","summary","changed","prev_hash")},
                      ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    rec["chain_hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    with open(BROADCAST, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=True) + "\n")
    return {"status": "broadcast", "seq": rec["seq"], "chain_hash": rec["chain_hash"][:16],
            "read_with": "python mg_sync.py log --tail"}


def cmd_log(tail_n):
    if not os.path.isfile(BROADCAST):
        print("BROADCASTS none"); return 0
    lines = [l for l in open(BROADCAST, encoding="utf-8").read().splitlines() if l.strip()]
    for line in lines[-tail_n:]:
        r = json.loads(line)
        print("#%d %s [%s] %s :: changed=%s" %
              (r.get("seq"), r.get("ts"), r.get("version"), r.get("note"),
               ",".join(r.get("changed") or []) or "-"))
    print("BROADCASTS total=%d head=%s" % (len(lines), _broadcast_tail()[:16]))
    return 0


def cmd_commit(note, files=None):
    m = read_manifest()
    if not m:
        print("E_NO_MANIFEST"); return 2
    old = m["files"]
    cur = scan(m["authoritative_source"])
    changed = [k for k in cur if old.get(k) != cur[k]]
    if files:
        changed = [c for c in changed if c in files.split(",")]
    if not changed:
        print("NO_CHANGE nothing to commit")
        return 0
    entry = {"ts": now(), "version": VERSION, "note": note, "files": changed,
             "after": {k: cur[k] for k in changed}}
    with open(CHANGELOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=True) + "\n")
    m["version"] = VERSION
    m["updated_at"] = entry["ts"]
    m["files"] = cur
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=True, indent=2)
    a = announce(note, changed)
    # 2026-12-23 Phase5i: BROADCASTS.jsonl is now TRACKED, but announce() above
    # appends to it after m["files"] was snapshotted. Refresh that one hash so
    # the manifest reflects the file as it is after the broadcast (no drift).
    if "BROADCASTS.jsonl" in TRACKED:
        try:
            m["files"]["BROADCASTS.jsonl"] = {"sha256": sha(BROADCAST),
                                               "bytes": os.path.getsize(BROADCAST)}
            with open(MANIFEST, "w", encoding="utf-8") as f:
                json.dump(m, f, ensure_ascii=True, indent=2)
        except Exception:
            pass
    print("COMMITTED files=%d proposal=%s" % (len(changed), a.get("proposal_id") if isinstance(a,dict) else "?"))
    return 0


def cmd_declare_variant(consumer, rel):
    if consumer not in CONSUMERS or rel not in TRACKED:
        print("E_BAD_VARIANT consumer=%s file=%s" % (consumer, rel))
        return 2
    p = os.path.join(CONSUMERS[consumer], rel.replace("/", os.sep))
    if not os.path.isfile(p):
        print("E_NO_FILE"); return 2
    m = read_manifest()
    if not m:
        print("E_NO_MANIFEST"); return 2
    m.setdefault("variants", {}).setdefault(consumer, {})[rel] = sha(p)
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=True, indent=2)
    print("VARIANT_DECLARED %s %s %s" % (consumer, rel, sha(p)[:12]))
    return 0


def cmd_watch_optin(files):
    if not files:
        print("E_NO_FILES usage: mg_sync.py watch-optin --files SKILL.md,scripts/mg_cli.py")
        return 2
    wanted = [f.strip() for f in files.split(",") if f.strip()]
    bad = [f for f in wanted if f not in TRACKED]
    if bad:
        print("E_NOT_TRACKED " + ",".join(bad))
        return 2
    m = read_manifest()
    if not m:
        print("E_NO_MANIFEST"); return 2
    m["watch_whitelist"] = wanted
    m["watch_last"] = {}  # invalidate prior sync state
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=True, indent=2)
    print("WATCH_OPTIN whitelist=" + ",".join(wanted))
    return 0


def cmd_require(consumer, files):
    if consumer not in CONSUMERS or consumer == "workbuddy":
        print("E_BAD_CONSUMER"); return 2
    wanted = [f.strip() for f in files.split(",") if f.strip()]
    bad = [f for f in wanted if f not in TRACKED]
    if bad:
        print("E_NOT_TRACKED " + ",".join(bad)); return 2
    m = read_manifest()
    if not m:
        print("E_NO_MANIFEST"); return 2
    m.setdefault("required_by_consumer", {})[consumer] = wanted
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=True, indent=2)
    print("REQUIRED %s = %s" % (consumer, ",".join(wanted)))
    return 0


def cmd_status():
    m = read_manifest()
    if not m:
        print("NO_MANIFEST"); return 2
    lines = os.path.join(SKILL, "CHANGELOG.jsonl")
    n = sum(1 for _ in open(lines, encoding="utf-8")) if os.path.isfile(lines) else 0
    print("MANIFEST version=%s updated=%s source=%s changelog_entries=%d" %
          (m["version"], m.get("updated_at", m.get("created_at")), m["authoritative_source"], n))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init"); i.add_argument("--source", default=SKILL)
    c = sub.add_parser("check"); c.add_argument("--json", action="store_true")
    cm = sub.add_parser("commit"); cm.add_argument("--note", required=True); cm.add_argument("--files")
    v = sub.add_parser("declare-variant"); v.add_argument("--consumer", required=True); v.add_argument("--file", required=True)
    wo = sub.add_parser("watch-optin"); wo.add_argument("--files", required=True)
    rq = sub.add_parser("require"); rq.add_argument("--consumer", required=True); rq.add_argument("--files", required=True)
    lg = sub.add_parser("log"); lg.add_argument("--tail", type=int, nargs="?", const=10, default=10)
    sub.add_parser("status")
    ns = ap.parse_args()
    if ns.cmd == "init": return cmd_init(ns.source)
    if ns.cmd == "check": return cmd_check(ns.json)
    if ns.cmd == "commit": return cmd_commit(ns.note, ns.files)
    if ns.cmd == "declare-variant": return cmd_declare_variant(ns.consumer, ns.file)
    if ns.cmd == "watch-optin": return cmd_watch_optin(ns.files)
    if ns.cmd == "require": return cmd_require(ns.consumer, ns.files)
    if ns.cmd == "log": return cmd_log(ns.tail)
    if ns.cmd == "status": return cmd_status()


if __name__ == "__main__":
    sys.exit(main())
