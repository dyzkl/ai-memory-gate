#!/usr/bin/env python3
"""Kollab Dreaming/crystallized -> propose-only candidate bridge (建议 B).

    python scripts/mg_crystal_bridge.py scan [--vault <dir> | --root <kollab root>]
    python scripts/mg_crystal_bridge.py propose [--vault <dir>] [--max N] [--dry-run]
    python scripts/mg_crystal_bridge.py status

Hard rule: this script NEVER calls memory.approve. Kollab Dreaming produces
candidates (allowed to be noisy); memory-gate's propose->approve gate decides
what becomes shared truth. Candidates pass mg_quality_gate.decide and a
canonical-hash dedupe against existing memories + prior bridge ledger.

Ledger: ~/.ai-memory-gate/crystal_bridge.jsonl
"""
import argparse
import glob
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCRIPTS = os.path.join(ROOT, "scripts")
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".ai-memory-gate")
LEDGER = os.path.join(DATA, "crystal_bridge.jsonl")
def _ledger_path():
    return os.environ.get("MEMORY_GATE_CRYSTAL_LEDGER") or LEDGER
DEFAULT_ROOT = os.path.join(HOME, ".kollab")
_SOURCE = {"kind": "unknown", "sp": ""}


def _kollab_sp_candidates():
    """Auto-detect Kollab site-packages (no hardcoded venv name).

    Order: KOLLAB_SP env -> KOLLAB_HOME env -> ~/.kollab-venv*/Lib/site-packages
    -> the location of an already importable `plugins` package.
    """
    cands = []
    if os.environ.get("KOLLAB_SP"):
        cands.append(os.environ["KOLLAB_SP"])
    kh = os.environ.get("KOLLAB_HOME")
    if kh:
        cands += [os.path.join(kh, "Lib", "site-packages"),
                  os.path.join(kh, "site-packages"), kh]
    cands += sorted(glob.glob(os.path.join(HOME, ".kollab-venv*", "Lib", "site-packages")),
                    reverse=True)
    try:
        import importlib.util
        spec = importlib.util.find_spec("plugins")
        if spec and spec.submodule_search_locations:
            cands += [str(x) for x in spec.submodule_search_locations]
    except Exception:
        pass
    out = []
    for c in cands:
        c = os.path.abspath(os.path.expanduser(c))
        if c not in out and os.path.isdir(c):
            out.append(c)
    return out


def kollab_sp():
    """First detected Kollab site-packages path ('' when none found)."""
    c = _kollab_sp_candidates()
    return c[0] if c else ""


KOLLAB_SP = kollab_sp()   # kept for backward compatibility: first detected path


def _canon(s):
    return hashlib.sha256(re.sub(r"\s+", " ", str(s or "")).strip().lower().encode("utf-8")).hexdigest()


def _vaults(vault=None, root=None):
    if vault:
        return [Path(vault)] if os.path.isfile(os.path.join(vault, "crystallized.md")) else []
    base = root or DEFAULT_ROOT
    return [Path(os.path.dirname(p)) for p in sorted(
        glob.glob(os.path.join(base, "**", "crystallized.md"), recursive=True))]


def _read_crystals(vdir):
    """Use Kollab's real CrystalStore when available; fallback to _parse.

    Sets _SOURCE['kind'] to 'kollab_crystal_store' or 'fallback_parse' so the
    caller can see whether Kollab's internal API was usable or we degraded.
    """
    for _sp in _kollab_sp_candidates():
        try:
            if _sp not in sys.path:
                sys.path.insert(0, _sp)
            from plugins.hub import crystal_store as C
            store = C.CrystalStore(Path(vdir))
            rows = [{"id": e.id, "date": e.date, "keywords": list(e.keywords),
                     "summary": e.summary, "body": e.body} for e in store.get_all()]
            _SOURCE.update({"kind": "kollab_crystal_store", "sp": _sp})
            return rows
        except Exception:
            continue
    sys.path.insert(0, SCRIPTS)
    import mg_crystal_ingest as I
    _SOURCE.update({"kind": "fallback_parse", "sp": ""})
    return I._parse(os.path.join(vdir, "crystallized.md"))


def _existing_hashes():
    p = os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(DATA, "data")
    db = os.path.join(p, "memory.db")
    out = set()
    if os.path.isfile(db):
        try:
            con = sqlite3.connect("file:%s?mode=ro" % db.replace("?", "%3f"), uri=True)
            for (c,) in con.execute("SELECT content FROM memories WHERE deleted_at IS NULL AND erased_at IS NULL"):
                out.add(_canon(c))
            con.close()
        except Exception:
            pass
    if os.path.isfile(_ledger_path()):
        for line in open(_ledger_path(), encoding="utf-8"):
            try:
                out.add(json.loads(line).get("hash"))
            except Exception:
                pass
    return out


def candidates(vault=None, root=None, max_n=50):
    sys.path.insert(0, SCRIPTS)
    import mg_quality_gate as Q
    seen = _existing_hashes()
    out = []
    for vdir in _vaults(vault, root):
        for e in _read_crystals(vdir):
            # memory.propose enforces one atomic claim per memory: use the
            # crystal's single-line summary as the proposed content; keep the
            # body only as review context in `reason`.
            text = str(e.get("summary") or "").strip()
            body = str(e.get("body") or "").strip()
            h = _canon(text)
            ok, why = Q.decide(text)
            if not ok:
                out.append({"vault": str(vdir), "crystal_id": e.get("id"),
                            "decision": "drop", "reason": why, "hash": h,
                            "crystal_source": _SOURCE["kind"]})
                continue
            if h in seen:
                out.append({"vault": str(vdir), "crystal_id": e.get("id"),
                            "decision": "dup", "reason": "already_in_memory_or_ledger", "hash": h,
                            "crystal_source": _SOURCE["kind"]})
                continue
            seen.add(h)
            out.append({"vault": str(vdir), "crystal_id": e.get("id"),
                        "date": e.get("date"), "keywords": e.get("keywords") or [],
                        "summary": e.get("summary") or "", "content": text[:4000],
                        "review_body": body[:300],
                        "decision": "propose_candidate", "reason": why, "hash": h,
                        "crystal_source": _SOURCE["kind"]})
    return out[:max_n]


def _ledger(rec):
    p = _ledger_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--vault", default=None)
    s.add_argument("--root", default=None)
    s.add_argument("--max", type=int, default=50)
    p = sub.add_parser("propose")
    p.add_argument("--vault", default=None)
    p.add_argument("--root", default=None)
    p.add_argument("--max", type=int, default=5)
    p.add_argument("--dry-run", action="store_true")
    sub.add_parser("status")
    ns = ap.parse_args()

    if ns.cmd == "scan":
        cs = candidates(ns.vault, ns.root, ns.max)
        keep = [c for c in cs if c["decision"] == "propose_candidate"]
        print("CRYSTAL_SCAN vaults=%d candidates=%d keep=%d drop=%d dup=%d" % (
            len(_vaults(ns.vault, ns.root)), len(cs), len(keep),
            sum(1 for c in cs if c["decision"] == "drop"),
            sum(1 for c in cs if c["decision"] == "dup")))
        print("CRYSTAL_SOURCE %s sp=%s" % (_SOURCE.get("kind"), _SOURCE.get("sp") or "-"))
        for c in cs:
            print("  %-12s %-10s %-8s %s" % (
                c["decision"], str(c.get("crystal_id") or ""),
                c["reason"].split(":")[0], (c.get("summary") or "")[:90]))
        return 0
    if ns.cmd == "propose":
        cs = [c for c in candidates(ns.vault, ns.root, 200)
              if c["decision"] == "propose_candidate"][:ns.max]
        if not cs:
            print("CRYSTAL_PROPOSE_NONE")
            return 0
        import mg_cli
        n = 0
        for c in cs:
            cid = c.get("crystal_id") or "crys-unknown"
            target = "notes/kollab-crystal/" + re.sub(r"[^A-Za-z0-9_\-]", "_", str(cid))
            content = str(c.get("summary") or c["content"]).strip()[:500]
            reason = ("Kollab Dreaming crystallized candidate (propose-only; pending human approval)"
                      + (" | body: " + c["review_body"].replace("\n", " ") if c.get("review_body") else ""))
            args = {"target": target, "content": content,
                    "source": "kollab-crystal:" + str(c.get("vault") or "") + ":" + str(cid),
                    "proposed_by": "kollab-dreaming",
                    "reason": reason}
            if ns.dry_run:
                print("DRY_PROPOSE", cid, target, len(content), "chars")
                n += 1
                continue
            try:
                r = mg_cli.call("memory.propose", args)
                if r.get("raw") and str(r["raw"]).startswith("ERROR:"):
                    print("PROPOSE_ERROR", cid, str(r["raw"])[:160])
                    continue
                pid = r.get("proposal_id") or r.get("id")
                if not pid:
                    print("PROPOSE_ERROR", cid, "no_proposal_id: " + str(r)[:160])
                    continue
                _ledger({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "crystal_id": cid,
                         "vault": c.get("vault"), "hash": c["hash"],
                         "proposal_id": pid, "target": target, "status": "pending_human_approval"})
                print("PROPOSED", cid, "proposal_id=", pid, "NEVER_APPROVED")
                n += 1
            except Exception as e:
                print("PROPOSE_ERROR", cid, str(e)[:160])
        print("CRYSTAL_PROPOSE_%s n=%d (no memory.approve called)" % (
            "DRY_OK" if ns.dry_run else "OK", n))
        return 0
    if ns.cmd == "status":
        if not os.path.isfile(_ledger_path()):
            print("(no bridged proposals)")
            return 0
        rows = [json.loads(l) for l in open(_ledger_path(), encoding="utf-8")]
        for r in rows[-20:]:
            print("%-20s %-12s proposal=%-6s %s" % (
                r.get("ts"), r.get("crystal_id"), r.get("proposal_id"), r.get("status")))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
