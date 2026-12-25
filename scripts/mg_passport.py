#!/usr/bin/env python3
"""B1 Memory Passport: offline-verifiable signed bundle (.mgpack).

    python scripts/mg_passport.py export [--out PATH] [--limit N] [--ids 1,2,3]
    python scripts/mg_passport.py verify PATH
    python scripts/mg_passport.py inspect PATH

A .mgpack is a ZIP containing:
  manifest.json     format, counts, file sha256, content_sha256, Ed25519 sig + pubkey
  memories.jsonl    governed memory rows (current, non-deleted)
  approvals.jsonl   approval signatures for those memories
  erasures.jsonl    erasure proof rows (if any)
  README.md

`verify` is fully offline: it recomputes file hashes, content hash and the
Ed25519 signature from the public key embedded in the manifest. It needs no
database and no network. Anyone (any machine) can verify with only .mgpack.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import ed25519_mini

HOME = os.path.expanduser("~")
DEFAULT_DB = os.path.join(HOME, ".ai-memory-gate", "data", "memory.db")
DEFAULT_OUT = os.path.join(HOME, ".ai-memory-gate", "passports")
FORMAT = "mgpack/1"


def _sha(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _seed():
    cands = [os.environ.get("MEMORY_GATE_APPROVAL_KEY_PATH"), os.environ.get("MEMORY_GATE_KEY_PATH"),
             os.path.join(HOME, ".ai-memory-gate", "data", ".signing_key"),
             os.path.join(HOME, ".secrets", "mg-agent.seed"),
             os.path.join(HOME, ".secrets", "mg-approval.seed")]
    for p in cands:
        if p and os.path.isfile(p):
            seed = open(p, "rb").read()[:32]
            if len(seed) == 32:
                return seed, p
    return None, None


def _rows(con, sql, params=()):
    con.row_factory = sqlite3.Row
    return [dict(r) for r in con.execute(sql, params).fetchall()]


def export(out=None, limit=0, ids=None):
    if not os.path.isfile(DEFAULT_DB):
        print("PASSPORT_FAILED missing " + DEFAULT_DB)
        return 1
    con = sqlite3.connect("file:%s?mode=ro" % DEFAULT_DB.replace("?", "%3f"), uri=True)
    q = ("SELECT id, ts, target, content, source, proposal_id, tier, valid_from, valid_to, "
         "superseded_by, evidence, evidence_verified, value_hash, claimant, claim_type, "
         "sensitivity, provenance, extractor, derived_from, generation, user_id, project, "
         "deleted_at, erased_at FROM memories WHERE tenant='default' "
         "AND deleted_at IS NULL AND erased_at IS NULL ORDER BY id")
    rows = _rows(con, q)
    con.close()
    if ids:
        keep = set(int(x) for x in ids)
        rows = [r for r in rows if r["id"] in keep]
    if limit:
        rows = rows[-int(limit):]
    mids = [r["id"] for r in rows]

    con = sqlite3.connect("file:%s?mode=ro" % DEFAULT_DB.replace("?", "%3f"), uri=True)
    approvals = _rows(con, "SELECT id, ts, proposal_id, memory_id, approved_by, signature, key_id, "
                           "prev_hash, chain_hash, payload_version, proposed_by, principal, alg, "
                           "signer_kid, canon, state_digest FROM approvals WHERE tenant='default'")
    approvals = [a for a in approvals if a.get("memory_id") in set(mids)]
    erasures = _rows(con, "SELECT id, ts, memory_id, user_id, mode, layers, proof, verified, "
                          "signature, boundary, recheck, proof_payload, prev_hash, chain_hash, "
                          "tenant, value_hash, sensitivity FROM erasures WHERE tenant='default'")
    con.close()

    def jl(recs):
        return ("\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in recs) + "\n").encode("utf-8")

    blobs = {"memories.jsonl": jl(rows), "approvals.jsonl": jl(approvals),
             "erasures.jsonl": jl(erasures)}
    for name, b in blobs.items():
        pass
    content_sha = _sha(b"".join(blobs[k] for k in ("memories.jsonl", "approvals.jsonl", "erasures.jsonl")))
    manifest = {
        "format": FORMAT,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator": "memory-gate passport (B1)",
        "counts": {"memories": len(rows), "approvals": len(approvals), "erasures": len(erasures)},
        "files": {k: {"sha256": _sha(v), "bytes": len(v)} for k, v in blobs.items()},
        "content_sha256": content_sha,
        "ids": mids[:5000],
    }
    seed, seed_path = _seed()
    if seed is None:
        print("PASSPORT_FAILED no signing seed found")
        return 1
    pub = ed25519_mini.public_key(seed).hex()
    manifest["alg"] = "Ed25519"
    manifest["public_key"] = pub
    manifest["kid"] = _sha(pub)[:16]
    manifest["signature"] = ed25519_mini.sign(_canon(manifest), seed).hex()
    mbytes = json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8")

    readme = ("# Memory Passport (.mgpack)\n\n"
              "Signed, offline-verifiable bundle of memory-gate governed memories.\n\n"
              "- format: %s\n- content_sha256: %s\n- kid: %s\n- signature: %s...\n\n"
              "Verify offline:  mg passport verify <this-file>\n"
              "Format: manifest.json + memories.jsonl + approvals.jsonl + erasures.jsonl\n"
              % (FORMAT, content_sha, manifest["kid"], manifest["signature"][:24])).encode("utf-8")
    out = out or os.path.join(DEFAULT_OUT, "passport-%s.mgpack" % time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", mbytes)
        for k, v in blobs.items():
            z.writestr(k, v)
        z.writestr("README.md", readme)
    print("PASSPORT_EXPORTED %s files=%d memories=%d approvals=%d erasures=%d kid=%s" % (
        out, 5, len(rows), len(approvals), len(erasures), manifest["kid"]))
    return 0


def verify(path):
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        print("PASSPORT_FAILED cannot open: %s" % str(e)[:160])
        return 1
    names = set(z.namelist())
    for need in ("manifest.json", "memories.jsonl", "approvals.jsonl", "erasures.jsonl"):
        if need not in names:
            print("PASSPORT_FAILED missing " + need)
            return 1
    m = json.loads(z.read("manifest.json").decode("utf-8"))
    errors = []
    for k in ("memories.jsonl", "approvals.jsonl", "erasures.jsonl"):
        b = z.read(k)
        if _sha(b) != m.get("files", {}).get(k, {}).get("sha256"):
            errors.append("file hash mismatch: " + k)
    content_sha = _sha(b"".join(z.read(k) for k in ("memories.jsonl", "approvals.jsonl", "erasures.jsonl")))
    if content_sha != m.get("content_sha256"):
        errors.append("content_sha256 mismatch")
    try:
        sig = bytes.fromhex(m["signature"])
        pub = bytes.fromhex(m["public_key"])
        core = {k: v for k, v in m.items() if k != "signature"}
        ok = ed25519_mini.verify(sig, _canon(core), pub)
        if not ok:
            errors.append("Ed25519 signature invalid")
    except Exception as e:
        errors.append("signature check error: %s" % str(e)[:120])
    if errors:
        print("PASSPORT_FAILED " + "; ".join(errors))
        return 1
    print("PASSPORT_OK kid=%s memories=%d approvals=%d erasures=%d content_sha256=%s" % (
        m.get("kid"), m.get("counts", {}).get("memories"), m.get("counts", {}).get("approvals"),
        m.get("counts", {}).get("erasures"), m.get("content_sha256", "")[:16]))
    return 0


def inspect(path):
    z = zipfile.ZipFile(path)
    m = json.loads(z.read("manifest.json").decode("utf-8"))
    mems = [json.loads(l) for l in z.read("memories.jsonl").decode("utf-8").splitlines() if l.strip()]
    print("PASSPORT format=%s created=%s kid=%s counts=%s" % (
        m.get("format"), m.get("created_at"), m.get("kid"), m.get("counts")))
    for r in mems[:8]:
        print("  id=%s target=%s content=%s" % (r.get("id"), r.get("target"), (r.get("content") or "")[:70]))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--out", default=None)
    e.add_argument("--limit", type=int, default=0)
    e.add_argument("--ids", default="")
    v = sub.add_parser("verify"); v.add_argument("path")
    i = sub.add_parser("inspect"); i.add_argument("path")
    ns = ap.parse_args()
    if ns.cmd == "export":
        return export(ns.out, ns.limit, [x.strip() for x in ns.ids.split(",") if x.strip()])
    if ns.cmd == "verify":
        return verify(ns.path)
    return inspect(ns.path)


if __name__ == "__main__":
    sys.exit(main())
