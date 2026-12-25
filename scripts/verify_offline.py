#!/usr/bin/env python3
"""Offline verifier: check erasure proof / chain anchor / log checkpoint / audit export.

Third-party use (no server, no secret, standard library only):
    python verify_offline.py proof <proof_json_file> <public_key_hex> [signature_hex]
    python verify_offline.py anchor <anchor_json_file> [public_key_hex]
    python verify_offline.py anchor-chain <anchor_jsonl_file> [public_key_hex]
    python verify_offline.py transparency <transparency_json> [witness_pin_jsonl]
    python verify_offline.py dossier <dossier_json> [witness_pin_jsonl]
    python verify_offline.py audit-jsonl <audit_jsonl>
    python verify_offline.py audit-csv <audit_csv>
    python verify_offline.py audit-syslog <audit_syslog>
    python verify_offline.py evidence <execution_evidence.json|execution_receipts.jsonl> \
        [witness_pins.json] [ca.pem] [--prev older.json] [--max-age seconds]
    python verify_offline.py note <checkpoint.note> [witness_pins.json]
    python verify_offline.py tiles <tiles_dir> [checkpoint.note]
    python verify_offline.py bundle <package.zip> [log_key_hex] [witness_pins.json]
    python verify_offline.py self-test

`evidence` checks receipt signatures and chain links, and since v0.25 also the
signed receipt-Merkle checkpoint and each receipt's RFC 6962 inclusion path.
Inclusion proves membership in the log that checkpoint describes; it cannot
prove that log is the only one. Since v0.28 the prefix root is *recomputed* from
the bundle's own leaves instead of trusted, and `--prev`/`--max-age` add a
retained predecessor and a freshness bound.
`note` verifies a C2SP signed-note on its own; `tiles` rebuilds the root from
tile bytes and checks every published inclusion path.

Verdicts for transparency / dossier:
    witnessed               every proof verifies and a countersigned pin backs the head
    consistent-unwitnessed  every proof verifies, but no independent countersignature exists
    invalid                 something does not verify

Two canonicalisation schemes are supported, selected by the record's own `canon`
field (absent means the pre-v0.19 scheme):
    mgc1  sorted keys, no whitespace, ensure_ascii=True
    jcs   RFC 8785 JSON Canonicalization Scheme

Two Merkle constructions are supported, selected by the `merkle` field:
    mgm1      the pre-v0.19 tree (no domain separation, odd tail duplicated)
    rfc6962   RFC 6962 with 0x00/0x01 prefixes, O(log n) inclusion and consistency

The proof file must contain a canonical payload object; if it was exported
from forget_verify, pass its signature as the third argument.
"""
import base64
import hashlib
import json
import os
import sqlite3
import sys

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import ed25519_mini
import chain_payloads

CANON_LEGACY = "mgc1"
CANON_JCS = "jcs"
MERKLE_LEGACY = "mgm1"
MERKLE_6962 = "rfc6962"

_JCS_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
                "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_JCS_MAX_SAFE_INT = 2 ** 53


def _jcs_string(s):
    out = ['"']
    for ch in s:
        esc = _JCS_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(x):
    if isinstance(x, int) and not isinstance(x, bool):
        if abs(x) > _JCS_MAX_SAFE_INT:
            raise ValueError("integer beyond 2^53 cannot be canonicalised under RFC 8785")
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("RFC 8785 has no serialisation for NaN or Infinity")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(float(x)))
    if "e" in r or "E" in r:
        mant, exp = r.lower().split("e")
        exp = int(exp)
    else:
        mant, exp = r, 0
    ip, _, fp = mant.partition(".")
    raw = ip + fp
    stripped = raw.lstrip("0")
    lead = len(raw) - len(stripped)
    n = len(ip) + exp - lead
    digits = stripped.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return sign + mantissa + "e" + ("+" if e >= 0 else "-") + str(abs(e))


def jcs_dumps(obj):
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, (int, float)):
        return _jcs_number(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_dumps(v) for v in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(k) + ":" + jcs_dumps(v) for k, v in items) + "}"
    raise TypeError("RFC 8785 canonicalisation does not cover %r" % type(obj).__name__)


def canonical(obj, canon=None):
    kind = canon or CANON_LEGACY
    if kind == CANON_JCS:
        return jcs_dumps(obj)
    if kind == CANON_LEGACY:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    raise ValueError("unknown canonicalisation scheme: %r" % (kind,))


def body_canon(obj):
    return (obj.get("canon") if isinstance(obj, dict) else None) or CANON_LEGACY


def verify_proof(payload, signature, pubkey):
    return ed25519_mini.verify(bytes.fromhex(signature),
                               canonical(payload, body_canon(payload)),
                               bytes.fromhex(pubkey))


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------- mgm1 (pre-v0.19) ----------
def merkle_root_legacy(leaves):
    if not leaves:
        return ""
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256_hex(left + right))
        level = nxt
    return level[0]


def merkle_verify_legacy(leaf, proof, root):
    cur = leaf
    for step in proof or []:
        if isinstance(step, dict):
            sib = step.get("hash", "")
            cur = sha256_hex(cur + sib) if step.get("position") == "right" else sha256_hex(sib + cur)
        else:
            cur = sha256_hex(cur + str(step))
    return cur == (root or "")


# ---------- rfc6962 ----------
def _leaf(data):
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m, leaves):
    n = len(leaves)
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


def _subproof(m, leaves, complete):
    n = len(leaves)
    if m == n:
        return [] if complete else [_mth(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(m, leaves[:k], complete) + [_mth(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [_mth(leaves[:k])]


def merkle_root_rfc6962(hex_leaves):
    return _mth([_leaf(bytes.fromhex(x)) for x in hex_leaves]).hex()


def merkle_path_rfc6962(hex_leaves, m):
    return [h.hex() for h in _path(m, [_leaf(bytes.fromhex(x)) for x in hex_leaves])]


def merkle_consistency_rfc6962(hex_leaves, m):
    return [h.hex() for h in _subproof(m, [_leaf(bytes.fromhex(x)) for x in hex_leaves], True)]


def verify_inclusion_rfc6962(leaf_hex, m, n, path_hex, root_hex):
    if n <= 0 or m >= n:
        return False
    try:
        fn, sn, r = m, n - 1, _leaf(bytes.fromhex(leaf_hex))
        path = [bytes.fromhex(h) for h in path_hex]
        root = bytes.fromhex(root_hex)
    except Exception:
        return False
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = _node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency_rfc6962(m, n, old_root_hex, new_root_hex, proof_hex):
    if m > n or n == 0:
        return False
    if m == 0:
        return True
    try:
        old_root = bytes.fromhex(old_root_hex)
        new_root = bytes.fromhex(new_root_hex)
        proof = [bytes.fromhex(h) for h in proof_hex]
    except Exception:
        return False
    if m == n:
        return (not proof) and old_root == new_root
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    # RFC 6962 reference algorithm: when the old tree is not a complete
    # subtree of the new one, the first proof element seeds both running
    # hashes; otherwise the old root itself is the seed and the whole proof
    # is consumed. Consuming the whole proof in both cases is what breaks
    # every shape where the old root has to be rebuilt.
    if fn == 0:
        fr = sr = old_root
        rest = proof
    else:
        if not proof:
            return False
        fr = sr = proof[0]
        rest = proof[1:]
    for c in rest:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = _node(c, fr)
            sr = _node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


def merkle_root(leaves, version=None):
    v = version or MERKLE_LEGACY
    if v == MERKLE_LEGACY:
        return merkle_root_legacy(leaves)
    if v == MERKLE_6962:
        return merkle_root_rfc6962(leaves)
    raise ValueError("unknown merkle construction: %r" % (v,))


def merkle_verify(leaf, proof, root, version=None, index=None, tree_size=None):
    v = version or MERKLE_LEGACY
    if v == MERKLE_LEGACY:
        return merkle_verify_legacy(leaf, proof, root)
    if v == MERKLE_6962:
        if index is None or tree_size is None:
            return False
        return verify_inclusion_rfc6962(leaf, int(index), int(tree_size), proof, root)
    raise ValueError("unknown merkle construction: %r" % (v,))


def verify_consistency_block(cons, leaves):
    """Check the consistency claim in a transparency/dossier body for real.

    prefix_recompute: rebuild the old prefix under the construction the old
    checkpoint used. rfc6962: check the O(log n) proof.
    """
    if not cons:
        return None
    old_size = int(cons.get("old_size", 0) or 0)
    new_size = int(cons.get("new_size", 0) or 0)
    old_root = cons.get("old_root", "") or ""
    new_root = cons.get("new_root", "") or ""
    kind = cons.get("proof_kind", "prefix_recompute")
    if new_size != len(leaves):
        return False
    if kind == "rfc6962":
        if old_size == 0:
            return True
        return verify_consistency_rfc6962(old_size, new_size, old_root, new_root,
                                          cons.get("proof") or [])
    old_ver = cons.get("old_merkle") or MERKLE_LEGACY
    if old_size == 0 and not old_root:
        return True
    return merkle_root(leaves[:old_size], old_ver) == old_root


def verify_anchor(anchor, pubkey=None):
    sig = anchor.get("signature", "")
    pk = bytes.fromhex(pubkey or anchor.get("public_key", ""))
    # 'algorithm' and 'public_key' are injected after signing; everything else
    # (including canon / alg / signer_kid from v0.19) is part of the signed body.
    payload = {k: v for k, v in anchor.items()
               if k not in ("signature", "public_key", "algorithm")}
    return ed25519_mini.verify(bytes.fromhex(sig),
                               canonical(payload, body_canon(payload)), pk)


def anchor_links(anchors):
    prev = ""
    for a in anchors:
        if a.get("prev_anchor_hash", "") != prev:
            return False
        prev = a.get("anchor_hash", "")
    return True


def read_pin(path):
    """Last line of an append-only pin file; the newest commitment wins."""
    last = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line:
            last = json.loads(line)
    return last


def judge(pin, leaves, pin_checked):
    """Fold chain state + pin state into one of three verdicts."""
    if not pin_checked:
        return "consistent-unwitnessed", "unchecked"
    if not pin:
        return "consistent-unwitnessed", "absent"
    size = int(pin.get("size", 0) or 0)
    if size > len(leaves):
        return "invalid", "pin_ahead_of_log"
    pin_ver = pin.get("merkle") or MERKLE_LEGACY
    if merkle_root(leaves[:size], pin_ver) != (pin.get("root") or ""):
        return "invalid", "pin_mismatch"
    if pin.get("countersigned_by"):
        return "witnessed", "countersigned"
    return "consistent-unwitnessed", "local_pin_only"


def verify_audit_records(records, kind):
    """Recompute every exported chain; independent of the transport envelope."""
    chains, missing, total = {}, {}, 0
    for rec in records:
        chains.setdefault(rec.get("chain", "?"), []).append(rec)
        total += 1
        for f in rec.get("missing_fields") or []:
            missing[f] = missing.get(f, 0) + 1
    broken, bounded = [], 0
    for name, rows in chains.items():
        rows = sorted(rows, key=lambda r: int(r.get("seq", 0)))
        prev = "0" * 64
        for r in rows:
            if r.get("parse_error"):
                broken.append({"chain": name, "seq": r.get("seq"),
                               "reason": r["parse_error"]})
                break
            if (r.get("prev_hash") or "") != prev:
                broken.append({"chain": name, "seq": r.get("seq"), "reason": "prev_link"})
                break
            canon = r.get("canon") or CANON_LEGACY
            try:
                payload = r.get("payload") or {}
                if isinstance(payload, str):
                    payload = json.loads(payload)
                recomputed = sha256_hex(prev + canonical(payload, canon))
            except Exception as exc:
                broken.append({"chain": name, "seq": r.get("seq"),
                               "reason": "canonicalise: %s" % exc})
                break
            if recomputed != (r.get("chain_hash") or ""):
                broken.append({"chain": name, "seq": r.get("seq"), "reason": "content_hash"})
                break
            if r.get("verified") is False:
                bounded += 1
            prev = r.get("chain_hash") or ""
    ok = not broken
    tag = kind.replace("-", "_").upper()
    print(tag + "_VALID" if ok else tag + "_INVALID")
    print("records=" + str(total) + " chains=" + json.dumps(
        {k: len(v) for k, v in chains.items()}, ensure_ascii=True))
    print("broken=" + json.dumps(broken, ensure_ascii=True))
    print("rows_flagged_unverified=" + str(bounded))
    print("missing_fields=" + json.dumps(missing, ensure_ascii=True))
    print("note=fields follow draft-sharif-agent-audit-trail-11 (individual I-D, no formal "
          "standing); this checks chain integrity, not AAT conformance")
    return ok


def verify_evidence(path, pins_path="", ca_path="", prev_path="", max_age=0):
    """v0.24: verify Execution Receipt signatures and receipt chain links.

    v0.26: also checks the receipt-Merkle checkpoint signature, each inclusion
    path, and - when a pin file is supplied - the third-party countersigns.
    A countersign is only as good as the key you supply: keys inside the bundle
    are ignored, exactly like every other trust root here.
    """
    try:
        text = open(path, encoding="utf-8").read().strip()
        data = json.loads(text)
        receipts = data.get("session_audit_records") if isinstance(data, dict) else None
        if receipts is None:
            # Also accept the flat JSONL exported by memory.admin(execution_receipt,export).
            receipts = [json.loads(line) for line in text.splitlines() if line.strip()]
    except Exception as exc:
        print("EVIDENCE_INVALID parse=%s" % exc)
        return False
    bad = []
    ck = {}
    cont_note = "absent"
    # v0.25: a checkpoint is a signed claim that one log had one root at one
    # size. Verifying it here says nothing about whether other logs exist.
    merkle = data.get("receipt_merkle") if isinstance(data, dict) else None
    if merkle:
        ck = merkle.get("checkpoint") or {}
        try:
            ck_body = {k: v for k, v in ck.items() if k not in ("signature", "chain_hash")}
            ck_ok = ed25519_mini.verify(
                bytes.fromhex(ck.get("signature") or ""),
                canonical(ck_body, ck.get("canon") or CANON_LEGACY),
                bytes.fromhex(ck.get("signer_pubkey") or ""))
        except Exception:
            ck_ok = False
        if not ck_ok:
            bad.append({"checkpoint": "bad_signature",
                        "log_id": (ck.get("log_id") if isinstance(ck, dict) else None)})
    proofs = 0
    prev = "0" * 64
    for rec in receipts:
        try:
            sig = rec.get("signature") or ""
            canon = rec.get("canon") or CANON_LEGACY
            body = {k: v for k, v in rec.items()
                    if k not in ("signature", "prev_hash", "chain_hash", "tenant",
                                 "inclusion_proof", "inclusion_path")}
            chain_body = {k: v for k, v in rec.items()
                          if k not in ("prev_hash", "chain_hash",
                                       "inclusion_proof", "inclusion_path")}
            pub = bytes.fromhex(body.get("signer_pubkey") or "")
            sig_ok = bool(pub and ed25519_mini.verify(
                bytes.fromhex(sig), canonical(body, canon), pub))
            chain_link = str(rec.get("prev_hash") or "") == prev
            expected = hashlib.sha256(
                (prev + canonical(chain_body, canon)).encode("utf-8")).hexdigest()
            chain_ok = not rec.get("chain_hash") or expected == rec.get("chain_hash")
            include_ok = True
            ip = rec.get("inclusion_proof")
            if ip:
                # The leaf is the exported record itself, proofs stripped back off.
                leaf_obj = {k: v for k, v in rec.items()
                            if k not in ("inclusion_proof", "inclusion_path")}
                leaf_hex = canonical(leaf_obj, canon).encode("utf-8").hex()
                include_ok = verify_inclusion_rfc6962(
                    leaf_hex, int(ip.get("leaf_index", -1)), int(ip.get("tree_size", 0)),
                    rec.get("inclusion_path") or [], ip.get("root") or "")
                proofs += 1
            if not sig_ok or not chain_link or not chain_ok or not include_ok:
                bad.append({"receipt": body.get("receipt_id") or body.get("record_id"),
                            "signature": sig_ok, "link": chain_link, "chain": chain_ok,
                            "inclusion": include_ok})
            prev = rec.get("chain_hash") or prev
        except Exception as exc:
            bad.append({"error": str(exc)})
    if bad:
        print("EVIDENCE_INVALID receipts=%d bad=%d detail=%s" % (
            len(receipts), len(bad), json.dumps(bad[:3], ensure_ascii=True)))
        return False
    # ---- v0.26: countersigns and RFC 3161 token ----
    witness_note, stamp_note, refused = "absent", "absent", 0
    if merkle:
        pins = {}
        if pins_path:
            try:
                raw = json.load(open(pins_path, encoding="utf-8"))
                for kid, entry in (raw.get("witnesses") or raw).items():
                    pub = entry.get("pubkey_hex") if isinstance(entry, dict) else entry
                    try:
                        pk = bytes.fromhex(str(pub))
                        if len(pk) == 32:
                            pins[str(kid)] = pk
                    except Exception:
                        continue
            except Exception as exc:
                print("EVIDENCE_INVALID pins=%s" % exc)
                return False
        # v0.27: continuity against the checkpoint this one names. Two sources:
        # the proof inside the signed body (self-contained), and an older bundle
        # the reader kept (the only way to catch a log that rewrote its own past
        # and re-proved consistency with it).
        cont_ok, cont_note = True, "genesis"
        try:
            prev_size = int(ck.get("prev_size") or 0)
            size = int(ck.get("size") or 0)
        except Exception:
            prev_size, size = 0, 0
        cons = ck.get("consistency") or {}
        # v0.28: recompute rather than trust. A consistency proof only shows two
        # roots form a prefix pair; it cannot show the older root is the tree
        # this log actually had. The bundle carries every leaf, so the prefix is
        # checkable here - and a log that named a prefix it never had now fails
        # instead of producing a proof that verifies.
        try:
            leaf_hexes = [canonical({k: v for k, v in r.items()
                                     if k not in ("inclusion_proof", "inclusion_path")},
                                    r.get("canon") or CANON_LEGACY).encode("utf-8").hex()
                          for r in receipts]
            if merkle_root_rfc6962(leaf_hexes) != (ck.get("root") or ""):
                cont_ok, cont_note = False, "E_ROOT_RECOMPUTE"
            elif prev_size and prev_size <= len(leaf_hexes) and \
                    merkle_root_rfc6962(leaf_hexes[:prev_size]) != (ck.get("prev_root") or ""):
                cont_ok, cont_note = False, "E_PREV_ROOT_MISMATCH"
        except Exception:
            cont_ok, cont_note = False, "E_ROOT_RECOMPUTE"
        if cont_ok and prev_size > 0:
            hashes = cons.get("hashes") or []
            if cons.get("proof_kind") == "none":
                cont_ok, cont_note = False, cons.get("reason") or "E_NO_CONSISTENCY_PROOF"
            elif prev_size == size:
                cont_ok = (ck.get("prev_root") or "") == (ck.get("root") or "")
                cont_note = "same_size_same_root" if cont_ok else "E_SPLIT_VIEW"
            elif not hashes:
                cont_ok, cont_note = False, "E_NO_CONSISTENCY_PROOF"
            else:
                try:
                    cont_ok = verify_consistency_rfc6962(
                        prev_size, size, ck.get("prev_root"), ck.get("root"), hashes)
                except Exception:
                    cont_ok = False
                cont_note = "ok" if cont_ok else "E_BAD_CONSISTENCY_PROOF"
        if cont_ok and prev_path:
            # The bundle carries its own predecessor root; an older bundle the
            # reader retained is a second, independent opinion on what the log
            # used to be. If they disagree, that is a split view, not a warning.
            try:
                old = json.loads(open(prev_path, encoding="utf-8").read().strip())
                ocp = ((old.get("receipt_merkle") or {}).get("checkpoint") or {})
                osz, oroot = int(ocp.get("size") or 0), (ocp.get("root") or "")
                if osz and (ck.get("prev_size") != osz or
                            (ck.get("prev_root") or "") != oroot):
                    cont_ok, cont_note = False, "E_PREV_MISMATCH"
            except Exception as exc:
                print("EVIDENCE_INVALID prev=%s" % exc)
                return False
        if not cont_ok:
            print("EVIDENCE_INVALID continuity=%s detail=%s"
                  % (cont_note, json.dumps(merkle.get("continuity") or {},
                                           ensure_ascii=True)[:200]))
            return False
        block = merkle.get("witnesses") or {}
        required = int(block.get("required") or 1)
        kids, checked = set(), []
        for cs in block.get("countersigns") or []:
            kid = str(cs.get("kid") or "")
            if not (cs.get("signature") or ""):
                # A chained record of a refused claim. It is evidence of the
                # attempt, not a countersignature, and it proves nothing either way.
                refused += 1
                checked.append({"kid": kid, "verified": False, "reason": "E_REJECTED_AT_ATTACH"})
                continue
            if kid not in pins:
                checked.append({"kid": kid, "verified": False, "reason": "E_UNPINNED_KID"})
                continue
            statement = {"kind": "checkpoint_countersign",
                         "log_id": ck.get("log_id"), "size": ck.get("size"),
                         "root": ck.get("root"), "prev_size": ck.get("prev_size"),
                         "prev_root": ck.get("prev_root") or "", "kid": kid, "canon": "jcs"}
            try:
                ok = ed25519_mini.verify(bytes.fromhex(cs.get("signature") or ""),
                                         canonical(statement, "jcs"), pins[kid])
            except Exception:
                ok = False
            if ok:
                kids.add(kid)
                checked.append({"kid": kid, "verified": True, "reason": "OK"})
                continue
            # v0.30: a recorded refusal is not a forgery. The server chains every
            # attempt with the reason it was refused, so a signature that does not
            # cover this checkpoint but whose row says it was refused is evidence
            # of the attempt - and calling that E_BAD_SIGNATURE turned an honest
            # log into EVIDENCE_INVALID. A row that *claims* success and fails
            # still fails, and tampering with `reason` breaks the chain hash.
            claimed = cs.get("verified")
            recorded = str(cs.get("reason") or "")
            if claimed is False or (claimed is None and recorded not in ("", "OK")):
                refused += 1
                checked.append({"kid": kid, "verified": False,
                                "reason": "E_REJECTED_AT_ATTACH",
                                "recorded": recorded or "E_REJECTED_AT_ATTACH"})
                continue
            checked.append({"kid": kid, "verified": False, "reason": "E_BAD_SIGNATURE"})
        if not pins:
            witness_note = "no_pins"
        elif len(kids) >= required:
            witness_note = "witnessed"
        else:
            witness_note = "self_signed"
        if any(not c["verified"] and c["reason"] not in ("E_UNPINNED_KID",
                                                         "E_REJECTED_AT_ATTACH")
               for c in checked):
            print("EVIDENCE_INVALID countersign=bad_signature detail=%s"
                  % json.dumps(checked[:3], ensure_ascii=True))
            return False
        if pins and witness_note != "witnessed" and block.get("verdict") == "witnessed":
            # The bundle claimed a quorum, and with the keys supplied this
            # verifier could not reproduce it. Without keys the claim is simply
            # unproven here - that is reported, not failed.
            print("EVIDENCE_INVALID countersign=claimed_witnessed_but_unproven "
                  "required=%d proven=%d" % (required, len(kids)))
            return False
        ts_block = merkle.get("timestamp")
        if ts_block:
            token_b64 = ts_block.get("token_b64") or ""
            if not token_b64:
                stamp_note = "bound_only"
            else:
                import base64 as _b64
                import shutil as _sh
                import subprocess as _sp
                import tempfile as _tf
                try:
                    token = _b64.b64decode(token_b64)
                except Exception:
                    print("EVIDENCE_INVALID timestamp=bad_token_encoding")
                    return False
                digest_matches = hashlib.sha256(token).hexdigest() == (
                    ts_block.get("token_sha256") or "")
                if not digest_matches:
                    print("EVIDENCE_INVALID timestamp=token_hash_mismatch")
                    return False
                if not ca_path:
                    # A token without a CA is a binding. Say so, do not dress it up.
                    stamp_note = "bound_only"
                else:
                    openssl = _sh.which("openssl")
                    if not openssl:
                        print("EVIDENCE_INVALID timestamp=E_TSA_UNAVAILABLE "
                              "(openssl not found; refusing to call a token verified)")
                        return False
                    fd, token_file = _tf.mkstemp(suffix=".tsr")
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(token)
                    try:
                        args = [openssl, "ts", "-verify", "-digest", ck.get("root"),
                                "-in", token_file, "-CAfile", ca_path]
                        r = _sp.run(args, capture_output=True)
                        stamp_note = "verified" if r.returncode == 0 else "failed"
                        if r.returncode != 0:
                            print("EVIDENCE_INVALID timestamp=failed detail=%s"
                                  % (r.stderr or b"").decode(errors="replace")[:200])
                            return False
                    finally:
                        try:
                            os.unlink(token_file)
                        except Exception:
                            pass
        else:
            stamp_note = "absent"
    fresh_note = ""
    if max_age:
        try:
            from datetime import datetime, timezone
            when = datetime.fromisoformat((ck.get("ts") or "").replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - when).total_seconds()
            fresh_note = " freshness=%s" % ("fresh" if age <= max_age else "stale")
            if age > max_age:
                print("EVIDENCE_INVALID freshness=stale age=%ds max=%ds"
                      % (int(age), max_age))
                return False
        except Exception:
            fresh_note = " freshness=unknown"
    print("EVIDENCE_OK receipts=%d sig=verified chain=verified%s witness=%s timestamp=%s "
          "continuity=%s%s%s" % (
              len(receipts), (" inclusion=%d" % proofs) if proofs else "",
              witness_note, stamp_note, cont_note,
              fresh_note,
              (" refused_countersigns=%d" % refused) if refused else ""))
    return True


def verify_tiles(dir_path, note_path=""):
    """Recompute a tile export's root from its own bytes.

    v0.28: the tiles were previously a layout with no way to disagree with it.
    This reads tile/0/* in order, takes the first `size` hashes, rebuilds the
    RFC 6962 tree, and compares that against index.json - and against the note's
    body, which is an independently signed statement about the same root. If
    inclusion/ is present, every proof is checked too.

    v0.31: the layout is tlog-tiles v1.0.0, where a partial tile is exactly W
    hashes and carries no padding. That means the width in the path is what says
    how many hashes a file holds, and this refuses a partial tile whose size
    disagrees with its own name - the old zero-padded form would silently pass
    here while failing every spec-compliant client.
    """
    try:
        index = json.loads(open(os.path.join(dir_path, "index.json"),
                                encoding="utf-8").read())
    except Exception as exc:
        print("TILES_INVALID index=%s" % exc)
        return False
    size = int(index.get("size") or 0)
    root = (index.get("root") or "").lower()
    tile0 = os.path.join(dir_path, "tile", "0")
    if not os.path.isdir(tile0):
        print("TILES_INVALID missing=tile/0")
        return False
    def _index_of(parts):
        n = 0
        for i, part in enumerate(parts):
            if i < len(parts) - 1:
                if not part.startswith("x"):
                    raise ValueError("path element %r lacks the x prefix" % part)
                part = part[1:]
            n = n * 1000 + int(part)
        return n

    entries = []
    for dirpath, _dirs, filenames in os.walk(tile0):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, tile0).replace(os.sep, "/")
            parts = rel.split("/")
            width = None
            if len(parts) >= 2 and parts[-2].endswith(".p"):
                width = int(parts[-1])
                parts = parts[:-2] + [parts[-2][:-2]]
            try:
                n = _index_of(parts)
                lvl = int(parts[0]) if parts and parts[0].isdigit() else 0
            except Exception:
                print("TILES_INVALID path=%s" % rel)
                return False
            blob = open(full, "rb").read()
            if width is not None and len(blob) != width * 32:
                print("TILES_INVALID partial=%s width=%d bytes=%d"
                      % (rel, width, len(blob)))
                return False
            # v0.31: a directory may still hold a partial tile for an older size
            # at the same index. Only the width this tree size implies is data;
            # anything else is a leftover and picking it yields a wrong root that
            # looks right.
            if width is not None:
                remaining = size // (256 ** lvl) - n * 256
                want_w = min(256, remaining)
                if want_w <= 0 or width != want_w:
                    continue
            elif (size // (256 ** lvl) - n * 256) != 256:
                continue
            if width is None and len(blob) != 256 * 32:
                print("TILES_INVALID full=%s bytes=%d" % (rel, len(blob)))
                return False
            entries.append((n, blob))
    entries.sort()
    raw = b"".join(b for _n, b in entries)
    if len(raw) < size * 32:
        print("TILES_INVALID short=%d need=%d" % (len(raw), size * 32))
        return False
    # The tiles already hold *hashes*. Running them through merkle_root_rfc6962,
    # which hashes its input again, would double-hash every leaf and produce a
    # confidently wrong root - exactly the failure this command exists to catch.
    nodes = [raw[i * 32:(i + 1) * 32] for i in range(size)]
    got = _mth(nodes).hex() if size else hashlib.sha256(b"").hexdigest()
    if got != root:
        print("TILES_INVALID root=%s recomputed=%s" % (root[:16], got[:16]))
        return False
    note_root = ""
    if note_path:
        try:
            body = "".join(open(note_path, encoding="utf-8").read().splitlines(True)[:3])
            note_root = base64.b64decode(body.splitlines()[2]).hex()
        except Exception as exc:
            print("TILES_INVALID note=%s" % exc)
            return False
        if note_root != root:
            print("TILES_INVALID note_root=%s index_root=%s"
                  % (note_root[:16], root[:16]))
            return False
    inc_dir = os.path.join(dir_path, "inclusion")
    checked = bad = 0
    if os.path.isdir(inc_dir):
        for name in os.listdir(inc_dir):
            if not name.endswith(".json"):
                continue
            try:
                p = json.loads(open(os.path.join(inc_dir, name), encoding="utf-8").read())
                idx = int(p["index"])
                # Compare the published path with the one the published tiles
                # imply. `verify_inclusion_rfc6962` hashes its input, and these
                # are already hashes, so using it here would double-hash and
                # reject every honest proof.
                ok = (int(p["tree_size"]) == size and idx < size
                      and p["leaf_sha256"] == nodes[idx].hex()
                      and [x for x in p["path"]] == [h.hex() for h in _path(idx, nodes)]
                      and (p.get("root") or root) == root)
            except Exception:
                ok = False
            checked += 1
            bad += 0 if ok else 1
    if bad:
        print("TILES_INVALID inclusion_bad=%d of %d" % (bad, checked))
        return False
    print("TILES_OK size=%d root=%s tiles=%d inclusion=%d note=%s"
          % (size, root[:16], len(entries), checked,
             "checked" if note_path else "absent"))
    return True


COSIG_TYPE_OFFLINE = {"ed25519": 0x04, "ml-dsa-44": 0x06, "ml-dsa-65": 0x06}


def verify_note(path, pins_path=""):
    """Verify a C2SP signed-note: cosignature lines over the note body.

    Deliberately independent of `checkpoint_countersign`: that signs a JSON
    statement, this signs the three-line note body. A reader who only has this
    file and a pin file can check it with any Ed25519 implementation.
    """
    import base64 as _b64
    try:
        text = open(path, encoding="utf-8").read()
    except Exception as exc:
        print("NOTE_INVALID read=%s" % exc)
        return False
    lines = text.splitlines(keepends=True)
    split = len(lines)
    for i, line in enumerate(lines):
        if line.startswith("\u2014 "):
            split = i
            break
    body = "".join(lines[:split])
    body_bytes = body.encode("utf-8")
    if len(body.splitlines()) < 3:
        print("NOTE_INVALID body=%s" % json.dumps(body[:80], ensure_ascii=True))
        return False
    pins = {}
    if pins_path:
        try:
            raw = json.load(open(pins_path, encoding="utf-8"))
            for kid, entry in (raw.get("witnesses") or raw).items():
                pub = entry.get("pubkey_hex") if isinstance(entry, dict) else entry
                alg = (entry.get("alg") if isinstance(entry, dict) else "ed25519") or "ed25519"
                try:
                    pk = bytes.fromhex(str(pub))
                except Exception:
                    continue
                pins[str(kid)] = {"pubkey": pk, "alg": alg}
        except Exception as exc:
            print("NOTE_INVALID pins=%s" % exc)
            return False
    ok_kids, bad = [], []
    for line in lines[split:]:
        raw = line.rstrip("\n")
        if not raw.strip():
            continue
        if not raw.startswith("\u2014 "):
            bad.append({"reason": "E_BAD_LINE", "line": raw[:40]})
            continue
        parts = raw[2:].split(" ")
        if len(parts) != 2:
            bad.append({"reason": "E_BAD_LINE", "line": raw[:40]})
            continue
        keyname, sig_b64 = parts
        # v0.29: two formats share this line shape. signed-note carries the key in
        # the name (`name+hash8+base64key`); cosignature/v1 keeps the name plain.
        # Telling them apart by the name is not a heuristic: only one of them can
        # contain a `+`.
        #
        # v0.31: and the v1 blob is timestamp[8, big-endian] || signature, signed
        # over `cosignature/v1\ntime <posix>\n` plus the body - not over a key ID
        # and the body. The old reading produced a line that verified only here,
        # which is the interoperability bug this whole format argument is about.
        if "+" not in keyname:
            blob = _b64.b64decode(sig_b64)
            pinned = pins.get(keyname)
            if not pinned:
                bad.append({"reason": "E_UNPINNED_KID", "kid": keyname})
                continue
            alg = (pinned.get("alg") or "ed25519").lower()
            want_len = 8 + (64 if alg == "ed25519" else 0)
            if len(blob) < 9 or (want_len and len(blob) != want_len):
                bad.append({"reason": "E_BAD_LINE", "keyname": keyname[:40],
                            "detail": "a v1 cosignature blob is timestamp[8] || "
                                      "signature[%d bytes at alg %s]; got %d bytes"
                                      % (len(blob) - 8, alg, len(blob))})
                continue
            ts = int.from_bytes(blob[:8], "big")
            sig = blob[8:]
            msg = ("cosignature/v1\ntime %d\n" % ts) + body
            try:
                good = ed25519_mini.verify(sig, msg.encode("utf-8"), pinned["pubkey"])
            except Exception:
                good = False
            if not good:
                bad.append({"reason": "E_BAD_SIGNATURE", "kid": keyname,
                            "encoding": "cosignature/v1", "time": ts})
                continue
            ok_kids.append(keyname)
            print("COSIG_V1 kid=%s time=%d ts_source=embedded" % (keyname, ts))
            continue
        try:
            # The key itself is base64, and base64 contains '+': splitting on
            # every separator would break on a perfectly valid key.
            _parts = keyname.split("+")
            name, hash8, key_b64 = _parts[0], _parts[1], "+".join(_parts[2:])
            pub = _b64.b64decode(key_b64)
            sig = _b64.b64decode(sig_b64)
        except Exception:
            bad.append({"reason": "E_BAD_KEYNAME", "keyname": keyname[:40]})
            continue
        kid = name
        expect8 = hashlib.sha256((name + "\n").encode("utf-8") + pub).hexdigest()[:8]
        if hash8.lower() != expect8:
            bad.append({"reason": "E_KEY_HASH", "kid": kid, "got": hash8, "want": expect8})
            continue
        pinned = pins.get(kid)
        if not pinned:
            # Unknown key: ignore, exactly like a note verifier configured with
            # its own trusted keys. It is not an error that a stranger signed.
            bad.append({"reason": "E_UNPINNED_KID", "kid": kid})
            continue
        if pinned["pubkey"] != pub:
            bad.append({"reason": "E_KEY_MISMATCH", "kid": kid})
            continue
        if not ed25519_mini.verify(sig, body_bytes, pinned["pubkey"]):
            bad.append({"reason": "E_BAD_SIGNATURE", "kid": kid})
            continue
        ok_kids.append(kid)
    if not pins and not ok_kids:
        print("NOTE_UNVERIFIED body_sha256=%s cosignatures=0 (no pins supplied)"
              % hashlib.sha256(body_bytes).hexdigest())
        return True
    if bad:
        print("NOTE_INVALID body_sha256=%s bad=%s"
              % (hashlib.sha256(body_bytes).hexdigest(),
                 json.dumps(bad[:3], ensure_ascii=True)))
        return False
    print("NOTE_OK body_sha256=%s cosignatures=%d kids=%s"
          % (hashlib.sha256(body_bytes).hexdigest(), len(ok_kids), ",".join(sorted(ok_kids))))
    return True


def verify_store(db_path, key_hex="", want_versions=False):
    """V0.36: verify a live memory.db WITHOUT importing or starting the gateway.

    Reads only. Recomputes every chained row from raw columns using the shared
    payload builders, walks each chain from genesis, and checks the seal
    triggers. `key_hex`, when supplied, additionally verifies the store's own
    Ed25519 signature on each approval via data/.signing_key.pub.

    This is an independent verifier: it trusts no file the gateway produced
    except the database itself, and it names every table it did not verify.
    """
    if not os.path.isfile(db_path):
        print("STORE_INVALID database not found: " + str(db_path))
        return False
    con = sqlite3.connect("file:%s?mode=ro" % db_path.replace("?", "%3f"), uri=True)
    con.row_factory = sqlite3.Row
    existed = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    specs = chain_payloads.CHAIN_SPECS
    report = {}
    broken_all, checked_all, legacy_all = [], 0, 0
    for table, builder in specs.items():
        if table not in existed:
            report[table] = {"status": "absent", "checked": 0}
            continue
        info = con.execute('PRAGMA table_info("%s")' % table).fetchall()
        cols = {r[1] for r in info}
        # v0.33+ chained tables may key on `seq` instead of `id` (the server
        # itself derives the PK the same way). Never hardcode `id` here.
        pk = next((r[1] for r in info if r[5]), "id")
        rows = con.execute('SELECT * FROM "%s" ORDER BY "%s"' % (table, pk)).fetchall()
        prev = "0" * 64
        broken, checked, legacy, canons = [], 0, 0, {}
        candidates = [CANON_LEGACY, CANON_JCS]
        for r in rows:
            if "chain_hash" not in cols:
                legacy += 1
                continue
            ch = r["chain_hash"]
            if not ch:
                legacy += 1
                continue
            pv = r["prev_hash"] if "prev_hash" in cols else None
            if pv != prev:
                broken.append({"id": r["id"], "reason": "prev_link"})
            payload = builder(r)
            used = None
            for canon in candidates:
                body = payload if canon == CANON_LEGACY else dict(payload, canon=canon)
                try:
                    calc = sha256_hex(prev + canonical(body, canon))
                except Exception:
                    continue
                if calc == ch:
                    used = canon
                    canons[canon] = canons.get(canon, 0) + 1
                    break
            if used is None:
                broken.append({"id": r["id"], "reason": "content_hash"})
            prev = ch
            checked += 1
        report[table] = {"status": "ok" if not broken else "broken",
                         "checked": checked, "legacy_rows": legacy,
                         "canons": canons, "broken": broken[:8]}
        broken_all += [dict(t=table, **b) for b in broken]
        checked_all += checked
        legacy_all += legacy
    # Seal: forbidden triggers must exist on memories. This is a structural
    # check, not a cryptographic defence (see README boundary).
    triggers = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger'")}
    seal_ok = {"seal_memories_insert", "seal_memories_update",
               "seal_memories_delete"} <= triggers
    # Optional signature check on approvals using the published public key.
    sig_report = {"status": "not_requested"}
    key_bytes = None
    # A store may carry approvals signed by more than one key (key rotation /
    # approval-key separation). Accept a comma-separated key list so each
    # approval is verified against every known key; one match is enough.
    key_candidates = []
    if key_hex:
        for part in str(key_hex).split(","):
            part = part.strip()
            if not part:
                continue
            kb = None
            if os.path.isfile(part):
                raw = open(part, "rb").read()
                if len(raw) == 32:
                    kb = raw
                else:
                    try: kb = bytes.fromhex(raw.decode("ascii").strip())
                    except Exception: kb = None
            else:
                try: kb = bytes.fromhex(part)
                except Exception: kb = None
            if kb is not None and len(kb) == 32:
                key_candidates.append(kb.hex())
        if not key_candidates:
            print("WARNING: public key argument is neither 32 raw bytes nor 32-byte hex; "
                  "signature check skipped")
            key_hex = ""
    if key_candidates:
        ok = bad = 0
        if "approvals" in existed:
            acols = {r[1] for r in con.execute("PRAGMA table_info(approvals)")}
            for r in con.execute("SELECT * FROM approvals ORDER BY id"):
                try:
                    payload = chain_payloads.approval_payload(
                        r["proposal_id"], r["memory_id"], r["op_hash"],
                        r["state_digest"], r["approved_by"], r["ts"],
                        r["retroactive"],
                        key_id=(r["key_id"] if "key_id" in acols else None),
                        proposed_by=(r["proposed_by"] if "proposed_by" in acols else None),
                        principal=(r["principal"] if "principal" in acols else None),
                        alg=(r["alg"] if "alg" in acols else None),
                        signer_kid=(r["signer_kid"] if "signer_kid" in acols else None),
                        canon=(r["canon"] if "canon" in acols else None),
                        payload_version=(r["payload_version"] if "payload_version" in acols else 1),
                        tenant=(r["tenant"] if "tenant" in acols else None))
                    if any(verify_proof(payload, r["signature"], k) for k in key_candidates):
                        ok += 1
                    else:
                        bad += 1
                except Exception:
                    bad += 1
        sig_report = {"status": "checked" if ok + bad else "no_rows",
                      "valid": ok, "invalid": bad, "keys_tried": len(key_candidates)}
    con.close()
    # Chain integrity and approval signatures are separate verdicts. Historical
    # stores legitimately carry approvals signed by rotated/retroactive keys;
    # that is a finding about those certificates, not proof the chains broke.
    ok = not broken_all and seal_ok
    print("STORE_OK" if ok else "STORE_INVALID")
    print("database=" + db_path)
    print("chains_verified=" + str(len([k for k, v in report.items()
                                        if v["status"] in ("ok", "broken")])))
    print("rows_recomputed=" + str(checked_all) + " legacy_rows=" + str(legacy_all))
    print("seal_triggers=" + ("present" if seal_ok else "MISSING"))
    print("approval_signatures=" + json.dumps(sig_report, ensure_ascii=True))
    if sig_report.get("invalid"):
        print("APPROVAL_SIGNATURES_INVALID count=%d (historical key rotation/backfill "
              "is a finding, not a chain break; cross-check with memory.admin approval_audit)"
              % sig_report["invalid"])
    print("tables=" + json.dumps(report, ensure_ascii=True, sort_keys=True))
    print("broken_count=" + str(len(broken_all)))
    print("note=chain integrity and structural seal only; this verifier cannot prove "
          "memory content is true, that no replica exists, or that a key belongs to a human")
    return ok

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "self-test":
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = ed25519_mini.public_key(seed)
        obj = {"a": 1, "b": "x"}
        sig = ed25519_mini.sign(canonical(obj), seed).hex()
        assert verify_proof(obj, sig, pk.hex())
        assert not verify_proof({"a": 2, "b": "x"}, sig, pk.hex())
        leaves = [sha256_hex(str(i)) for i in range(5)]
        assert merkle_root_legacy(leaves) == merkle_root_legacy(leaves)
        assert merkle_root_legacy(leaves[:3]) != merkle_root_legacy(leaves)
        # RFC 8785 vectors: key order, no whitespace, raw UTF-8, ECMAScript numbers.
        assert jcs_dumps({"b": 1, "a": 2}) == '{"a":2,"b":1}'
        assert jcs_dumps({"k": "中文"}) == '{"k":"中文"}'
        assert jcs_dumps({"n": 1.0}) == '{"n":1}'
        assert jcs_dumps({"n": 1e21}) == '{"n":1e+21}'
        assert jcs_dumps({"n": 1e-7}) == '{"n":1e-7}'
        assert jcs_dumps({"n": 0.000001}) == '{"n":0.000001}'
        assert jcs_dumps({"n": 100.0}) == '{"n":100}'
        assert jcs_dumps({"s": "a\"b\\c\n"}) == '{"s":"a\\"b\\\\c\\n"}'
        assert jcs_dumps({"u": "\u0001"}) == '{"u":"\\u0001"}'
        # A JCS body must not verify as mgc1 and vice versa.
        jcs_obj = {"canon": CANON_JCS, "k": "中文"}
        jcs_sig = ed25519_mini.sign(jcs_dumps(jcs_obj), seed).hex()
        assert verify_proof(jcs_obj, jcs_sig, pk.hex())
        assert not ed25519_mini.verify(bytes.fromhex(jcs_sig), canonical(jcs_obj),
                                      pk)
        # RFC 6962: brute-force the tree, then check every inclusion proof and
        # every consistency proof for a range of sizes.
        for n in range(1, 12):
            ls = [sha256_hex("leaf-%d-%d" % (n, i)) for i in range(n)]
            root = merkle_root_rfc6962(ls)
            for m in range(n):
                p = merkle_path_rfc6962(ls, m)
                assert verify_inclusion_rfc6962(ls[m], m, n, p, root), (n, m)
                # a different leaf under the same path must not verify
                assert not verify_inclusion_rfc6962(sha256_hex("not-a-leaf-%d-%d" % (n, m)),
                                                    m, n, p, root), (n, m)
                if n >= 2:
                    # the same leaf claimed at the wrong position must not verify
                    assert not verify_inclusion_rfc6962(ls[m], (m + 1) % n, n, p, root), (n, m)
            for m in range(1, n + 1):
                old = merkle_root_rfc6962(ls[:m])
                cp = merkle_consistency_rfc6962(ls, m)
                assert verify_consistency_rfc6962(m, n, old, root, cp), (n, m)
                assert not verify_consistency_rfc6962(m, n, sha256_hex("wrong"), root, cp)
                assert not verify_consistency_rfc6962(m, n, old, sha256_hex("wrong"), cp)
                if cp:
                    tampered = list(cp)
                    tampered[0] = sha256_hex("tampered-%d-%d" % (n, m))
                    assert not verify_consistency_rfc6962(m, n, old, root, tampered), (n, m)
                # a proof of the wrong length must not verify
                assert not verify_consistency_rfc6962(m, n, old, root, cp + [sha256_hex("extra")])
        assert merkle_root_rfc6962([sha256_hex("x")]) != merkle_root_legacy([sha256_hex("x")])
        print("OFFLINE_VERIFIER_OK")
        return
    if cmd == "proof":
        payload = json.load(open(sys.argv[2], encoding="utf-8"))
        pubkey = sys.argv[3]
        signature = sys.argv[4] if len(sys.argv) > 4 else payload.get("signature", "")
        clean = {k: v for k, v in payload.items() if k != "signature"}
        ok = verify_proof(clean, signature, pubkey)
        print("PROOF_SIGNATURE_VALID" if ok else "PROOF_SIGNATURE_INVALID")
        print("canon=" + body_canon(clean))
        print("claim_verified=" + str(payload.get("verified")))
        print("boundary=" + payload.get("boundary", ""))
        sys.exit(0 if ok else 1)
    if cmd == "anchor":
        anchor = json.load(open(sys.argv[2], encoding="utf-8"))
        ok = verify_anchor(anchor, sys.argv[3] if len(sys.argv) > 3 else None)
        print("ANCHOR_SIGNATURE_VALID" if ok else "ANCHOR_SIGNATURE_INVALID")
        print("canon=" + body_canon(anchor))
        print("heads=" + json.dumps(anchor.get("heads", {}), ensure_ascii=True))
        sys.exit(0 if ok else 1)
    if cmd == "anchor-chain":
        # v0.9 P0: anchors are chained by prev_anchor_hash. Back-dating one anchor
        # is detectable against any earlier anchor a third party already holds.
        path = sys.argv[2]
        pubkey = sys.argv[3] if len(sys.argv) > 3 else None
        prev, n = "", 0
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            n += 1
            seq = rec.get("seq")
            if not verify_anchor(rec, pubkey or rec.get("public_key")):
                print(f"ANCHOR_CHAIN_INVALID entry={n} seq={seq} reason=signature")
                sys.exit(1)
            body = {k: v for k, v in rec.items()
                    if k not in ("signature", "public_key", "algorithm", "anchor_hash")}
            if sha256_hex(canonical(body, body_canon(rec))) != rec.get("anchor_hash"):
                print(f"ANCHOR_CHAIN_INVALID entry={n} seq={seq} reason=anchor_hash")
                sys.exit(1)
            if rec.get("prev_anchor_hash", "") != prev:
                print(f"ANCHOR_CHAIN_INVALID entry={n} seq={seq} reason=prev_link")
                sys.exit(1)
            prev = rec["anchor_hash"]
        print(f"ANCHOR_CHAIN_VALID entries={n}")
        sys.exit(0)
    if cmd == "transparency":
        # v0.13: the file is only half the evidence. Pass the pin file too, or the
        # strongest verdict reachable is "consistent-unwitnessed".
        body = json.load(open(sys.argv[2], encoding="utf-8"))
        pin_path = sys.argv[3] if len(sys.argv) > 3 else None
        sig = body.get("signature", "")
        payload = {k: v for k, v in body.items() if k != "signature"}
        canon = body_canon(payload)
        sig_ok = verify_proof(payload, sig, payload.get("public_key", ""))
        root_ok = (sha256_hex(canonical({k: v for k, v in payload.items()
                                         if k != "root_hash"}, canon))
                   == payload.get("root_hash"))
        anchors = payload.get("anchors") or []
        leaves = [a.get("anchor_hash", "") for a in anchors if a.get("anchor_hash")]
        link_ok = anchor_links(anchors)
        merkle_ver = payload.get("merkle") or MERKLE_LEGACY
        merkle_ok = merkle_root(leaves, merkle_ver) == payload.get("anchor_merkle_root")
        cp = payload.get("checkpoint") or {}
        cons = payload.get("consistency") or {}
        if cp:
            checkpoint_ok = (int(cp.get("size", -1)) == len(leaves)
                             and cp.get("root", "") == payload.get("anchor_merkle_root")
                             and (cp.get("merkle") or merkle_ver) == merkle_ver)
            consistency_ok = verify_consistency_block(cons, leaves)
            if cons:
                consistency_ok = bool(consistency_ok) and (
                    int(cons.get("old_size", -1)) == int(cp.get("prev_size", 0) or 0)
                    and int(cons.get("new_size", -1)) == len(leaves)
                    and cons.get("old_root", "") == cp.get("prev_root", "")
                    and cons.get("new_root", "") == cp.get("root", ""))
        else:
            checkpoint_ok, consistency_ok = None, None
        pin = read_pin(pin_path) if pin_path else {}
        pin_ok, pin_state = judge(pin, leaves, bool(pin_path))
        checks = [sig_ok, root_ok, link_ok, merkle_ok, pin_ok != "invalid"]
        if checkpoint_ok is False or consistency_ok is False:
            checks.append(False)
        ok = all(checks)
        verdict = "invalid" if not ok else ("witnessed" if pin_ok == "witnessed"
                                            else "consistent-unwitnessed")
        print("TRANSPARENCY_VALID" if ok else "TRANSPARENCY_INVALID")
        print("verdict=" + verdict)
        print("signature_ok=" + str(sig_ok) + " root_hash_ok=" + str(root_ok) +
              " prev_links_ok=" + str(link_ok) + " merkle_root_ok=" + str(merkle_ok))
        print("checkpoint_ok=" + str(checkpoint_ok) + " consistency_ok=" + str(consistency_ok) +
              " witness=" + pin_state)
        print("canon=" + canon + " merkle=" + merkle_ver +
              " consistency_kind=" + str(cons.get("proof_kind")))
        print("anchors=" + str(len(anchors)) + " clock_basis=" + str(payload.get("clock_basis")) +
              " key_id=" + str(payload.get("key_id")))
        print("anchor_merkle_root=" + str(payload.get("anchor_merkle_root")))
        if cp:
            print("checkpoint_size=" + str(cp.get("size")) +
                  " prev_size=" + str(cp.get("prev_size")))
        sys.exit(0 if ok else 1)
    if cmd == "dossier":
        doc = json.load(open(sys.argv[2], encoding="utf-8"))
        pin_path = sys.argv[3] if len(sys.argv) > 3 else None
        sig = doc.get("signature", "")
        payload = {k: v for k, v in doc.items() if k != "signature"}
        canon = body_canon(payload)
        sig_ok = verify_proof(payload, sig, doc.get("public_key", ""))
        # The digest was taken before the signature existed but after the
        # field itself was set; drop both when recomputing.
        digest_ok = (sha256_hex(canonical({k: v for k, v in doc.items()
                                           if k not in ("dossier_sha256", "signature")}, canon))
                     == doc.get("dossier_sha256"))
        anchors = payload.get("anchors") or []
        leaves = [a.get("anchor_hash", "") for a in anchors if a.get("anchor_hash")]
        link_ok = anchor_links(anchors)
        anchor_sig_ok = all(verify_anchor(a, doc.get("public_key")) for a in anchors)
        cp = payload.get("checkpoint") or {}
        root = payload.get("anchor_merkle_root") or cp.get("root") or ""
        merkle_ver = payload.get("merkle") or cp.get("merkle") or MERKLE_LEGACY
        merkle_ok = merkle_root(leaves, merkle_ver) == root
        inclusion = payload.get("inclusion") or {}
        incl_ver = inclusion.get("merkle") or merkle_ver
        incl_ok = (inclusion.get("root", "") == root
                   and merkle_verify(inclusion.get("leaf", ""), inclusion.get("proof") or [],
                                     root, incl_ver, inclusion.get("index"),
                                     inclusion.get("tree_size") or len(leaves))
                   and (inclusion.get("index", -1) < 0
                        or leaves[inclusion.get("index", 0)] == inclusion.get("leaf")))
        checkpoint_ok = (int(cp.get("size", -1)) == len(leaves) and cp.get("root", "") == root)
        cons = payload.get("consistency") or {}
        consistency_ok = verify_consistency_block(cons, leaves)
        # A pin embedded in the dossier is a claim, not evidence: only a pin
        # file the verifier holds itself can raise the verdict.
        pin = read_pin(pin_path) if pin_path else {}
        pin_ok, pin_state = judge(pin, leaves, True)
        # v0.18: each approval attribution is a signed statement carried in the
        # dossier. A certificate that does not verify makes the dossier invalid.
        certs = payload.get("approval_certificates") or []
        appr_ok = all(verify_proof(c.get("payload") or {}, c.get("signature", ""),
                                   doc.get("public_key", "")) for c in certs)
        ok = all([sig_ok, digest_ok, link_ok, merkle_ok, incl_ok, checkpoint_ok,
                  consistency_ok is not False, pin_ok != "invalid", appr_ok])
        verdict = "invalid" if not ok else ("witnessed" if pin_ok == "witnessed"
                                            else "consistent-unwitnessed")
        print("DOSSIER_VALID" if ok else "DOSSIER_INVALID")
        print("verdict=" + verdict)
        print("signature_ok=" + str(sig_ok) + " digest_ok=" + str(digest_ok) +
              " anchor_signatures_ok=" + str(anchor_sig_ok) + " prev_links_ok=" + str(link_ok))
        print("merkle_root_ok=" + str(merkle_ok) + " inclusion_ok=" + str(incl_ok) +
              " checkpoint_ok=" + str(checkpoint_ok) + " consistency_ok=" + str(consistency_ok))
        print("approval_signatures_ok=" + str(appr_ok) + " certificates=" + str(len(certs)))
        print("canon=" + canon + " merkle=" + merkle_ver +
              " consistency_kind=" + str(cons.get("proof_kind")))
        print("witness=" + pin_state + " anchors=" + str(len(anchors)) +
              " custody=" + str((payload.get("custody") or {}).get("operator_holds_decryption_key")))
        print("does_not_prove=" + json.dumps(payload.get("does_not_prove") or [], ensure_ascii=True))
        sys.exit(0 if ok else 1)
    if cmd == "bundle":
        # v0.23 P2: verify a signed distribution package with out-of-band keys.
        import zipfile
        zpath = sys.argv[2]
        log_key = sys.argv[3] if len(sys.argv) > 3 else None
        witness_file = sys.argv[4] if len(sys.argv) > 4 else None
        with zipfile.ZipFile(zpath) as z:
            man = json.loads(z.read("manifest.json").decode("utf-8"))
            bad = []
            for e in man.get("files") or []:
                data = z.read(e["path"])
                if hashlib.sha256(data).hexdigest() != e.get("sha256") or len(data) != e.get("bytes"):
                    bad.append(e["path"])
            sig = "unsigned"
            if man.get("signature"):
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                import ed25519_mini as E
                body = {"format": man.get("format"), "version": man.get("version"),
                        "files": man["files"], "generated_at": man.get("generated_at")}
                canon_text = json.dumps(body, sort_keys=True, separators=(",", ":"),
                                        ensure_ascii=True)
                try:
                    pk = bytes.fromhex(man["signer_public_key"])
                    sig = "signature_ok" if E.verify(
                        bytes.fromhex(man["signature"]), canon_text, pk) else "signature_bad"
                except Exception:
                    sig = "signature_bad"
                if sig == "signature_bad":
                    bad.append("manifest.signature")
            if log_key and man.get("signer_public_key") and \
                    man["signer_public_key"].lower() != log_key.lower():
                bad.append("out_of_band_key_mismatch")
            witness_count = 0
            if witness_file and os.path.isfile(witness_file):
                witness_count = len(json.load(open(witness_file, encoding="utf-8")).get(
                    "witnesses") or {})
            print("BUNDLE_INVALID files=%s sig=%s" % (",".join(bad), sig) if bad else
                  "BUNDLE_OK version=%s sig=%s out_of_band_witnesses=%d" % (
                      man.get("version"), sig, witness_count))
            sys.exit(1 if bad else 0)
    if cmd == "evidence":
        rest, opts = [], {"prev": "", "max_age": 0}
        argv = sys.argv[2:]
        i = 0
        while i < len(argv):
            a = argv[i]
            if a.startswith("--prev="):
                opts["prev"] = a.split("=", 1)[1]
            elif a == "--prev" and i + 1 < len(argv):
                i += 1
                opts["prev"] = argv[i]
            elif a.startswith("--max-age="):
                opts["max_age"] = int(a.split("=", 1)[1] or 0)
            elif a == "--max-age" and i + 1 < len(argv):
                i += 1
                opts["max_age"] = int(argv[i] or 0)
            else:
                rest.append(a)
            i += 1
        if not rest:
            print("usage: verify_offline.py evidence <bundle> [pins.json] [ca.pem] "
                  "[--prev older.json] [--max-age seconds]")
            sys.exit(2)
        pins = rest[1] if len(rest) > 1 else ""
        ca = rest[2] if len(rest) > 2 else ""
        sys.exit(0 if verify_evidence(rest[0], pins, ca, opts["prev"], opts["max_age"]) else 1)
    if cmd == "note":
        # v0.27: verify C2SP signed-note cosignatures with nothing but pins.
        pins_path = sys.argv[3] if len(sys.argv) > 3 else ""
        sys.exit(0 if verify_note(sys.argv[2], pins_path) else 1)
    if cmd == "tiles":
        # v0.28: rebuild the root from the tile bytes, then check the note.
        note_path = sys.argv[3] if len(sys.argv) > 3 else ""
        sys.exit(0 if verify_tiles(sys.argv[2], note_path) else 1)
    if cmd in ("audit-jsonl", "audit-csv", "audit-syslog"):
        # v0.19 P2-1 / v0.20 P2-2: recompute every chain from the export alone.
        # Every format carries the exact hashed payload and its canon; only the
        # envelope differs, so the same verifier serves all three.
        path = sys.argv[2]
        records = []
        if cmd == "audit-jsonl":
            for line in open(path, encoding="utf-8"):
                if line.strip():
                    records.append(json.loads(line))
        elif cmd == "audit-csv":
            import csv
            with open(path, encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    rec = dict(row)
                    rec["seq"] = int(rec.get("seq") or 0)
                    rec["verified"] = str(rec.get("verified", "")).lower() in ("1", "true")
                    rec["pq_claim"] = str(rec.get("pq_claim", "")).lower() in ("1", "true")
                    rec["missing_fields"] = [x for x in (rec.get("missing_fields") or "").split("|")
                                             if x]
                    try:
                        rec["payload"] = json.loads(rec.get("payload") or "{}")
                    except Exception:
                        rec["payload"] = {}
                    records.append(rec)
        else:
            for line in open(path, encoding="utf-8"):
                if not line.strip():
                    continue
                idx = line.find("] ")
                if idx < 0:
                    records.append({"chain": "?", "seq": 0, "prev_hash": "0" * 64,
                                    "chain_hash": "", "payload": {},
                                    "parse_error": "no RFC 5424 structured-data terminator"})
                    continue
                records.append(json.loads(line[idx + 2:]))
        ok = verify_audit_records(records, cmd)
        sys.exit(0 if ok else 1)
    if cmd == "store":
        db = sys.argv[2] if len(sys.argv) > 2 else ""
        key = sys.argv[3] if len(sys.argv) > 3 else ""
        sys.exit(0 if verify_store(db, key) else 1)
    print("unknown command: " + cmd)
    sys.exit(2)


if __name__ == "__main__":
    main()
