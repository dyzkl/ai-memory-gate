#!/usr/bin/env python3
"""Checkpoint / witness / COSE / tiles cluster (Phase6 split, 2026-12-23).

Extracted from memory_gate_server.py (was lines 11332-13429): receipt merkle,
checkpoint countersign/witness, COSE receipts, checkpoint tiles and timestamp.
Shares the server namespace via _bind_module_globals(ns).
"""
import base64
import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone


def _bind_module_globals(ns):
    g = globals()
    for k, v in ns.items():
        if k not in g:
            g[k] = v


def _receipt_export_record(r):
    return dict(_receipt_body(r), signature=r["signature"], prev_hash=r["prev_hash"],
                chain_hash=r["chain_hash"], tenant=r["tenant"])


def checkpoint_statement(log_id, size, root, kid, prev_size=None, prev_root=None, canon=None):
    """v0.26: the exact body an external party signs for a receipt checkpoint.

    Like witness_statement() this never goes through signed_body(): the witness
    signs with its own key, so injecting our local signer_kid/alg would change
    the bytes it signed. `prev_size` / `prev_root` are part of the statement on
    purpose - a countersign should attest continuity, not just one root, or it
    adds nothing over a signature we already make ourselves.
    """
    return {"kind": "checkpoint_countersign", "log_id": log_id, "size": size,
            "root": root, "prev_size": prev_size, "prev_root": prev_root or "",
            "kid": kid, "canon": canon or NEW_CANON}


def _checkpoint_countersign_detail(cp, kid, statement, signature, verified, reason,
                                   alg="ed25519", counted=None, consistency="none"):
    return canonical({
        "kid": kid, "statement": statement, "signature": signature,
        "verified": bool(verified), "reason": reason, "alg": alg,
        # `counted` is the quorum decision; `verified` is only the signature.
        # A valid signature below the algorithm floor is evidence, not a vote.
        "counted": (bool(verified) if counted is None else bool(counted)),
        "consistency": consistency,
        "log_id": cp["log_id"], "size": cp["size"], "root": cp["root"],
        "prev_size": cp.get("prev_size"), "prev_root": cp.get("prev_root"),
        "checkpoint_ts": cp.get("ts"),
    }, NEW_CANON)


def _store_checkpoint_countersign(cp, kid, statement, signature, verified, reason,
                                  alg="ed25519", counted=None, consistency="none"):
    detail = _checkpoint_countersign_detail(cp, kid, statement, signature, verified, reason,
                                            alg, counted, consistency)
    digest = hashlib.sha256(
        canonical(statement, statement["canon"]).encode("utf-8")).hexdigest()
    body = {"ts": now(), "kind": "receipt_checkpoint_countersign",
            "subject": cp["root"], "digest": digest, "detail": detail, "tenant": TENANT}
    prev, ch = chain_next("attestations", body)
    db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,"
               "prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?)",
               (body["ts"], body["kind"], body["subject"], body["digest"],
                body["detail"], TENANT, prev, ch))
    db.commit()
    return ch


def _checkpoint_countersigns(root=None, cp=None):
    """Read back countersign rows, optionally for one root, newest last.

    Two publications of the same receipts disagree only in prev_size/prev_root,
    so filtering on the root alone would mix countersigns for different
    checkpoints. When `cp` is given, only rows for that exact position are kept.
    """
    sql = ("SELECT * FROM attestations WHERE tenant=? AND "
           "kind='receipt_checkpoint_countersign'")
    params = [TENANT]
    if root:
        sql += " AND subject=?"
        params.append(root)
    rows = db.execute(sql + " ORDER BY id", params).fetchall()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["detail"]))
        except Exception:
            out.append({"verified": False, "reason": "E_UNPARSEABLE_DETAIL",
                        "root": r["subject"], "chain_hash": r["chain_hash"]})
        out[-1]["chain_hash"] = r["chain_hash"]
        # v0.29: freshness needs when the signature was *recorded*, which lives on
        # the chained row rather than inside the signed detail.
        out[-1]["ts"] = r["ts"]
    if cp:
        out = [r for r in out
               if r.get("size") == cp.get("size")
               and r.get("prev_size") == cp.get("prev_size")
               and (r.get("prev_root") or "") == (cp.get("prev_root") or "")]
    return out


def _receipt_leaves():
    """This store's receipt leaves, in order. The one definition of the set."""
    rows = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id",
                      (TENANT,)).fetchall()
    return [_mth_leaf(canonical(_receipt_export_record(r), NEW_CANON).encode("utf-8"))
            for r in rows]


def _witness_state(kid, log_id):
    return db.execute("SELECT * FROM witness_states WHERE tenant=? AND kid=? AND log_id=?",
                      (TENANT, kid, log_id)).fetchone()


def _witness_state_set(kid, log_id, size, root):
    db.execute("INSERT INTO witness_states(kid,log_id,size,root,updated_at,tenant) "
               "VALUES(?,?,?,?,?,?) ON CONFLICT(tenant,kid,log_id) DO UPDATE SET "
               "size=excluded.size, root=excluded.root, updated_at=excluded.updated_at",
               (kid, log_id, int(size), root, now(), TENANT))
    db.commit()


def _checkpoint_continuity(cp, proof_hashes=None, leaves=None):
    """Is this checkpoint an extension of the one it names as its predecessor?

    Returns (ok, reason, source). The proof is checked, not read: RFC 6962
    consistency says the old tree is a prefix of the new one, which is exactly
    the claim `prev_size`/`prev_root` asserts in words. A witness that cannot
    check this is trusting the log it is supposed to be watching.

    v0.28: when `leaves` is supplied, the prefix root is recomputed and compared
    to `prev_root`. A consistency proof only proves that two roots form a prefix
    pair - it cannot prove the older root is the one this log actually had, so
    without this the log could name any prefix it liked and still produce a
    proof that verifies. Source becomes "recomputed" in that case.
    """
    try:
        prev_size = int(cp.get("prev_size") or 0)
        size = int(cp.get("size") or 0)
    except Exception:
        return False, "E_BAD_CHECKPOINT", "none"
    if prev_size == 0:
        return True, "genesis", "none"
    if leaves is not None and len(leaves) == size and prev_size <= size:
        if _mth(leaves[:prev_size]).hex() != (cp.get("prev_root") or ""):
            return False, "E_PREV_ROOT_MISMATCH", "recomputed"
    cons = cp.get("consistency") or {}
    if cons.get("proof_kind") == "none":
        return False, cons.get("reason") or "E_NO_CONSISTENCY_PROOF", "checkpoint"
    hashes = proof_hashes or cons.get("hashes") or []
    if prev_size == size:
        if (cp.get("prev_root") or "") == (cp.get("root") or ""):
            return True, "same_size_same_root", "none"
        return False, "E_SPLIT_VIEW", "none"
    if prev_size > size:
        return False, "E_TREE_SHRANK", "none"
    if not hashes:
        return False, "E_NO_CONSISTENCY_PROOF", "none"
    try:
        ok = _mth_verify_consistency(int(prev_size), int(size),
                                     bytes.fromhex(cp.get("prev_root") or ""),
                                     bytes.fromhex(cp.get("root") or ""),
                                     [bytes.fromhex(h) for h in hashes])
    except Exception:
        return False, "E_BAD_CONSISTENCY_PROOF", "checkpoint"
    return (True, "ok", "checkpoint") if ok else (False, "E_BAD_CONSISTENCY_PROOF", "checkpoint")


def _counter_sign(cp, pins, countersigns, minimum):
    """Verify caller-supplied countersigns against pins; never trust the claim.

    v0.27 makes this witness-grade rather than signature-grade:
      * the pinned key carries its algorithm, and a signature is checked under
        that algorithm, not under whichever one is convenient;
      * a signature below the configured algorithm floor is recorded but does
        not count toward the quorum;
      * a kid may not cosign a checkpoint that is not an extension of the last
        one it cosigned (its own state), which is what turns a fork from
        "detected later" into "refused now";
      * when named witnesses are required, an anonymous quorum is not enough.

    The statement is required input, not optional: without it a bare signature
    that fails says nothing about why, and a split view would be indistinguishable
    from a typo. It is never used as the thing that gets verified - the statement
    is rebuilt from this checkpoint - only to classify a failure.
    """
    results, kids = [], set()
    split_kids = set()
    verified_kids = set()
    floor = CHECKPOINT_ALG_RANK.get(CHECKPOINT_MIN_ALG, 1)
    for entry in countersigns or []:
        if isinstance(entry, str):
            try:
                entry = json.loads(entry)
            except Exception:
                entry = {}
        kid = str((entry or {}).get("kid") or "").strip()
        sig = str((entry or {}).get("signature") or "").strip()
        stmt_in = (entry or {}).get("statement") or {}
        if not kid or not sig:
            results.append({"kid": kid, "verified": False, "reason": "E_INCOMPLETE"})
            continue
        if not isinstance(stmt_in, dict) or not stmt_in:
            results.append({"kid": kid, "verified": False, "reason": "E_NO_STATEMENT"})
            continue
        if stmt_in.get("kid") not in (None, kid):
            results.append({"kid": kid, "verified": False, "reason": "E_STATEMENT_KID"})
            continue
        if kid not in pins:
            results.append({"kid": kid, "verified": False, "reason": "E_UNPINNED_KID"})
            continue
        pinned = pins[kid] if isinstance(pins[kid], dict) else {"pubkey": pins[kid],
                                                               "alg": "ed25519"}
        alg = str((entry or {}).get("alg") or pinned.get("alg") or "ed25519").lower()
        # Rebuild from this checkpoint, not from the caller's copy: a statement
        # supplied by the caller could describe a different tree.
        statement = checkpoint_statement(cp["log_id"], cp["size"], cp["root"], kid,
                                         cp.get("prev_size"), cp.get("prev_root"),
                                         stmt_in.get("canon"))
        ok, reason = _verify_countersign(pinned, statement, sig, alg)
        if not ok and reason == "E_BAD_SIGNATURE":
            # If the signature is valid over the statement the caller shipped, the
            # key is fine and the checkpoint is not: that is a split view when the
            # size matches, and a stale/other checkpoint when it does not.
            claimed_root = (stmt_in.get("root") or "").lower()
            claimed = checkpoint_statement(stmt_in.get("log_id") or cp["log_id"],
                                           stmt_in.get("size"), claimed_root, kid,
                                           stmt_in.get("prev_size"), stmt_in.get("prev_root"),
                                           stmt_in.get("canon"))
            alt_ok, _ = _verify_countersign(pinned, claimed, sig, alg)
            if alt_ok:
                if stmt_in.get("size") == cp["size"] and claimed_root != cp["root"]:
                    split_kids.add(kid)
                    reason = "E_SPLIT_VIEW"
                else:
                    reason = "E_STATEMENT_MISMATCH"
                results.append({"kid": kid, "verified": False, "reason": reason,
                                "alg": alg, "root_signed": claimed_root,
                                "size_signed": stmt_in.get("size"),
                                "statement": claimed, "signature": sig})
                continue
        if not ok:
            results.append({"kid": kid, "verified": False, "reason": reason, "alg": alg})
            continue
        verified_kids.add(kid)
        # The witness's own memory: it may only extend what it last cosigned.
        st = _witness_state(kid, cp["log_id"])
        state_reason = ""
        if st:
            if int(cp["size"]) < int(st["size"]):
                state_reason = "E_ROLLBACK"
            elif int(cp["size"]) == int(st["size"]) and (cp["root"] or "") != st["root"]:
                split_kids.add(kid)
                state_reason = "E_SPLIT_VIEW"
            elif int(cp["size"]) > int(st["size"]) and \
                    int(cp.get("prev_size") or 0) != int(st["size"]):
                state_reason = "E_STALE_CHECKPOINT"
        if state_reason:
            results.append({"kid": kid, "verified": True, "counted": False,
                            "reason": state_reason, "alg": alg,
                            "last_cosigned_size": int(st["size"]),
                            "statement": statement, "signature": sig})
            continue
        counted = CHECKPOINT_ALG_RANK.get(alg, 0) >= floor
        if counted:
            kids.add(kid)
        results.append({"kid": kid, "verified": True, "counted": counted,
                        "reason": "OK" if counted else "E_ALGORITHM_BELOW_FLOOR",
                        "alg": alg, "statement": statement, "signature": sig})
    # A kid that countersigned a different root at this size earlier is also a
    # split view, even if today's signature is fine.
    for prior in _checkpoint_countersigns():
        if prior.get("size") != cp["size"] or not prior.get("kid"):
            continue
        if prior.get("root") and prior.get("root") != cp["root"] and prior.get("kid") in kids:
            split_kids.add(prior["kid"])
    missing_required = [k for k in CHECKPOINT_REQUIRE_WITNESSES if k not in kids]
    if split_kids:
        verdict = "E_SPLIT_VIEW"
    elif missing_required:
        verdict = "E_REQUIRED_WITNESS_MISSING"
    elif len(kids) >= minimum:
        verdict = "witnessed"
    else:
        verdict = "self_signed"
    return {"verdict": verdict, "required": minimum, "distinct_kids": sorted(kids),
            "countersigns": results,
            "split_view_kids": sorted(split_kids),
            "required_kids": list(CHECKPOINT_REQUIRE_WITNESSES),
            "missing_required": missing_required,
            "min_alg": CHECKPOINT_MIN_ALG,
            "verified_kids": sorted(verified_kids)}, [r for r in results if r["verified"]]


def _checkpoint_timestamps(root):
    rows = db.execute("SELECT * FROM attestations WHERE tenant=? AND "
                      "kind='receipt_checkpoint_timestamp' AND subject=? ORDER BY id",
                      (TENANT, root)).fetchall()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["detail"]))
        except Exception:
            out.append({"verified": None, "reason": "E_UNPARSEABLE_DETAIL"})
        out[-1]["chain_hash"] = r["chain_hash"]
    return out


def _receipt_merkle_bundle(store=True, reuse=False):
    """Build (or reuse) the receipt-Merkle checkpoint.

    `reuse=True` is for exporters: if a published checkpoint already covers
    exactly these receipts, ship that one. Minting a fresh checkpoint on export
    would move prev_size/prev_root, so every countersignature collected for the
    published checkpoint would stop matching the one in the bundle. An exporter
    must not silently invalidate somebody else's signature.
    """
    rows = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id",
                      (TENANT,)).fetchall()
    leaf_data = [canonical(_receipt_export_record(r), NEW_CANON) for r in rows]
    leaves = [_mth_leaf(x.encode("utf-8")) for x in leaf_data]
    root = _mth(leaves).hex()
    stored_cp, stored_chain = None, None
    if reuse:
        srow = db.execute("SELECT detail, chain_hash FROM attestations WHERE tenant=? AND "
                          "kind='receipt_checkpoint' ORDER BY id DESC LIMIT 1",
                          (TENANT,)).fetchone()
        if srow:
            try:
                cand = json.loads(srow["detail"])
            except Exception:
                cand = None
            if (isinstance(cand, dict) and cand.get("size") == len(leaves)
                    and (cand.get("root") or "") == root):
                stored_cp, stored_chain = cand, srow["chain_hash"]
    if stored_cp:
        checkpoint = dict(stored_cp, chain_hash=stored_chain)
        proofs = [{"receipt_id": r["receipt_id"], "index": i, "tree_size": len(leaves),
                   "leaf_data": leaf_data[i],
                   "inclusion_proof": [x.hex() for x in _mth_path(i, leaves)]}
                  for i, r in enumerate(rows)]
        return {"log_id": checkpoint.get("log_id"), "checkpoint": checkpoint,
                "receipts": proofs, "reused": True, "prev_root_check": "reused",
                "verify": "python scripts/verify_offline.py evidence <bundle>"}
    prev = db.execute(
        "SELECT subject, detail FROM attestations WHERE tenant=? AND kind='receipt_checkpoint' "
        "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    prev_size, prev_root = 0, ""
    if prev:
        try:
            prev_size = int(json.loads(prev["detail"]).get("size") or 0)
            prev_root = json.loads(prev["detail"]).get("root") or ""
        except Exception:
            pass
    # v0.27: a checkpoint that only says prev_size/prev_root asks the reader to
    # take continuity on faith. The RFC 6962 consistency proof is what lets a
    # witness check that the old tree is a prefix of the new one instead of
    # believing it - so it travels inside the signed body.
    # v0.28: the proof is about `prev_root`, so the log had better own that root.
    # A consistency proof can only say "these two roots are a prefix pair"; it
    # cannot say the older one is *ours*. Recomputing the prefix here is O(n) and
    # cheap next to publishing, and it turns "the proof verified" into "the
    # predecessor is the tree we actually had".
    prev_check = "not_applicable"
    if prev_size > 0:
        if prev_size > len(leaves):
            prev_check = "E_TREE_SHRANK"
        elif _mth(leaves[:prev_size]).hex() == (prev_root or ""):
            prev_check = "ok"
        else:
            prev_check = "E_PREV_ROOT_MISMATCH"
    consistency = None
    if prev_size > 0:
        if prev_size > len(leaves):
            # The log cannot have shrunk; say so inside the signed body rather
            # than shipping a checkpoint that quietly rewrites history.
            consistency = {"proof_kind": "none", "from_size": prev_size,
                           "to_size": len(leaves), "reason": "E_TREE_SHRANK"}
        elif prev_check == "E_PREV_ROOT_MISMATCH":
            # Our own leaves do not hash to the root we are claiming as the
            # predecessor. Publishing here would sign a lie, so the proof is
            # withheld and the reason travels inside the body.
            consistency = {"proof_kind": "none", "from_size": prev_size,
                           "to_size": len(leaves), "from_root": prev_root,
                           "reason": "E_PREV_ROOT_MISMATCH"}
        else:
            # `merkle_consistency()` takes hex-encoded leaves; here the leaves are
            # canonical JSON, so the hashes computed above are used directly.
            proof = [h.hex() for h in _mth_consistency(prev_size, leaves)]
            consistency = {"proof_kind": "rfc6962", "from_size": prev_size,
                           "to_size": len(leaves), "from_root": prev_root,
                           "hashes": proof}
    ck_body = {
        "log_id": "ai-memory-gate/receipts/v1", "size": len(leaves), "root": root,
        "merkle": NEW_MERKLE, "prev_size": prev_size, "prev_root": prev_root,
        "ts": now(), "signer_pubkey": _active_key()[1].hex(),
    }
    if consistency is not None:
        # Only present when there is a previous tree to be consistent with.
        # A genesis checkpoint is not "consistent with nothing", it has no
        # predecessor, and the field is absent rather than null.
        ck_body["consistency"] = consistency
    ck = signed_body(ck_body)
    ck_sig = sign_payload(ck)
    checkpoint = dict(ck, signature=ck_sig)
    proofs = [{"receipt_id": r["receipt_id"], "index": i, "tree_size": len(leaves),
               "leaf_data": leaf_data[i],
               "inclusion_proof": [x.hex() for x in _mth_path(i, leaves)]}
              for i, r in enumerate(rows)]
    if store:
        detail = canonical(checkpoint, NEW_CANON)
        body = {"ts": checkpoint["ts"], "kind": "receipt_checkpoint", "subject": root,
                "digest": root, "detail": detail, "tenant": TENANT}
        prev_h, ch = chain_next("attestations", body)
        db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,"
                   "prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?)",
                   (checkpoint["ts"], "receipt_checkpoint", root, root, detail,
                    TENANT, prev_h, ch))
        db.commit()
        checkpoint["chain_hash"] = ch
    return {"log_id": checkpoint["log_id"], "checkpoint": checkpoint,
            "receipts": proofs, "prev_root_check": prev_check,
            "next": "receipt_checkpoint_witness(root=<root>, countersigns=[...]) "
                    "attaches an external party's signature to this checkpoint",
            "verify": "python scripts/verify_offline.py evidence <bundle>"}


def tool_receipt_merkle(a):
    out = _receipt_merkle_bundle(store=bool(a.get("store", True)))
    # v0.28: how far the head is behind the receipts. A checkpoint nobody
    # refreshes stops being a witness of anything, and "we publish sometimes" is
    # the failure mode that looks like success. Advisory: this reports, it does
    # not refuse - refusing here would make publishing unavailable at the exact
    # moment it is needed.
    # The bundle's own checkpoint is the tree as it stands now, published or not,
    # so its size cannot measure the backlog. What backs up the head is the gap
    # between the receipts on disk and the last checkpoint that actually exists.
    cp = out.get("checkpoint") or {}
    prow = db.execute("SELECT detail FROM attestations WHERE tenant=? AND "
                      "kind='receipt_checkpoint' ORDER BY id DESC LIMIT 1",
                      (TENANT,)).fetchone()
    published_size = 0
    if prow:
        try:
            published_size = int(json.loads(prow["detail"]).get("size") or 0)
        except Exception:
            published_size = 0
    pending = max(0, len(out.get("receipts") or []) - published_size)
    out["cadence"] = {
        "checkpoint_size": int(cp.get("size") or 0),
        "published_size": published_size,
        "receipts": len(out.get("receipts") or []),
        "unpublished": pending,
        "max_pending": CHECKPOINT_MAX_PENDING,
        "verdict": ("not_configured" if CHECKPOINT_MAX_PENDING <= 0 else
                    ("behind" if pending > CHECKPOINT_MAX_PENDING else "ok")),
        "note": "unpublished receipts sit outside the signed tree, so no inclusion "
                "proof can cover them and no witness has seen them",
    }
    out["prev_root_check"] = out.get("prev_root_check") or "not_applicable"
    return result(out)


def tool_receipt_checkpoint_witness(a):
    """v0.26: attach an external party's countersignature to an existing checkpoint.

    Three steps, in this order, because a witness cannot sign a root that does
    not exist yet: publish (`receipt_merkle store=true`), have the party sign
    `checkpoint_statement(...)`, then attach here. A single call that both mints
    and countersigns a checkpoint would only ever be signed by its own author.

    Only keys from the package's out-of-band pin store are accepted. A rejected
    countersign is still chained, with its reason, so a failed attempt leaves a
    trace instead of silence.
    """
    root = (a.get("root") or "").strip().lower()
    row = db.execute(
        "SELECT * FROM attestations WHERE tenant=? AND kind='receipt_checkpoint'"
        + (" AND subject=?" if root else "") + " ORDER BY id DESC LIMIT 1",
        (TENANT, root) if root else (TENANT,)).fetchone()
    if not row:
        return error("E_NO_CHECKPOINT: publish a checkpoint with receipt_merkle first")
    try:
        cp = json.loads(row["detail"])
    except Exception:
        return error("E_UNPARSEABLE_CHECKPOINT")
    cp["chain_hash"] = row["chain_hash"]
    countersigns = a.get("countersigns")
    if isinstance(countersigns, str):
        try:
            countersigns = json.loads(countersigns)
        except Exception:
            return error("countersigns must be a JSON array of {kid, signature}")
    if not isinstance(countersigns, list) or not countersigns:
        return error("countersigns must be a non-empty array of {kid, signature}")
    pins = _load_witness_pins_full()
    if not pins:
        return error("E_NO_WITNESS_PINS: pin the witness key with witness_trust first")
    # v0.27: continuity is checked before any signature is looked at. Cosigning a
    # checkpoint that is not an extension of its predecessor is the one thing a
    # witness exists to refuse, and a valid signature over a forked root is
    # exactly the artifact we must not produce.
    supplied = a.get("consistency_proof")
    if isinstance(supplied, str):
        try:
            supplied = json.loads(supplied)
        except Exception:
            return error("consistency_proof must be a JSON array of hex hashes")
    if isinstance(supplied, dict):
        supplied = supplied.get("hashes") or []
    # Recomputed, not taken on faith: this store has the leaves, so the prefix
    # root is checkable here even though the witness cannot check it off-machine.
    mine = _receipt_leaves()
    cont_ok, cont_reason, cont_source = _checkpoint_continuity(
        cp, supplied, mine if len(mine) == int(cp.get("size") or 0) else None)
    if not cont_ok:
        return error("%s: this checkpoint is not an extension of the one it names as "
                     "its predecessor (prev_size=%s). Publish a checkpoint with "
                     "receipt_merkle store=true and countersign that one."
                     % (cont_reason, cp.get("prev_size")))
    try:
        minimum = max(1, int(a.get("min_witnesses") or CHECKPOINT_WITNESS_MIN))
    except Exception:
        minimum = CHECKPOINT_WITNESS_MIN
    witness, accepted = _counter_sign(cp, pins, countersigns, minimum)
    for r in accepted:
        r["chain_hash"] = _store_checkpoint_countersign(
            cp, r["kid"], r["statement"], r["signature"], True,
            r.get("reason") or "OK", alg=r.get("alg") or "ed25519",
            counted=r.get("counted"), consistency=cont_reason)
        if r.get("verified"):
            # The witness's memory advances only on a signature that checked out,
            # including one below the caller's algorithm floor: it did cosign.
            _witness_state_set(r["kid"], cp["log_id"], cp["size"], cp["root"])
    for r in witness.get("countersigns") or []:
        if r.get("verified"):
            continue
        _store_checkpoint_countersign(
            cp, r.get("kid") or "",
            r.get("statement") or checkpoint_statement(
                cp["log_id"], cp["size"], cp["root"], r.get("kid") or "",
                cp.get("prev_size"), cp.get("prev_root")),
            r.get("signature") or "", False, r.get("reason") or "E_REJECTED",
            alg=r.get("alg") or "ed25519", counted=False, consistency=cont_reason)
    return result({"status": "attached", "root": cp["root"], "size": cp["size"],
                   "witness": witness,
                   "consistency": {"ok": True, "reason": cont_reason,
                                   "source": cont_source,
                                   "from_size": cp.get("prev_size")},
                   "note": "countersignatures are verified against the pin store, never "
                           "against the key they carry. Quorum is distinct kids on one root, "
                           "and a kid may only cosign an extension of what it last cosigned."})


def tool_receipt_checkpoint_verify(a):
    """Verify a receipt checkpoint, its continuity, countersigns and timestamp.

    Read-only. Countersign keys come only from the out-of-band pin store; a
    statement carried in the record is used to detect a split view, never as
    the thing that gets verified. v0.27 adds three things a witness-grade
    verifier needs: whether the checkpoint is a provable extension of its
    predecessor, whether it is fresh enough to be news, and which named
    witnesses are still missing.
    """
    root = (a.get("root") or "").strip().lower()
    rows = db.execute("SELECT * FROM attestations WHERE tenant=? AND "
                      "kind='receipt_checkpoint' ORDER BY id DESC", (TENANT,)).fetchall()
    if root:
        rows = [r for r in rows if r["subject"] == root]
    if not rows:
        return result({"verdict": "unresolved", "reason": "E_NO_CHECKPOINT",
                       "root": root or None})
    row = rows[0]
    try:
        cp = json.loads(row["detail"])
    except Exception:
        return result({"verdict": "invalid", "reason": "E_UNPARSEABLE_CHECKPOINT"})
    body = {k: v for k, v in cp.items() if k not in ("signature", "chain_hash")}
    sig_ok = verify_signature(body, cp.get("signature") or "", body.get("signer_pubkey"))
    pins = _load_witness_pins_full()
    try:
        minimum = max(1, int(a.get("min_witnesses") or CHECKPOINT_WITNESS_MIN))
    except Exception:
        minimum = CHECKPOINT_WITNESS_MIN
    floor = CHECKPOINT_ALG_RANK.get(CHECKPOINT_MIN_ALG, 1)
    recorded = _checkpoint_countersigns(cp.get("root"), cp)
    checked, kids, split, missing = [], set(), set(), []
    for rec in recorded:
        kid = rec.get("kid") or ""
        stmt = rec.get("statement") or {}
        if not rec.get("signature"):
            # Chained record of a refused claim; it is evidence of the attempt,
            # not a countersignature to verify.
            checked.append({"kid": kid, "verified": False,
                            "reason": rec.get("reason") or "E_REJECTED_AT_ATTACH"})
            continue
        if kid not in pins:
            checked.append({"kid": kid, "verified": False, "reason": "E_UNPINNED_KID"})
            continue
        pinned = pins[kid]
        alg = str(rec.get("alg") or pinned.get("alg") or "ed25519").lower()
        # Rebuild from THIS checkpoint. Using the statement's own root would let a
        # signature over another tree count as a witness for this one.
        statement = checkpoint_statement(cp.get("log_id"), cp.get("size"),
                                         cp.get("root"), kid,
                                         cp.get("prev_size"), cp.get("prev_root"),
                                         stmt.get("canon"))
        ok, reason = _verify_countersign(pinned, statement, rec.get("signature") or "", alg)
        if ok:
            counted = CHECKPOINT_ALG_RANK.get(alg, 0) >= floor
            if counted:
                kids.add(kid)
            checked.append({"kid": kid, "verified": True, "counted": counted, "alg": alg,
                            "reason": "OK" if counted else "E_ALGORITHM_BELOW_FLOOR"})
            continue
        claimed_root = (stmt.get("root") or "").lower()
        claimed = checkpoint_statement(stmt.get("log_id") or cp.get("log_id"),
                                       stmt.get("size"), claimed_root, kid,
                                       stmt.get("prev_size"), stmt.get("prev_root"),
                                       stmt.get("canon"))
        alt_ok, _ = _verify_countersign(pinned, claimed, rec.get("signature") or "", alg)
        if alt_ok:
            if stmt.get("size") == cp.get("size") and claimed_root != cp.get("root"):
                split.add(kid)
                checked.append({"kid": kid, "verified": False, "reason": "E_SPLIT_VIEW",
                                "root_signed": claimed_root})
            else:
                checked.append({"kid": kid, "verified": False,
                                "reason": "E_STATEMENT_MISMATCH",
                                "root_signed": claimed_root})
        else:
            checked.append({"kid": kid, "verified": False, "reason": reason or "E_BAD_SIGNATURE"})
    missing = [k for k in CHECKPOINT_REQUIRE_WITNESSES if k not in kids]
    if split:
        wverdict = "E_SPLIT_VIEW"
    elif missing:
        wverdict = "E_REQUIRED_WITNESS_MISSING"
    elif len(kids) >= minimum:
        wverdict = "witnessed"
    else:
        wverdict = "self_signed"

    mine = _receipt_leaves()
    cont_ok, cont_reason, cont_source = _checkpoint_continuity(
        cp, None, mine if len(mine) == int(cp.get("size") or 0) else None)

    fresh = {"state": "unknown"}
    try:
        max_age = int(a.get("max_age_seconds") or 0)
    except Exception:
        max_age = 0
    # v0.29: freshness is per witness, not just per checkpoint. The ecosystem's
    # rule is "enough distinct witnesses cosigned within N seconds", and a fresh
    # checkpoint countersigned a year ago is a checkpoint nobody is watching.
    per_kid, fresh_kids = {}, []
    for rec in recorded:
        kid = rec.get("kid") or ""
        if not rec.get("signature") or kid not in kids:
            continue
        try:
            when = datetime.fromisoformat(str(rec.get("ts") or "").replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - when).total_seconds()
        except Exception:
            per_kid[kid] = {"state": "unknown"}
            continue
        prev = per_kid.get(kid) or {}
        if prev.get("state") != "unknown" and prev.get("age_seconds", 1e18) <= age:
            continue                      # keep the newest line per kid
        per_kid[kid] = {"state": "fresh" if age <= max_age else "stale",
                        "age_seconds": int(age)}
    if max_age > 0:
        fresh_kids = sorted(k for k, v in per_kid.items() if v.get("state") == "fresh")
        try:
            ts = cp.get("ts") or ""
            when = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - when).total_seconds()
            fresh = {"state": "fresh" if age <= max_age else "stale",
                     "age_seconds": int(age), "max_age_seconds": max_age,
                     "per_witness": per_kid, "fresh_kids": fresh_kids,
                     "required": minimum,
                     "quorum": ("witnessed" if len(fresh_kids) >= minimum
                                else ("self_signed" if not per_kid else "stale_witnesses")),
                     "note": "a cosignature counts here only if it is inside the age "
                             "bound; the checkpoint's own age does not stand in for it"}
        except Exception:
            fresh = {"state": "unknown", "reason": "E_BAD_TS", "ts": cp.get("ts")}

    stamps = _checkpoint_timestamps(cp.get("root"))
    ts_state, ts_detail = "absent", None
    if stamps:
        ts_detail = dict(stamps[-1])
        ts_detail.pop("chain_hash", None)
        verified = stamps[-1].get("verified")
        ca_file = a.get("ca_file") or ""
        tsr_path = stamps[-1].get("token_path") or a.get("tsr_path") or ""
        if ca_file and tsr_path and os.path.isfile(tsr_path):
            if not openssl_bin():
                ts_state = "E_TSA_UNAVAILABLE"
            else:
                vargs = ["ts", "-verify", "-digest", cp.get("root"), "-in", tsr_path,
                         "-CAfile", ca_file]
                if a.get("tsa_cert_file"):
                    vargs += ["-untrusted", a["tsa_cert_file"]]
                v = _ts_run(vargs)
                ts_state = "verified" if (v and v.returncode == 0) else "failed"
        else:
            # Without a CA this server cannot re-check anything it recorded, and
            # repeating its own earlier verdict would be a claim, not a check.
            ts_state = "bound_only"
            ts_detail["recorded_verified"] = (None if verified in (None, -1)
                                              else bool(verified))
    verdict = ("invalid" if not sig_ok else
               ("broken" if (wverdict == "E_SPLIT_VIEW" or not cont_ok) else "valid"))
    return result({
        "root": cp.get("root"), "size": cp.get("size"),
        "prev_size": cp.get("prev_size"), "prev_root": cp.get("prev_root"),
        "signature_ok": bool(sig_ok), "checkpoint_chain_hash": row["chain_hash"],
        "continuity": {"ok": cont_ok, "reason": cont_reason, "source": cont_source,
                       "checked": "rfc6962 consistency" if cont_reason == "ok" else None},
        "witness": {"verdict": wverdict, "required": minimum,
                    "distinct_kids": sorted(kids), "recorded": len(recorded),
                    "checked": checked, "pinned_kids": sorted(pins.keys()),
                    "required_kids": list(CHECKPOINT_REQUIRE_WITNESSES),
                    "missing_required": missing, "min_alg": CHECKPOINT_MIN_ALG},
        "timestamp": {"state": ts_state, "detail": ts_detail},
        "freshness": fresh,
        "verdict": verdict,
        "note": "countersigns are verified against the out-of-band pin store only. The "
                "timestamp state is openssl's verdict when a CA file is supplied, "
                "otherwise it is the recorded token, which is a binding and not a check. "
                "continuity=ok means the named predecessor is a prefix of this tree, "
                "which is a proof about this log only."})


def _note_body(cp):
    """A C2SP signed-note body: origin, size, base64 root.

    One line per field, no JSON. The point is that a reader with an Ed25519
    implementation and no copy of this code can verify a cosignature over these
    exact bytes.
    """
    return "%s\n%d\n%s\n" % (cp.get("log_id") or "ai-memory-gate/receipts/v1",
                               int(cp.get("size") or 0),
                               base64.b64encode(bytes.fromhex(cp.get("root") or "")).decode())


def _note_key_name(kid, pubkey):
    """C2SP signed-note key name: <name>+<hash8>+<base64 key>."""
    h = hashlib.sha256((kid + "\n").encode("utf-8") + pubkey).hexdigest()[:8]
    return "%s+%s+%s" % (kid, h, base64.b64encode(pubkey).decode())


# The two cosignature formats in the ecosystem differ in one place: signed-note
# puts the key identity in the key *name*, cosignature/v1 puts a 4-byte key ID in
# front of the signature bytes and keeps the name plain. Supporting only the
# first made this log readable by signed-note tools and invisible to every
# cosignature/v1 client.
COSIG_TYPE = {"ed25519": 0x04, "ml-dsa-44": 0x06, "ml-dsa-65": 0x06}
# v0.30: reasons that describe a *refusal*, never a claim. A row carrying one of
# these is counted as an attempt. Note what is NOT here: `E_SPLIT_VIEW` with a
# signature that verifies over the other root is exactly two roots at one size,
# so it stays proof material - the refusal is the server's answer, not the fact.
COUNTED_COUNTERSIGN_REASONS = ("E_ROLLBACK", "E_STALE_CHECKPOINT",
                               "E_ALGORITHM_BELOW_FLOOR")


def _cosig_key_id(kid, pubkey, alg="ed25519"):
    """Legacy C2SP key ID: SHA-256(name || 0x0a || type || pubkey)[:4].

    v0.31: kept to read rows written before the format was checked against the
    spec. It is not part of a v1 line - see `_cosig_line_v1`.
    """
    t = COSIG_TYPE.get((alg or "ed25519").lower(), 0x04)
    return hashlib.sha256((kid + "\n").encode("utf-8") + bytes([t]) + pubkey).digest()[:4]


def _cosig_v1_message(body, ts):
    """What an Ed25519 checkpoint cosignature signs (tlog-cosignature v1.1.0).

    Five newline-terminated lines: the domain string, `time <posix>`, then the
    checkpoint body's own three lines. The timestamp is inside the signed
    message, which is the whole reason a v1 cosignature can express *when* and a
    bare note signature cannot.
    """
    return "cosignature/v1\ntime %d\n%s" % (int(ts), body)


def _cosig_line_v1(kid, sig_hex, ts):
    """A v1 cosignature line: blob = timestamp(8, big-endian) || signature.

    The cosigner name stays plain and nothing else rides in the blob. v0.29 put
    a 4-byte key ID in front of the signature - the signed-note convention -
    which a v1 client reads as a timestamp in early 1970 and rejects.
    """
    try:
        sig = bytes.fromhex(sig_hex or "")
    except Exception:
        return ""
    if len(sig) not in (64, 2420, 3309):          # ed25519, ml-dsa-44, ml-dsa-65
        return ""
    blob = int(ts).to_bytes(8, "big") + sig
    return "\u2014 %s %s\n" % (kid, base64.b64encode(blob).decode())


COSIG_ED25519_SIG_LEN = 64


def _verify_note_signature(pinned, body, sig_hex, alg, encoding="signed-note", when=None):
    """Verify a signature over note bytes, in whichever dialect it was made.

    `signed-note` signs the body alone. `cosignature/v1` signs a domain line and
    a time line before the body, so one key over one tree produces two different
    signatures - and a verifier that assumes one dialect silently fails the
    other. That silent divergence is the open interoperability risk in C2SP#407;
    here both are checked against the bytes they were actually made over.
    """
    alg = (alg or "ed25519").strip().lower()
    enc = (encoding or "signed-note").strip().lower()
    if enc in ("v1", "cosignature"):
        enc = "cosignature/v1"
    if enc not in ("signed-note", "cosignature/v1"):
        return False, "E_BAD_ENCODING"
    if enc == "cosignature/v1" and when in (None, "", 0):
        # A v1 cosignature without its timestamp is not checkable, and guessing
        # one would make the freshness claim up.
        return False, "E_NO_TIMESTAMP"
    try:
        sig = bytes.fromhex(sig_hex or "")
    except Exception:
        return False, "E_BAD_SIGNATURE"
    msg = body if enc == "signed-note" else _cosig_v1_message(body, when)
    if alg == "ed25519":
        try:
            return (True, "OK") if ed25519_mini.verify(sig, msg.encode("utf-8"),
                                                       pinned["pubkey"]) \
                else (False, "E_BAD_SIGNATURE")
        except Exception:
            return False, "E_BAD_SIGNATURE"
    return _verify_countersign(pinned, msg, sig_hex, alg)


def _checkpoint_note_cosigns(root):
    rows = db.execute("SELECT * FROM attestations WHERE tenant=? AND "
                      "kind='receipt_checkpoint_note_cosign' AND subject=? ORDER BY id",
                      (TENANT, root)).fetchall()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["detail"]))
        except Exception:
            out.append({"kid": "", "verified": False, "reason": "E_UNPARSEABLE_DETAIL"})
        out[-1]["chain_hash"] = r["chain_hash"]
    return out


def _newest_checkpoint(root=""):
    row = db.execute(
        "SELECT * FROM attestations WHERE tenant=? AND kind='receipt_checkpoint'"
        + (" AND subject=?" if root else "") + " ORDER BY id DESC LIMIT 1",
        (TENANT, root) if root else (TENANT,)).fetchone()
    if not row:
        return None, None
    try:
        cp = json.loads(row["detail"])
    except Exception:
        return None, None
    cp["chain_hash"] = row["chain_hash"]
    return cp, row


def _note_text(cp, fmt="signed-note"):
    """The note as a reader sees it: body plus verified cosignature lines.

    Cosignatures are base64 in a note, as the format expects. Our other APIs
    take hex; the conversion happens here so the file is readable by anything
    that speaks signed-note.
    """
    body = _note_body(cp)
    pins = _load_witness_pins_full()
    want_v1 = (fmt or "signed-note").lower() in ("v1", "cosignature", "cosignature/v1")
    lines = []
    for rec in _checkpoint_note_cosigns(cp["root"]):
        kid = rec.get("kid") or ""
        pinned = pins.get(kid)
        if not pinned or not rec.get("signature"):
            continue
        enc = (rec.get("encoding") or "signed-note").lower()
        when = rec.get("time")
        ok, _ = _verify_note_signature(pinned, body, rec["signature"],
                                       rec.get("alg") or pinned.get("alg"), enc, when)
        if not ok:
            continue
        # Dialects are not interchangeable: rendering a note signature as a v1
        # line produces a line no v1 client can verify, which is worse than
        # emitting nothing.
        if want_v1 != (enc == "cosignature/v1"):
            continue
        if want_v1:
            line = _cosig_line_v1(kid, rec["signature"], when)
            if line:
                lines.append(line)
            continue
        try:
            sig_b64 = base64.b64encode(bytes.fromhex(rec["signature"])).decode()
        except Exception:
            continue
        lines.append("\u2014 %s %s\n" % (_note_key_name(kid, pinned["pubkey"]), sig_b64))
    return body + "".join(lines)


def tool_receipt_checkpoint_note(a):
    """Emit the checkpoint as a signed-note, plus any recorded note cosignatures.

    Read-only. This is the interop surface: the body is three plain lines and
    each cosignature is an Ed25519 signature over those exact bytes, so a
    verifier written against the signed-note format needs nothing from this
    package. It does not make our statement-based countersigns interchangeable
    with note cosignatures - they sign different bytes, and both are reported.
    """
    root = (a.get("root") or "").strip().lower()
    cp, row = _newest_checkpoint(root)
    if not cp:
        return error("E_NO_CHECKPOINT: publish a checkpoint first")
    body = _note_body(cp)
    pins = _load_witness_pins_full()
    out = []
    for rec in _checkpoint_note_cosigns(cp["root"]):
        kid = rec.get("kid") or ""
        pinned = pins.get(kid)
        enc = (rec.get("encoding") or "signed-note").lower()
        when = rec.get("time")
        ok = bool(rec.get("verified"))
        if pinned and rec.get("signature"):
            ok, _ = _verify_note_signature(pinned, body, rec["signature"],
                                           rec.get("alg") or pinned.get("alg"), enc, when)
        out.append({"kid": kid, "verified": ok, "alg": rec.get("alg"),
                    # v0.31: which dialect, and whether the timestamp is the
                    # cosigner's or only ours.
                    "encoding": enc,
                    "time": when,
                    "ts_source": ("embedded" if enc == "cosignature/v1" else "recorded"),
                    "chain_hash": rec.get("chain_hash")})
    fmt = (a.get("format") or "signed-note").strip().lower()
    if fmt in ("cosignature", "cosignature/v1", "v1"):
        fmt = "cosignature/v1"
    elif fmt not in ("signed-note",):
        return error("format must be signed-note or cosignature/v1")
    note = _note_text(cp, fmt)
    return result({"origin": cp.get("log_id"), "size": cp.get("size"), "root": cp.get("root"),
                   "format": fmt,
                   "body": body, "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                   "note": note, "cosignatures": out,
                   "checkpoint_chain_hash": row["chain_hash"],
                   "verify": ("base64(timestamp[8, big-endian] || signature) per "
                              "tlog-cosignature v1.1.0, over the five lines "
                              "cosignature/v1 / time <posix> / origin / size / base64(root); "
                              "the key name is the bare cosigner name"
                              if fmt == "cosignature/v1" else
                              "ed25519 over the body bytes; key name is "
                              "<kid>+<hash8>+<base64 pubkey>, hash8 = sha256(kid + "
                              "chr(10) + pubkey)[:8]"),
                   "note_about": "a note cosignature is a second kind of signature over "
                                 "different bytes than a countersign; this action reports "
                                 "both rather than pretending they are one thing"})


def tool_receipt_checkpoint_note_sign(a):
    """Attach C2SP signed-note cosignatures to the newest checkpoint."""
    root = (a.get("root") or "").strip().lower()
    cp, row = _newest_checkpoint(root)
    if not cp:
        return error("E_NO_CHECKPOINT: publish a checkpoint first")
    items = a.get("countersigns") or a.get("signatures")
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except Exception:
            return error("countersigns must be a JSON array of {kid, signature}")
    if not isinstance(items, list) or not items:
        return error("countersigns must be a non-empty array of {kid, signature}")
    pins = _load_witness_pins_full()
    if not pins:
        return error("E_NO_WITNESS_PINS: pin the witness key with witness_trust first")
    body = _note_body(cp)
    stored = []
    for entry in items:
        if isinstance(entry, str):
            try:
                entry = json.loads(entry)
            except Exception:
                entry = {}
        kid = str((entry or {}).get("kid") or "").strip()
        sig = str((entry or {}).get("signature") or "").strip()
        if not kid or not sig:
            stored.append({"kid": kid, "verified": False, "reason": "E_INCOMPLETE"})
            continue
        if kid not in pins:
            stored.append({"kid": kid, "verified": False, "reason": "E_UNPINNED_KID"})
            continue
        pinned = pins[kid]
        alg = str((entry or {}).get("alg") or pinned.get("alg") or "ed25519").lower()
        # v0.31: the dialect is declared, not inferred. A v1 cosignature signs a
        # different message than a note signature, so a caller that cannot say
        # which one it produced has not produced a checkable one.
        enc = str((entry or {}).get("encoding") or "signed-note").strip().lower()
        if enc in ("v1", "cosignature"):
            enc = "cosignature/v1"
        if enc not in ("signed-note", "cosignature/v1"):
            stored.append({"kid": kid, "verified": False, "reason": "E_BAD_ENCODING",
                           "encoding": enc})
            continue
        when = None
        if enc == "cosignature/v1":
            raw_when = (entry or {}).get("time")
            try:
                when = int(raw_when if raw_when is not None
                           else datetime.now(timezone.utc).timestamp())
            except Exception:
                stored.append({"kid": kid, "verified": False, "reason": "E_BAD_TIME"})
                continue
        ok, reason = _verify_note_signature(pinned, body, sig, alg, enc, when)
        detail = canonical({"kid": kid, "signature": sig, "alg": alg,
                            "verified": bool(ok), "reason": reason,
                            "encoding": enc, "time": when,
                            "signed_message": ("cosignature/v1" if enc == "cosignature/v1"
                                               else "note-body"),
                            "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                            "size": cp.get("size"), "root": cp.get("root"),
                            "log_id": cp.get("log_id")}, NEW_CANON)
        pv, ch = chain_next("attestations",
                            {"ts": now(), "kind": "receipt_checkpoint_note_cosign",
                             "subject": cp["root"], "digest": detail, "detail": detail,
                             "tenant": TENANT})
        db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,"
                   "prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?)",
                   (now(), "receipt_checkpoint_note_cosign", cp["root"], detail, detail,
                    TENANT, pv, ch))
        db.commit()
        stored.append({"kid": kid, "verified": bool(ok), "reason": reason,
                       "alg": alg, "chain_hash": ch})
    # Built here, not by calling the read-only action: that returns an MCP
    # envelope, and an envelope is not a note.
    return result({"status": "attached", "root": cp["root"], "results": stored,
                   "note": _note_text(cp),
                   "note_about": "a note cosignature is over the note body bytes, not over "
                                 "the checkpoint_statement JSON; both are kept separately"})


def tool_receipt_checkpoint_witness_state(a):
    """Read the witnesses' own memory: the last checkpoint each kid cosigned."""
    kid = (a.get("kid") or "").strip()
    sql = ("SELECT kid, log_id, size, root, updated_at FROM witness_states WHERE tenant=?")
    params = [TENANT]
    if kid:
        sql += " AND kid=?"
        params.append(kid)
    rows = db.execute(sql + " ORDER BY kid, log_id", params).fetchall()
    return result({"count": len(rows),
                   "states": [dict(r) for r in rows],
                   "required_kids": list(CHECKPOINT_REQUIRE_WITNESSES),
                   "note": "this is local state per witness key, not evidence. The chained "
                           "countersign rows are the evidence; this table is what makes a "
                           "fork get refused instead of recorded."})


def tool_receipt_checkpoint_witness_state_export(a):
    """A portable, signed copy of the witnesses' memory.

    v0.28 closes a hole v0.27 opened: `witness_states` is what makes a fork get
    refused, and it lived only in this SQLite file. Move the deployment, restore
    a backup, or bring up a second witness host, and the memory silently resets
    to "never signed anything" - rollback protection that disappears when the
    machine does. The export is signed so an importing host can tell a state file
    from a wish.
    """
    kid = (a.get("kid") or "").strip()
    sql = "SELECT kid, log_id, size, root, updated_at FROM witness_states WHERE tenant=?"
    params = [TENANT]
    if kid:
        sql += " AND kid=?"
        params.append(kid)
    rows = [dict(r) for r in db.execute(sql + " ORDER BY kid, log_id", params).fetchall()]
    body = {"kind": "witness_state_export", "tenant": TENANT,
            "states": rows, "count": len(rows), "ts": now()}
    signed = signed_body(body)
    payload = dict(signed, signature=sign_payload(signed))
    text = json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=1)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    path = (a.get("path") or "").strip()
    if path:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text + "\n")
    return result({"status": "exported" if path else "computed", "path": path or None,
                   "count": len(rows), "states": rows,
                   "state_sha256": digest, "signature": payload["signature"],
                   "note": "signed with this log's key, so an importing host can check the "
                           "file is intact. It is still only this host's memory of what it "
                           "cosigned - it is not a claim about what the witness did elsewhere."})


def tool_receipt_checkpoint_witness_state_import(a):
    """Load a state file into this host, refusing to walk a witness backwards.

    Import is the one operation that can *weaken* rollback protection, so it is
    the one that must be gated: `confirm=true` is required, a lower size is
    `E_STATE_REWIND` unless `allow_rewind=true`, and the same size with another
    root is `E_SPLIT_VIEW` and is never imported.
    """
    items = a.get("states")
    source = (a.get("path") or "").strip()
    if items is None and source:
        try:
            data = json.loads(open(source, encoding="utf-8").read())
            items = data.get("states") or []
        except Exception as exc:
            return error("E_STATE_UNREADABLE: %s" % exc)
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except Exception:
            return error("states must be a JSON array of {kid, log_id, size, root}")
    if not isinstance(items, list) or not items:
        return error("states must be a non-empty array of {kid, log_id, size, root}")
    if not a.get("confirm"):
        return error("E_NO_CONFIRM: importing overwrites the witnesses' memory; pass "
                     "confirm=true. This is the one import that can weaken rollback "
                     "protection.")
    allow_rewind = bool(a.get("allow_rewind"))
    applied, refused = 0, []
    for entry in items:
        if isinstance(entry, str):
            try:
                entry = json.loads(entry)
            except Exception:
                entry = {}
        kid = str((entry or {}).get("kid") or "").strip()
        log_id = str((entry or {}).get("log_id") or "ai-memory-gate/receipts/v1").strip()
        try:
            size = int((entry or {}).get("size"))
        except Exception:
            refused.append({"kid": kid, "reason": "E_BAD_STATE"})
            continue
        root = str((entry or {}).get("root") or "").strip().lower()
        if not kid or not root:
            refused.append({"kid": kid, "reason": "E_BAD_STATE"})
            continue
        cur = _witness_state(kid, log_id)
        if cur:
            if size < int(cur["size"]) and not allow_rewind:
                refused.append({"kid": kid, "reason": "E_STATE_REWIND",
                                "have_size": int(cur["size"]), "import_size": size})
                continue
            if size == int(cur["size"]) and root != cur["root"]:
                refused.append({"kid": kid, "reason": "E_SPLIT_VIEW",
                                "have_root": cur["root"][:16], "import_root": root[:16]})
                continue
        _witness_state_set(kid, log_id, size, root)
        applied += 1
    verdict = "refused" if refused and not applied else ("partial" if refused else "imported")
    if verdict == "refused":
        return error("E_STATE_REFUSED: nothing was imported (%d state(s) refused: %s)"
                     % (len(refused), ", ".join(sorted({r["reason"] for r in refused}))))
    return result({"status": verdict, "applied": applied, "refused": refused,
                   "note": "an imported state is this host's belief about the witness, not "
                           "the witness's own statement. It can stop a fork it has seen; it "
                           "cannot prove one it has not."})


def tool_receipt_checkpoint_witness_gossip(a):
    """Compare what several witnesses claim to have cosigned.

    Split-view detection needs two statements to land in one store. Discord
    carried by the witnesses themselves - or by a peer host's exported state -
    is the other way to find it, and unlike the chain it does not need the log to
    cooperate. This compares claims; it does not fetch anything and it does not
    authenticate anyone.
    """
    items = a.get("states")
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except Exception:
            return error("states must be a JSON array of {kid, size, root}")
    if not isinstance(items, list) or not items:
        items = [dict(r) for r in db.execute(
            "SELECT kid, log_id, size, root FROM witness_states WHERE tenant=? "
            "ORDER BY kid, log_id", (TENANT,)).fetchall()]
    claims = []
    for entry in items:
        if isinstance(entry, str):
            try:
                entry = json.loads(entry)
            except Exception:
                continue
        kid = str((entry or {}).get("kid") or "").strip()
        try:
            size = int((entry or {}).get("size"))
        except Exception:
            continue
        claims.append({"kid": kid, "size": size,
                       "root": str((entry or {}).get("root") or "").lower(),
                       "log_id": str((entry or {}).get("log_id")
                                     or "ai-memory-gate/receipts/v1")})
    by_size = {}
    for c in claims:
        by_size.setdefault((c["log_id"], c["size"]), set()).add(c["root"])
    contradictions = [{"log_id": k[0], "size": k[1], "roots": sorted(v),
                       "kids": [c["kid"] for c in claims
                                if (c["log_id"], c["size"]) == k and c["root"] in v],
                       "reason": "E_SPLIT_VIEW_ACROSS_WITNESSES"}
                      for k, v in by_size.items() if len(v) > 1]
    heights = sorted({c["size"] for c in claims})
    if contradictions:
        verdict = "contradiction"
    elif len(heights) > 1:
        verdict = "divergent_heights"
    else:
        verdict = "consistent" if claims else "no_states"
    return result({"verdict": verdict, "witnesses": len(claims),
                   "sizes": heights, "contradictions": contradictions,
                   "note": "same size with two roots is the one thing gossip can settle: "
                           "at most one of those roots is the log everyone else has. "
                           "Divergent heights are normal lag, not evidence of anything. "
                           "Gossip compares claims and authenticates nobody - a lying "
                           "witness is only caught when another witness kept the other root."})


def tool_receipt_checkpoint_split_view_evidence(a):
    """Separate what is *proof* of a fork from what is merely a refusal.

    v0.29: the chain already records refused countersignatures, but "this kid
    signed two roots at one size" and "this kid skipped its own state" are not
    the same kind of fact. Only the first is a proof of equivocation - it needs
    two signatures that both verify, at one size, over two different roots.
    Rollback and stale-parent refusals are counted, not proven, because a
    relabelled or replayed checkpoint can produce them without dishonesty.
    """
    kid_filter = (a.get("kid") or "").strip()
    pins = _load_witness_pins_full()
    rows = _checkpoint_countersigns()
    proof, counted, by_kid = [], [], {}
    for rec in rows:
        kid = rec.get("kid") or ""
        if kid_filter and kid != kid_filter:
            continue
        stmt = rec.get("statement") or {}
        size, root = rec.get("size"), (rec.get("root") or "").lower()
        if not kid or not rec.get("signature"):
            continue
        sig_root = (stmt.get("root") or "").lower()
        ok = False
        pinned = pins.get(kid)
        if pinned and stmt:
            rebuilt = checkpoint_statement(stmt.get("log_id") or "ai-memory-gate/receipts/v1",
                                           stmt.get("size"), sig_root, kid,
                                           stmt.get("prev_size"), stmt.get("prev_root"),
                                           stmt.get("canon"))
            ok, _ = _verify_countersign(pinned, rebuilt, rec["signature"],
                                        rec.get("alg") or pinned.get("alg"))
        entry = {"kid": kid, "size": size, "root": root, "signature_verified": ok,
                 "reason": rec.get("reason"), "chain_hash": rec.get("chain_hash"),
                 "ts": rec.get("ts")}
        if rec.get("reason") in COUNTED_COUNTERSIGN_REASONS:
            counted.append(entry)
            continue
        # A signature carries the size and root it was made over, and the row
        # records the checkpoint it was attached to. Grouping by the record's
        # checkpoint made a replay of an older countersignature look like two
        # roots at one size: a fork produced by re-sending an old message, with
        # nobody lying. Group by what was signed instead.
        sig_size = stmt.get("size")
        if not isinstance(sig_size, int):
            sig_size = size
        if not ok:
            # An unverifiable claim is not evidence of anything, in either column.
            continue
        if sig_size != size:
            # Verified, but over a different tree: someone re-sent an older
            # countersignature, or signed a checkpoint this row is not about.
            # That is an attempt worth recording - and never a fork.
            if not entry.get("reason") or entry.get("reason") == "OK":
                entry["reason"] = "E_STATEMENT_MISMATCH"
            counted.append(entry)
            continue
        by_kid.setdefault((kid, sig_size), set()).add(sig_root or root)
    for (kid, size), roots in by_kid.items():
        if len(roots) > 1:
            proof.append({"kid": kid, "size": size, "roots": sorted(roots),
                          "kind": "two_signed_roots_at_one_size",
                          "note": "both signatures verified against pins; at most one of "
                                  "these roots is the log everyone else has"})
    verdict = "proof" if proof else ("counted_only" if counted else "none")
    out = {"verdict": verdict, "proof": proof, "counted": counted,
           "countersigns_examined": len(rows),
           "meaning": {"proof": "equivocation demonstrated with two verified signatures",
                       "counted_only": "refusals recorded, but no second root was proven",
                       "none": "nothing to report"},
           "note": "only two log-signed roots at one size constitute a proof. A rollback or "
                   "a skipped parent is counted, never presented as a fork - a replay "
                   "produces those without anyone lying."}
    path = (a.get("path") or "").strip()
    if path:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for p in proof:
                f.write(json.dumps({"kind": "proof", **p}, ensure_ascii=True,
                                   sort_keys=True) + "\n")
            for c in counted:
                f.write(json.dumps({"kind": "counted", **c}, ensure_ascii=True,
                                   sort_keys=True) + "\n")
        out["path"] = path
        out["state_sha256"] = hashlib.sha256(
            open(path, "rb").read()).hexdigest()
    return result(out)


def _parse_add_checkpoint_body(text):
    """Split a tlog-witness request body into (old_size, proof_hex, note_text).

    The protocol's request is not JSON: an `old <size>` line, up to 63
    consistency proof lines, one blank line, then the signed checkpoint. A
    witness receives that text, so this parses that text. The field form stays
    available because it is what our own callers already speak.
    """
    lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or not lines[0].strip().startswith("old "):
        raise ValueError("first line must be 'old <size>'")
    try:
        old = int(lines[0].strip()[4:].strip())
    except Exception:
        raise ValueError("'old' must be followed by an integer size")
    proof, i = [], 1
    while i < len(lines) and lines[i].strip():
        proof.append(lines[i].strip())
        i += 1
    if len(proof) > 63:
        raise ValueError("at most 63 consistency proof lines")
    note = "\n".join(lines[i + 1:])
    if not note.strip():
        raise ValueError("no checkpoint after the blank line")
    return old, proof, note


def tool_witness_add_checkpoint(a):
    """Answer a tlog-witness v1.1.0 request: accepted, behind, or refused.

    v0.31: the request and the answers carry the protocol's shape instead of our
    field names. A text body (`old N`, proof lines, blank line, note) is parsed;
    the "we are ahead" answer reports our size as `text/x.tlog.size`; `subtree`
    exercises the /sign-subtree path. It still does not mint a cosignature on
    its own: this deployment is not your witness, and a signature issued here
    would be ours on your log.
    """
    def wresp(payload, ct=None, body_text=None):
        out = dict(payload)
        out["http"] = {"status": out.get("status", 200)}
        out["headers"] = {"Content-Type": ct or "application/json"}
        if body_text is not None:
            out["body_text"] = body_text
        return result(out)

    parsed_note = None
    wire = a.get("body") or a.get("request")
    if wire:
        try:
            w_old, w_proof, parsed_note = _parse_add_checkpoint_body(wire)
        except ValueError as exc:
            return wresp({"status": 400, "code": "E_BAD_REQUEST", "detail": str(exc),
                          "meaning": "not an add-checkpoint request: `old N`, proof "
                                     "lines, a blank line, then the note"})
        a = dict(a)
        a.setdefault("old_size", w_old)
        if w_proof and not a.get("proof"):
            a["proof"] = w_proof
    if parsed_note and not a.get("size"):
        try:
            n_lines = parsed_note.strip().split("\n")
            a["origin"] = a.get("origin") or n_lines[0].strip()
            a["size"] = int(n_lines[1].strip())
            a["root"] = a.get("root") or base64.b64decode(n_lines[2].strip()).hex()
        except Exception:
            return wresp({"status": 400, "code": "E_BAD_NOTE",
                          "detail": "the checkpoint after the blank line is not "
                                    "origin / size / base64(root)"})
    origin = (a.get("origin") or a.get("log_id") or "").strip()
    kid = (a.get("kid") or "").strip()
    try:
        size = int(a.get("size"))
    except Exception:
        return wresp({"status": 400, "code": "E_BAD_REQUEST",
                      "detail": "size is required (or a parseable note body)"})
    root = (a.get("root") or "").strip().lower()
    if not origin:
        return wresp({"status": 400, "code": "E_BAD_REQUEST",
                      "detail": "origin is required"})
    if len(root) != 64:
        return wresp({"status": 400, "code": "E_BAD_REQUEST",
                      "detail": "root must be a 64-character hex digest"})
    pins = _load_witness_pins_full()
    if kid and kid not in pins:
        return wresp({"status": 403, "code": "E_UNPINNED_KID", "kid": kid,
                      "meaning": "the caller named a cosigner we hold no pin for; a "
                                 "signature from it could not be checked anyway"})
    st = _witness_state(kid or "witness", origin)
    if st and size < int(st["size"]):
        # 409 in the protocol: we are ahead, and our size *is* the answer. It
        # goes out with a size-typed content type, because a caller reading a
        # JSON error would have to guess which field was authoritative.
        return wresp({"status": 409, "code": "E_ROLLBACK",
                      "witness_size": int(st["size"]), "witness_root": st["root"],
                      "refused_size": size, "cosigned": False,
                      "meaning": "this origin was already cosigned at a larger size; a "
                                 "shorter tree cannot be an extension of it"},
                     ct="text/x.tlog.size", body_text="%d\n" % int(st["size"]))
    if st and size == int(st["size"]) and root != st["root"]:
        return wresp({"status": 409, "code": "E_SPLIT_VIEW",
                      "witness_size": int(st["size"]), "witness_root": st["root"],
                      "refused_root": root, "cosigned": False,
                      "meaning": "one size, two roots: at most one of them is the log"})
    proof = a.get("proof")
    if isinstance(proof, str):
        try:
            proof = json.loads(proof)
        except Exception:
            proof = [p.strip() for p in proof.split(",") if p.strip()]
    if isinstance(proof, dict):
        proof = proof.get("hashes") or []
    old_size = int(a.get("old_size") or (int(st["size"]) if st else 0))
    if old_size > 0 and size > old_size:
        if not proof:
            return wresp({"status": 422, "code": "E_NO_CONSISTENCY_PROOF",
                          "cosigned": False,
                          "meaning": "an extension must ship the proof that the old tree "
                                     "is a prefix; claiming it is not showing it"})
        try:
            ok = _mth_verify_consistency(old_size, size,
                                         bytes.fromhex(st["root"] if st else a.get("old_root") or ""),
                                         bytes.fromhex(root),
                                         [bytes.fromhex(h) for h in proof])
        except Exception:
            ok = False
        if not ok:
            return wresp({"status": 422, "code": "E_BAD_CONSISTENCY_PROOF",
                          "cosigned": False,
                          "meaning": "the supplied proof does not connect the old root to "
                                     "this one"})
    # /sign-subtree: a witness signs a subtree it can verify is a prefix of a
    # checkpoint it already holds. The proof has to connect the two, the subtree
    # size has to be a multiple of 256**k, and exactly one signature may be
    # present - three signatures over one subtree is three claims, not one.
    sub = a.get("subtree")
    if isinstance(sub, str):
        try:
            sub = json.loads(sub)
        except Exception:
            sub = None
    if sub is not None:
        try:
            sub_size = int(sub.get("size") if isinstance(sub, dict) else sub)
        except Exception:
            return wresp({"status": 400, "code": "E_BAD_REQUEST",
                          "detail": "subtree must be a size or {size, root, proof}"})
        sub_root = (sub.get("root") if isinstance(sub, dict) else "") or ""
        sub_root = str(sub_root).strip().lower()
        sub_proof = (sub.get("proof") if isinstance(sub, dict) else None) or []
        if sub_size <= 0 or sub_size >= size:
            return wresp({"status": 422, "code": "E_NOT_SUBTREE",
                          "detail": "subtree size must be positive and smaller than the "
                                    "checkpoint size"})
        k = sub_size
        while k % 256 == 0:
            k //= 256
        if k != 1:
            return wresp({"status": 422, "code": "E_NOT_SUBTREE",
                          "detail": "a subtree size must be 256**k; %d is not"
                                    % sub_size})
        if len(sub_root) != 64:
            return wresp({"status": 422, "code": "E_BAD_SUBTREE_ROOT",
                          "cosigned": False,
                          "detail": "subtree root must be a 64-character hex digest"})
        try:
            sub_ok = _mth_verify_consistency(sub_size, size,
                                             bytes.fromhex(sub_root),
                                             bytes.fromhex(root),
                                             [bytes.fromhex(h) for h in sub_proof])
        except Exception:
            sub_ok = False
        if not sub_ok:
            return wresp({"status": 422, "code": "E_BAD_CONSISTENCY_PROOF",
                          "cosigned": False,
                          "meaning": "the subtree is not shown to be a prefix of this "
                                     "checkpoint; a signature without that proof would "
                                     "vouch for an unmoored tree"})
        signed = 0
        if isinstance(wire, str):
            for line in wire.split("\n"):
                if line.startswith("\u2014 "):
                    signed += 1
        if signed > 1:
            return wresp({"status": 422, "code": "E_TOO_MANY_SIGNATURES",
                          "cosigned": False,
                          "detail": "%d signature lines on one subtree; /sign-subtree "
                                    "expects exactly one" % signed})
        return wresp({"status": 200, "code": "OK", "subtree_cosigned": True,
                      "subtree": {"size": sub_size, "root": sub_root},
                      "checkpoint": {"size": size, "root": root},
                      "cosigned": bool(a.get("sign")),
                      "reason_not_signed": None if a.get("sign") else
                      "answering the protocol does not sign it; sign=true would",
                      "signing": _pqc_signing_status()})
    accepted = {"status": 200, "code": "OK",
                "would_cosign": {"kid": kid or None, "origin": origin,
                                 "size": size, "root": root}}
    # v0.29: signing stays opt-in. The default answer describes what a witness
    # would do; `sign=true` makes this deployment actually do it, and then the
    # algorithm has to be one it can issue under - a missing backend is reported
    # as E_PQC_UNAVAILABLE, never satisfied with an Ed25519 signature.
    if a.get("sign"):
        want = (a.get("alg") or "ed25519").strip().lower()
        stmt = checkpoint_statement(origin, size, root, kid or active_signer_kid(),
                                    old_size or None, st["root"] if st else None)
        if want == "ed25519":
            sig = sign_payload(stmt)
            accepted.update({"cosigned": True, "alg": "ed25519", "signature": sig,
                             "statement": stmt,
                             "signer_pubkey": SIGN_PUB.hex(),
                             "kid": kid or active_signer_kid()})
        elif want.startswith("ml-dsa"):
            sig, pub, reason = _pqc_sign(
                canonical(stmt, stmt.get("canon") or NEW_CANON).encode("utf-8"), want)
            if not sig:
                return wresp({"status": 422 if reason != "E_PQC_UNAVAILABLE" else 501,
                              "code": reason, "cosigned": False,
                              "alg": want, "signing": _pqc_signing_status(),
                              "meaning": "the requested algorithm cannot be issued here; "
                                         "signing with a different one would produce a "
                                         "signature that verifies and is not what you "
                                         "asked for"})
            accepted.update({"cosigned": True, "alg": want, "signature": sig,
                             "statement": stmt, "signer_pubkey": pub,
                             "kid": kid or active_signer_kid()})
        else:
            return wresp({"status": 422, "code": "E_ALG_UNKNOWN", "cosigned": False,
                          "alg": want,
                          "meaning": "signable algorithms here: ed25519, ml-dsa-44, "
                                     "ml-dsa-65"})
    else:
        accepted.update({"cosigned": False,
                         "reason_not_signed": "this call answers the protocol; it does "
                                              "not issue a signature. A cosignature "
                                              "here would be this deployment vouching "
                                              "for your log.",
                         "next": "a real witness signs the note body and returns a "
                                 "cosignature line"})
    accepted["signing"] = _pqc_signing_status()
    return wresp(accepted)


COSE_VDS_RFC9162_SHA256 = 1
COSE_ALG_ED25519 = -19


def _cose_sign1(protected, unprotected, payload, seed):
    """A detached-payload COSE_Sign1 (tag 18), signed over Sig_structure.

    RFC 9052 §4.4: the signature covers CBOR(["Signature1", protected,
    external_aad, payload]) - never the encoded message. Signing the message
    instead is the classic way to produce something that looks like COSE and
    verifies nowhere.
    """
    prot_b = _cbor_enc(protected)
    sig_struct = _cbor_enc(["Signature1", prot_b, b"", payload])
    sig = ed25519_mini.sign(sig_struct, seed)
    body = _cbor_enc([prot_b, unprotected, None, sig])
    return b"\xd2" + body


def _hexify(o):
    """bytes -> hex for anything heading into JSON. CBOR wants bytes, JSON does not."""
    if isinstance(o, (bytes, bytearray)):
        return bytes(o).hex()
    if isinstance(o, list):
        return [_hexify(x) for x in o]
    if isinstance(o, dict):
        return {k: _hexify(v) for k, v in o.items()}
    return o


def _cose_verify(cose_bytes, payload):
    """Check a COSE_Sign1 we built. Returns (ok, reason, protected, unprotected)."""
    if not cose_bytes or cose_bytes[0] != 0xD2:
        return False, "E_NOT_COSE_SIGN1", None, None
    try:
        arr, _ = _cbor_dec(cose_bytes, 1)
        prot_b, unprot, _detached, sig = arr
        prot, _ = _cbor_dec(prot_b, 0)
    except Exception as exc:
        return False, "E_BAD_COSE: %s" % exc, None, None
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        return False, "E_BAD_COSE_SIGNATURE", prot, unprot
    sig_struct = _cbor_enc(["Signature1", prot_b, b"", payload])
    pub = bytes(SIGN_PUB)
    return (ed25519_mini.verify(bytes(sig), sig_struct, pub), "OK",
            _hexify(prot), _hexify(unprot))


def tool_receipt_cose(a):
    """Emit an RFC 9942-shaped COSE_Sign1 receipt for one receipt leaf.

    v0.31: the receipt format finished standardising, and it is the only
    envelope a third party can consume without reading our JSON. This builds it:
    protected {alg, CWT claims, vds}, unprotected vdp carrying [tree_size,
    leaf_index, inclusion_path], payload detached. It is not a registration and
    not a Transparent Statement - the transparency service is still this host,
    and `conformance` names which parts are actually checked.
    """
    if a.get("verify") and a.get("cose_b64"):
        try:
            raw = base64.b64decode(a["cose_b64"])
            payload = base64.b64decode(a.get("payload_b64") or "")
            if not payload:
                payload = json.loads(a.get("payload_json") or "{}").__str__().encode()
        except Exception as exc:
            return error("E_BAD_REQUEST: %s" % exc)
        ok, reason, prot, unprot = _cose_verify(raw, payload)
        return result({"valid": ok, "reason": reason,
                       "protected": prot, "unprotected": unprot,
                       "note": "checked against this host's signing key; a third party "
                               "must substitute its own pinned key"})
    cp, row = _newest_checkpoint((a.get("root") or "").strip().lower())
    if not cp:
        return error("E_NO_CHECKPOINT: publish a checkpoint first")
    leaves = _receipt_leaves()
    if not leaves:
        return error("E_EMPTY_LOG: no receipts to receipt")
    if len(leaves) != int(cp.get("size") or 0):
        return error("E_STALE_CHECKPOINT: the newest checkpoint does not cover the "
                     "current receipts")
    try:
        idx = int(a.get("index"))
    except Exception:
        idx = len(leaves) - 1
    if idx < 0 or idx >= len(leaves):
        return error("E_BAD_REQUEST: index %d outside a log of %d leaves" % (idx, len(leaves)))
    rec_row = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id "
                         "LIMIT 1 OFFSET ?", (TENANT, idx)).fetchone()
    if rec_row is None:
        return error("E_NO_RECEIPT at index %d" % idx)
    payload = canonical(_receipt_export_record(rec_row), NEW_CANON).encode("utf-8")
    if _mth_leaf(payload) != leaves[idx]:
        return error("E_LEAF_MISMATCH: the record at %d does not hash to leaf %d" % (idx, idx))
    path = _mth_path(idx, leaves)
    if not _mth_verify_inclusion(leaves[idx], idx, len(leaves),
                                 path, bytes.fromhex(cp["root"])):
        return error("E_BAD_INCLUSION_PROOF at index %d" % idx)
    seed, _pub, kid = _active_key()
    protected = {1: COSE_ALG_ED25519,
                 15: {"iss": kid, "sub": rec_row["receipt_id"]},
                 395: COSE_VDS_RFC9162_SHA256}
    # vdp carries raw 32-byte hashes in CBOR and hex in JSON; one value, two
    # encodings, so neither side has to guess which it is reading.
    unprotected_cbor = {396: {-1: [len(leaves), idx, [bytes(p) for p in path]]}}
    unprotected = {396: {-1: [len(leaves), idx, [p.hex() for p in path]]}}
    cose = _cose_sign1(protected, unprotected_cbor, payload, seed)
    out = {"format": "COSE_Sign1 (tag 18), detached payload",
           "cose_b64": base64.b64encode(cose).decode(),
           "cose_sha256": hashlib.sha256(cose).hexdigest(),
           "payload_b64": base64.b64encode(payload).decode(),
           "payload_sha256": hashlib.sha256(payload).hexdigest(),
           "protected": protected, "unprotected": unprotected,
           "signer_pubkey": SIGN_PUB.hex(),
           "checkpoint": {"log_id": cp.get("log_id"), "size": cp.get("size"),
                          "root": cp.get("root")},
           "conformance": {
               "conformant": ["COSE_Sign1 tag 18, four-element array",
                              "protected 1=alg(-19 Ed25519 per RFC 9864), "
                              "15=CWT claims{iss,sub}, 395=vds(1=RFC9162_SHA256)",
                              "unprotected 396=vdp{-1:[tree_size,leaf_index,"
                              "inclusion_path]}",
                              "payload detached (nil), signature over Sig_structure",
                              "inclusion path is the RFC 6962 audit path"],
               "not_claimed": ["registration with a transparency service",
                               "Transparent Statement issuance",
                               "RFC 9942 receipt-profile review by anyone but us"]},
           "boundary": "a receipt says this leaf was in this tree. It does not say the "
                       "statement was true, and registration is what would make it "
                       "someone else's claim rather than ours."}
    vpath = (a.get("path") or "").strip()
    if vpath:
        os.makedirs(os.path.dirname(os.path.abspath(vpath)) or ".", exist_ok=True)
        with open(vpath, "wb") as f:
            f.write(cose)
        out["path"] = vpath
    ok, reason, _p, _u = _cose_verify(cose, payload)
    out["self_check"] = {"valid": ok, "reason": reason}
    if not ok:
        return error("E_COSE_SELF_CHECK_FAILED: %s" % reason)
    return result(out)


def tool_interop_map(a):
    """Map our records onto the two field sets outsiders actually consume.

    v0.31: the MCP-gateway consensus settled on a small set of audit fields
    (caller, tool, server, status, request_id, session_id, on-behalf-of), and
    nothing in that world publishes a signed, Merkle-anchored record. We have
    the anchor and not the fields; they have the fields and not the anchor. A
    mapping table is the only honest artefact until one side moves: every field
    is marked direct, partial or absent, so a reader can see what a collector
    would still have to fill in.
    """
    line = db.execute("SELECT detail, chain_hash FROM attestations WHERE tenant=? AND "
                      "kind='receipt' ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    sample = {}
    try:
        sample = json.loads(line["detail"]) if line else {}
    except Exception:
        sample = {}
    ours = sorted(sample.keys())
    gateway = {
        "caller": {"ours": "injections.caller (asserted per search)", "state": "direct",
                   "detail": "recorded since v0.32 on every injection-ledger row, and "
                             "reported back as caller.authenticated=false: it is what the "
                             "caller said, not who it proved to be. Writes outside "
                             "memory.search still do not carry it."},
        "tool": {"ours": "action_class / action", "state": "partial",
                 "detail": "we name the action, which is finer than the tool name but is "
                           "not the same namespace a gateway uses"},
        "server": {"ours": "toolface_sha256 (in server_attest and tiles/toolface.json)",
                   "state": "direct",
                   "detail": "a digest of the whole tool surface, not just a name"},
        "status": {"ours": "verdict / reason on the record", "state": "direct",
                   "detail": "refusals are recorded as refusals, not as absent rows"},
        "request_id": {"ours": "record_id", "state": "partial",
                       "detail": "unique within this log, not coordinated with a gateway"},
        "session_id": {"ours": "session (injection ledger)", "state": "partial",
                       "detail": "exists for searches and injections, not for every call"},
        "on_behalf_of": {"ours": "injections.on_behalf_of", "state": "partial",
                         "detail": "recorded when supplied, flagged incomplete when it "
                                   "names a delegate without a caller. It is a label, not "
                                   "an identity chain: nothing here proves the delegation."},
    }
    return result({
        "gateway_audit_fields": gateway,
        "our_fields": ours,
        "what_we_add_to_a_gateway": ["record_id + chain_hash over every record",
                                     "prev_hash linkage, so deletion and reordering show",
                                     "inclusion in a Merkle tree with a published checkpoint",
                                     "tool surface digest that can be pinned out of band"],
        "what_a_gateway_adds_to_us": ["identity verification behind caller and "
                                      "on-behalf-of (we record the claim, not the proof)",
                                      "per-tool authorization decisions",
                                      "the request/session ids a SIEM correlates on"],
        "portability": "neither side's format is portable today: gateway audit records are "
                       "private to each vendor, and ours is JSONL with a chain. The two "
                       "lists above are the whole overlap.",
        "dir": os.path.join(DATA_DIR, "interop"),
    })


def tool_scitt_registration(a):
    """Shape an execution receipt for SCITT registration, and say what it is not.

    Field alignment is not registration. This builds the payload a registrar
    would receive; it submits nothing, holds no transparency service, and does
    not claim SCITT conformance.
    """
    receipt_id = (a.get("receipt_id") or "").strip()
    row = None
    if receipt_id:
        row = db.execute("SELECT * FROM execution_receipts WHERE tenant=? AND receipt_id=?",
                         (TENANT, receipt_id)).fetchone()
    if row is None:
        row = db.execute("SELECT * FROM execution_receipts WHERE tenant=? "
                         "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    if row is None:
        return error("E_NO_RECEIPT: there is no execution receipt to register")
    try:
        detail = json.loads(row["detail"]) if row["detail"] else {}
    except Exception:
        detail = {}
    statement = {"issuer": detail.get("signer_kid") or active_signer_kid(),
                 "subject": row["receipt_id"],
                 "issued_at": row["ts"],
                 "payload_digest": detail.get("payload_digest"),
                 "policy_digest": detail.get("policy_digest"),
                 "signature": row["signature"],
                 "signer_pubkey": detail.get("signer_pubkey")}
    payload = {"profile": "SCITT statement alignment (payload only)",
               "statement": statement,
               "registration": {"spec": "draft-ietf-scitt-architecture (alignment)",
                                "status": "not_submitted",
                                "transparency_service": None,
                                "receipt": None},
               # v0.31: RFC 9943 froze six roles in June 2026. Mapping ours onto
               # them is useful and honest; implementing a role is a different
               # claim. `we_are` says which ones we actually occupy, and every
               # remaining one is named as absent rather than left to inference.
               "role_map": {
                   "Issuer": {"ours": "the signed execution receipt's signer_kid",
                              "we_are": True,
                              "note": "an issuer key this deployment holds; RFC 9943 "
                                      "would want it named in a registration policy"},
                   "Signed Statement": {"ours": "statement{issuer,subject,issued_at,"
                                                "payload_digest,policy_digest,signature,"
                                                "signer_pubkey}",
                                        "we_are": True,
                                        "note": "shape, not conformance: no COSE envelope "
                                                "here - use receipt_cose for that"},
                   "Transparency Service": {"ours": "receipt_merkle + checkpoint + tiles",
                                            "we_are": "partially",
                                            "note": "we run a log and publish it; we do not "
                                                    "verify issuer signatures or maintain "
                                                    "trust anchors, which RFC 9943 requires "
                                                    "of a transparency service"},
                   "Registration Policy": {"ours": None, "we_are": False,
                                           "note": "we have policy.json for writes, not an "
                                                   "artifact admission policy"},
                   "Receipt": {"ours": "receipt_cose (COSE_Sign1, RFC 9942 shape)",
                               "we_are": True,
                               "note": "issued by us, which makes it a log receipt and not "
                                       "a transparency-service receipt"},
                   "Transparent Statement": {"ours": None, "we_are": False,
                                             "note": "requires the service to co-sign the "
                                                     "registered artifact"},
               },
               "standards_state": {
                   "RFC 9943 (architecture)": "Proposed Standard, 2026-06 - stable",
                   "RFC 9942 (COSE receipts)": "Proposed Standard, 2026-06 - stable",
                   "RFC 9995 (COSE hash envelope)": "Proposed Standard, 2026-07 - stable",
                   "RFC 9864 (Ed25519 in COSE)": "stable, 2025-10",
                   "SCRAPI": "blocked in the RFC Editor queue - do not build against it",
                   "CCF receipt profile": "IESG evaluation, telechat 2026-12-17",
                   "MMR receipt profile": "WG document, structure not frozen",
                   "agent memory/execution profiles": "40+ individual drafts, none adopted",
               },
               "advice": "pin the architecture, not any draft. A registration API written "
                         "against a draft that is still blocked is a rewrite waiting to "
                         "happen.",
               "boundary": "no registration, no transparency service, no SCITT "
                           "conformance. A registrar would still have to accept this, and "
                           "its receipt would be the thing that proves registration."}
    # v0.32: the difference between "we prepared a submission" and "we submitted"
    # is the whole value of this block. A registrar account and a transparency
    # service endpoint are things this package cannot create, so the state stays
    # not_submitted and names what would change it.
    payload["submission"] = {
        "state": "not_submitted",
        "payload_ready": True,
        "blocked_by": ["a registrar account (a person, an organisation, and a verified "
                       "domain or key)",
                       "a transparency service endpoint that accepts this statement",
                       "an admission policy at that service; ours is not one"],
        "what_would_change_it": ["POST this statement to a registrar's registration "
                                 "endpoint and store the receipt it returns",
                                 "put that receipt id in this record, so a third party "
                                 "can look it up without trusting us"],
        "first_external_receipt": None,
        "why_it_matters": "until a service that is not us returns a receipt, 'our "
                          "envelope is readable by others' is a claim about our own "
                          "encoder, not evidence",
    }
    path = (a.get("path") or "").strip()
    if path:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=1) + "\n")
        payload["path"] = path
    return result(payload)


def tool_receipt_checkpoint_tiles(a):
    """Write a tlog-tiles v1.0.0 read layout for external auditors.

    v0.31: this used to be "tlog-tiles-shaped". The paths, the level sizes, the
    full-tile width and the partial-tile encoding are now the spec's, so a C2SP
    client can fetch `checkpoint`, discover the tree from tiles, and rebuild any
    proof itself without knowing this code. What a client still cannot get here
    is HTTP semantics (cache headers, pruning, ranges) - this is a directory,
    served by whatever static host you point at it - and the index says exactly
    that instead of implying a server.
    """
    out_dir = a.get("path") or os.path.join(DATA_DIR, "tiles")
    cp, row = _newest_checkpoint((a.get("root") or "").strip().lower())
    if not cp:
        return error("E_NO_CHECKPOINT: publish a checkpoint first")
    rows = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id",
                      (TENANT,)).fetchall()
    leaf_data = [canonical(_receipt_export_record(r), NEW_CANON) for r in rows]
    leaves = [_mth_leaf(x.encode("utf-8")) for x in leaf_data]
    if len(leaves) != int(cp.get("size") or 0):
        return error("E_STALE_CHECKPOINT: the newest checkpoint does not cover the "
                     "current receipts; publish one with receipt_merkle store=true")
    levels = _tlog_tile_levels(leaves)
    if not levels:
        return error("E_EMPTY_LOG: no receipts, so there are no tiles to serve")
    os.makedirs(out_dir, exist_ok=True)

    full_tiles = partial_tiles = 0
    partial_index = []
    for lvl, nodes in enumerate(levels):
        for n, start in enumerate(range(0, len(nodes), 256)):
            chunk = nodes[start:start + 256]
            base = os.path.join(out_dir, "tile", str(lvl),
                                _tile_index_path(n).replace("/", os.sep))
            os.makedirs(os.path.dirname(base), exist_ok=True)
            if len(chunk) == 256:
                # A full tile MUST be exactly 256 hashes: 8,192 bytes.
                with open(base, "wb") as f:
                    f.write(b"".join(chunk))
                full_tiles += 1
                continue
            # A partial tile carries W hashes and nothing else - no zero
            # padding. W is part of the path, so the reader never has to guess
            # how much of an 8 KiB file is real.
            w = len(chunk)
            pdir = base + ".p"
            os.makedirs(pdir, exist_ok=True)
            # v0.31: two partial tiles for one index (width 33 and width 34) make
            # the directory ambiguous - a verifier that walks it can concatenate
            # the wrong pair and get a plausible, wrong root. The spec allows
            # deleting a superseded partial; keeping it is not generosity.
            for stale in os.listdir(pdir):
                if stale != str(w):
                    try:
                        os.remove(os.path.join(pdir, stale))
                    except Exception:
                        pass
            path = os.path.join(pdir, str(w))
            with open(path, "wb") as f:
                f.write(b"".join(chunk))
            partial_tiles += 1
            partial_index.append({"level": lvl, "tile": n, "width": w,
                                  "start_index": n * 256 ** (lvl + 1)})

    # Entry bundles: the level-0 inputs, so a client can hash them itself
    # instead of trusting our leaf digests. uint16 big-endian length prefix.
    bundles = 0
    for n, start in enumerate(range(0, len(leaf_data), 256)):
        chunk = leaf_data[start:start + 256]
        base = os.path.join(out_dir, "tile", "entries",
                            _tile_index_path(n).replace("/", os.sep))
        os.makedirs(os.path.dirname(base), exist_ok=True)
        if len(chunk) == 256:
            path = base
        else:
            edir = base + ".p"
            os.makedirs(edir, exist_ok=True)
            for stale in os.listdir(edir):
                if stale != str(len(chunk)):
                    try:
                        os.remove(os.path.join(edir, stale))
                    except Exception:
                        pass
            path = os.path.join(edir, str(len(chunk)))
        with open(path, "wb") as f:
            for item in chunk:
                raw = item.encode("utf-8")
                if len(raw) > 0xFFFF:
                    return error("E_ENTRY_TOO_LARGE at index %d: %d bytes does not fit "
                                 "the uint16 length prefix"
                                 % (start + chunk.index(item), len(raw)))
                f.write(len(raw).to_bytes(2, "big"))
                f.write(raw)
        bundles += 0 if len(chunk) == 256 else 1

    note_text = _note_text(cp, a.get("format") or "signed-note")
    if not note_text.endswith("\n"):
        note_text += "\n"
    with open(os.path.join(out_dir, "checkpoint"), "w", encoding="utf-8", newline="\n") as f:
        f.write(note_text)
    # v0.28: tiles alone let a reader recompute the *root*, but not show that a
    # particular receipt is in it. Writing each inclusion path as its own file
    # makes that checkable with nothing but the directory and a hash function.
    proofs_written = 0
    if a.get("proofs"):
        inc_dir = os.path.join(out_dir, "inclusion")
        os.makedirs(inc_dir, exist_ok=True)
        for i in range(len(leaves)):
            proof = _mth_path(i, leaves)
            if not _mth_verify_inclusion(leaves[i], i, len(leaves),
                                         proof, bytes.fromhex(cp["root"])):
                return error("E_BAD_INCLUSION_PROOF at index %d: refusing to write a "
                             "proof that does not verify" % i)
            with open(os.path.join(inc_dir, "%d.json" % i), "w", encoding="utf-8") as f:
                json.dump({"index": i, "tree_size": len(leaves),
                           "leaf_sha256": leaves[i].hex(),
                           "path": [p.hex() for p in proof],
                           "root": cp.get("root")}, f, indent=1)
            proofs_written += 1
    # v0.31: the tool surface travels with the log. An auditor pins one file
    # once and any later swap shows up without trusting the process that serves
    # the rest of the directory. Signed separately from the checkpoint so it
    # cannot be confused with a tree claim.
    _tf_body, _tf_face = _toolface()
    _tf_det = signed_body({"kind": "toolface_publish", "toolface_sha256": _tf_face,
                           "tool_count": _tf_body["tool_count"],
                           "version": SERVER_VERSION, "ts": now()})
    with open(os.path.join(out_dir, "toolface.json"), "w", encoding="utf-8") as f:
        json.dump({"toolface": _tf_det, "signature": sign_payload(_tf_det),
                   "public_key": SIGN_PUB.hex(),
                   "out_of_band_pin": _toolface_state(),
                   "how_to_use": "pin toolface_sha256 out of band once; fetch this file "
                                 "later and compare. A mismatch means the tools you "
                                 "audited are not the tools answering."}, f,
                  ensure_ascii=True, sort_keys=True, indent=1)
    with open(os.path.join(out_dir, "index.json"), "w", encoding="utf-8") as f:
        json.dump({"origin": cp.get("log_id"), "size": cp.get("size"),
                   "root": cp.get("root"), "tile_height": 8, "tile_width": 256,
                   "levels": len(levels), "full_tiles": full_tiles,
                   "partial_tiles": partial_tiles, "partials": partial_index,
                   "entry_bundles": bundles, "proofs_written": proofs_written,
                   "hash_rule": "RFC 6962: leaf=SHA-256(0x00||data), "
                                "node=SHA-256(0x01||L||R)",
                   "paths": "tlog-tiles v1.0.0: checkpoint, tile/<L>/<N>[.p/<W>], "
                            "tile/entries/<N>[.p/<W>]",
                   "conformance": {
                       "conformant": ["index encoding (x-prefixed 3-digit groups)",
                                      "level size floor(size/256**l)",
                                      "full tile width 256 / 8192 bytes",
                                      "partial tile width W with no padding",
                                      "entry bundle uint16 big-endian framing",
                                      "checkpoint at <prefix>/checkpoint"],
                       "not_claimed": ["HTTP cache headers and ranges",
                                       "pruning / minimum index",
                                       "multi-prefix serving"]},
                   "checkpoint_chain_hash": row["chain_hash"]}, f, indent=1)
    return result({"status": "written", "path": out_dir, "size": cp.get("size"),
                   "root": cp.get("root"), "levels": len(levels),
                   "full_tiles": full_tiles, "partial_tiles": partial_tiles,
                   "entry_bundles": bundles, "proofs": proofs_written,
                   "conformance": "tlog-tiles v1.0.0 layout: paths, level sizes, tile "
                                  "widths and entry framing follow the spec. HTTP "
                                  "behaviour (cache headers, ranges, pruning) is the "
                                  "host's, and is not claimed here.",
                   "note": "point any static file server at this directory with "
                           "<prefix>/ = its root; checkpoint is text/plain, tiles are "
                           "application/octet-stream"})


def tool_receipt_checkpoint_timestamp(a):
    """v0.26: bind an RFC 3161 token to a receipt-Merkle checkpoint root.

    Reuses the existing TSA path (openssl query + CA verification) so there is
    one implementation of time, not two. Without openssl it refuses rather than
    recording a timestamp it did not obtain.
    """
    root = (a.get("root") or "").strip().lower()
    if not root:
        row = db.execute("SELECT subject FROM attestations WHERE tenant=? AND "
                         "kind='receipt_checkpoint' ORDER BY id DESC LIMIT 1",
                         (TENANT,)).fetchone()
        if not row:
            return error("E_NO_CHECKPOINT: run receipt_merkle store=true first")
        root = row["subject"]
    if not re.fullmatch(r"[0-9a-f]{64}", root):
        return error("root must be a 64-character hex digest")
    cp_row = db.execute("SELECT detail FROM attestations WHERE tenant=? AND "
                        "kind='receipt_checkpoint' AND subject=? ORDER BY id DESC LIMIT 1",
                        (TENANT, root)).fetchone()
    if not cp_row:
        return error("E_NO_CHECKPOINT: no receipt checkpoint for that root")
    try:
        cp = json.loads(cp_row["detail"])
    except Exception:
        cp = {}
    stamp = _resp_data(tool_tsa_anchor({
        "digest": root, "hash_algo": a.get("hash_algo") or "sha256",
        "tsa_url": a.get("tsa_url") or "", "ca_file": a.get("ca_file") or "",
        "tsa_cert_file": a.get("tsa_cert_file") or "",
        "response_file": a.get("response_file") or "",
        "kind": "receipt_checkpoint", "note": a.get("note") or "",
    }))
    if not stamp.get("timestamp_id"):
        return error(str(stamp.get("error") or "E_TSA_FAILED")[:300])
    # A token that openssl cannot tie to this root is not evidence about this
    # root: it was issued for some other digest, or the CA is not this TSA's
    # issuer. Recording it as "bound" would leave a row that every later check
    # reports as failed, so refuse now and name the two usual causes.
    if a.get("ca_file") and stamp.get("verified") is not True:
        return error("E_TSA_NOT_ABOUT_THIS_ROOT: the token does not verify against the "
                     "CA you supplied, so it cannot be bound to this root. Either the "
                     "token was issued for a different digest, or that CA did not issue "
                     "this TSA's certificate. " +
                     str(stamp.get("verify_note") or "")[:200])
    detail = canonical({
        "root": root, "size": cp.get("size"), "prev_size": cp.get("prev_size"),
        "prev_root": cp.get("prev_root"), "timestamp_id": stamp.get("timestamp_id"),
        "attested_time": stamp.get("attested_time") or "",
        "serial": stamp.get("serial") or "", "verified": stamp.get("verified"),
        "tsa_url": stamp.get("tsa_url") or "", "hash_algo": stamp.get("hash_algo"),
        "token_sha256": stamp.get("token_sha256"), "token_path": stamp.get("token_path"),
        "checkpoint_chain_hash": (cp.get("chain_hash") or
                                  db.execute("SELECT chain_hash FROM attestations WHERE "
                                             "tenant=? AND kind='receipt_checkpoint' AND "
                                             "subject=? ORDER BY id DESC LIMIT 1",
                                             (TENANT, root)).fetchone()["chain_hash"]),
    }, NEW_CANON)
    body = {"ts": now(), "kind": "receipt_checkpoint_timestamp", "subject": root,
            "digest": stamp.get("token_sha256") or "", "detail": detail, "tenant": TENANT}
    prev, ch = chain_next("attestations", body)
    db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,"
               "prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?)",
               (body["ts"], body["kind"], body["subject"], body["digest"],
                body["detail"], TENANT, prev, ch))
    db.commit()
    return result({"status": "bound", "root": root, "timestamp_id": stamp.get("timestamp_id"),
                   "verified": stamp.get("verified"),
                   "attested_time": stamp.get("attested_time"),
                   "serial": stamp.get("serial"), "token_sha256": stamp.get("token_sha256"),
                   "token_path": stamp.get("token_path"), "chain_hash": ch,
                   "note": "the token attests that this root existed at that time. It does "
                           "not prove the log is complete, and the time is only as good as "
                           "the CA and TSA you pinned."})
