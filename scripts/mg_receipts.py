"""Execution receipts: record/read helpers.

Part of the Phase5 modular split of memory_gate_server.py.
Functions receive the shared state via _bind_module_globals(ns).
"""
import hashlib
import json
import os
import re
import time
import urllib.request


def _bind_module_globals(ns):
    """Receive the shared memory_gate_server namespace (state + helpers)."""
    g = globals()
    for k, v in ns.items():
        if k not in g:
            g[k] = v


def _receipt_body(row):
    return {
        "kind": "execution_receipt", "receipt_id": row["receipt_id"],
        "ts": row["ts"], "session": row["session"],
        "tool": row["tool"], "action": row["action"],
        "principal": row["principal"], "principal_tier": row["principal_tier"],
        "authorization_before": row["authorization_before"],
        "authorization_after": row["authorization_after"],
        "policy_digest": row["policy_digest"],
        "policy_manifest_digest": row["policy_manifest_digest"],
        "intent_digest": row["intent_digest"], "payload_digest": row["payload_digest"],
        "memory_state_before": row["memory_state_before"],
        "memory_state_after": row["memory_state_after"],
        "config_digest": row["config_digest"], "witness_quorum": row["witness_quorum"],
        "human_involvement": row["human_involvement"], "result_code": row["result_code"],
        "decision": row["decision"], "detail": row["detail"],
        "canon": row["canon"], "alg": row["alg"], "signer_kid": row["signer_kid"],
        "signer_pubkey": row["signer_pubkey"],
    }


def _record_execution_receipt(tool, args, response, session=""):
    """Append a signed Execution Receipt v1 for one governed call.

    This is deliberately a receipt, not an authorization: it records what the
    gate observed, which policy bytes and configuration were active, and the
    before/after memory-state digest. It does not claim that the principal's
    identity was proved; that lives in the principal_bindings chain.
    """
    ts = now()
    arg_obj = args if isinstance(args, dict) else {}
    payload_digest = hashlib.sha256(canonical(
        {"tool": tool, "arguments": arg_obj}, NEW_CANON).encode("utf-8")).hexdigest()
    receipt_id = hashlib.sha256((now_precise() + payload_digest).encode("utf-8")).hexdigest()[:24]
    principal = (arg_obj.get("principal") or arg_obj.get("proposed_by")
                 or arg_obj.get("approved_by") or PROXY_PRINCIPAL or "")
    tier = principal_tier(principal)
    if tool == "memory.approve" or arg_obj.get("approved_by"):
        human = "human_approval"
    elif arg_obj.get("confirmation_type") in HUMAN_INVOLVEMENT:
        human = arg_obj["confirmation_type"]
    elif arg_obj.get("approval_channel"):
        human = "typed_confirmation"
    else:
        human = "none"
    is_error = bool(response.get("isError")) if isinstance(response, dict) else False
    result_code = "E_TOOL_ERROR" if is_error else "ok"
    body = signed_body({
        "kind": "execution_receipt", "receipt_id": receipt_id, "ts": ts,
        "session": session or (arg_obj.get("session") or ""),
        "tool": tool, "action": "invoke", "principal": principal or None,
        "principal_tier": tier,
        "authorization_before": canonical({
            "tool": tool, "policy_sha256": POLICY_SHA256 or None,
            "principal_tier": tier}, NEW_CANON),
        "authorization_after": canonical({
            "result_code": result_code,
            "decision": "deny" if is_error else "allow"}, NEW_CANON),
        "policy_digest": POLICY_SHA256 or "",
        "policy_manifest_digest": _active_manifest_digest(),
        "intent_digest": (arg_obj.get("intent_id") or None),
        "payload_digest": payload_digest,
        "memory_state_before": state_digest_of(TENANT),
        "memory_state_after": state_digest_of(TENANT),
        "config_digest": _config_digest(),
        "witness_quorum": canonical({"configured_min": WITNESS_MIN,
                                     "observed": 0, "status": "not_checked"}, NEW_CANON),
        "human_involvement": human, "result_code": result_code,
        "decision": "deny" if is_error else "allow",
        "detail": (arg_obj.get("reason") or "")[:500],
        "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    chain_body = dict(body, signature=sig, tenant=TENANT)
    prev, chain_hash = chain_next("execution_receipts", chain_body)
    db.execute(
        "INSERT INTO execution_receipts (ts, receipt_id, session, tool, action, principal, "
        "principal_tier, authorization_before, authorization_after, policy_digest, "
        "policy_manifest_digest, intent_digest, payload_digest, memory_state_before, "
        "memory_state_after, config_digest, witness_quorum, human_involvement, result_code, "
        "decision, detail, canon, alg, signer_kid, signer_pubkey, signature, prev_hash, "
        "chain_hash, tenant) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, receipt_id, body.get("session"), tool, "invoke", principal or None, tier,
         body["authorization_before"], body["authorization_after"],
         body["policy_digest"], body["policy_manifest_digest"],
         str(body["intent_digest"]) if body["intent_digest"] else None,
         payload_digest, body["memory_state_before"], body["memory_state_after"],
         body["config_digest"], body["witness_quorum"], human, result_code,
         body["decision"], body["detail"], NEW_CANON, SIGN_ALG, body["signer_kid"],
         body["signer_pubkey"], sig, prev, chain_hash, TENANT))
    db.commit()
    return receipt_id


def tool_execution_receipt(a):
    action = (a.get("receipt_action") or "create").strip().lower()
    if action == "create":
        rid = _record_execution_receipt(
            a.get("tool") or "memory.admin", a, {"isError": False}, a.get("session", ""))
        row = db.execute("SELECT * FROM execution_receipts WHERE tenant=? AND receipt_id=?",
                         (TENANT, rid)).fetchone()
        return result({"status": "recorded", "receipt_id": rid,
                       "chain_hash": row["chain_hash"] if row else None,
                       "principal_tier": row["principal_tier"] if row else None,
                       "policy_manifest_digest": row["policy_manifest_digest"] if row else None})
    if action == "verify":
        rid = (a.get("receipt_id") or "").strip()
        if rid:
            rows = [db.execute("SELECT * FROM execution_receipts WHERE tenant=? AND receipt_id=?",
                               (TENANT, rid)).fetchone()]
        else:
            rows = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id",
                              (TENANT,)).fetchall()
        rows = [r for r in rows if r]
        if not rows:
            return error("E_RECEIPT_NOT_FOUND: no execution receipt matched")
        out, bad = [], []
        for r in rows:
            body = _receipt_body(r)
            sig_state = "signature_ok" if verify_signature(
                body, r["signature"], r["signer_pubkey"]) else "signature_bad"
            if sig_state == "signature_bad":
                bad.append(r["receipt_id"])
            out.append({"receipt_id": r["receipt_id"], "tool": r["tool"],
                        "ts": r["ts"], "signature": sig_state,
                        "chain_hash": r["chain_hash"]})
        return result({"verdict": "valid" if not bad else "invalid", "checked": len(out),
                       "bad": bad, "receipts": out})
    if action == "export":
        path = a.get("path") or os.path.join(DATA_DIR, "execution_receipts.jsonl")
        limit = int(a.get("limit") or 0)
        rows = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        if limit > 0:
            rows = rows[-limit:]
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                rec = dict(_receipt_body(r), signature=r["signature"],
                           prev_hash=r["prev_hash"], chain_hash=r["chain_hash"],
                           tenant=r["tenant"])
                f.write(canonical(rec, CANON_LEGACY) + "\n")
        return result({"status": "exported", "path": path, "receipts": len(rows),
                       "verify": "python scripts/verify_offline.py evidence " + path})
    return error("receipt_action must be create / verify / export")

