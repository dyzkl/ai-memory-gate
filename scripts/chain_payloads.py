#!/usr/bin/env python3
"""Chain payload builders (merged v0.38).
Extracted from memory_gate_server.py for the standalone store verifier.
No runtime deps. Kept in sync with CHAIN_SPECS."""
import json

SIGN_ALG = "Ed25519"

# Standalone verifier context. The server has these as module globals; when
# this file is imported by verify_offline.py they must still resolve. Keep
# them overridable from the environment, defaulting to the local-store values.
import os as _os
TENANT = _os.environ.get("MEMORY_GATE_TENANT", "default")
SIGN_ALG = _os.environ.get("MEMORY_GATE_SIGN_ALG", SIGN_ALG)


def public_key_digest():
    """Fallback key id for legacy payloads that did not store one explicitly."""
    p = _os.environ.get("MEMORY_GATE_KEY_PATH", "")
    if p and _os.path.isfile(p + ".pub"):
        import hashlib
        return hashlib.sha256(open(p + ".pub", "rb").read()).hexdigest()[:16]
    return _os.environ.get("MEMORY_GATE_KEY_ID", "")


def active_signer_kid():
    return _os.environ.get("MEMORY_GATE_SIGNER_KID", "")

def _row_payload_decisions(r):
    keys = r.keys()
    return decisions_chain_payload(
        r["ts"], r["session"], r["decision"], r["reason"], r["alternatives"],
        r["tenant"] if "tenant" in keys else "default",
        r["principal"] if "principal" in keys else None,
        r["payload_version"] if "payload_version" in keys else 1,
        r["authority_ref"] if "authority_ref" in keys else None,
        r["authority_basis"] if "authority_basis" in keys else None,
        r["run_id"] if "run_id" in keys else None,
        r["record_phase"] if "record_phase" in keys else None,
        r["intent_id"] if "intent_id" in keys else None,
        r["action_type"] if "action_type" in keys else None,
        r["target"] if "target" in keys else None,
        r["policy_decision"] if "policy_decision" in keys else None,
        r["authorization_before"] if "authorization_before" in keys else None,
        r["authorization_after"] if "authorization_after" in keys else None)

def _row_payload_authority_verifications(r):
    keys = r.keys()
    return {"ts": r["ts"], "authority_ref": r["authority_ref"],
            "artifact_sha256": r["artifact_sha256"], "verified": r["verified"],
            "signer_kid": r["signer_kid"] if "signer_kid" in keys else None,
            "signer_pubkey": r["signer_pubkey"] if "signer_pubkey" in keys else None,
            "reason": r["reason"] if "reason" in keys else None,
            "detail": r["detail"] if "detail" in keys else None,
            "tenant": r["tenant"] if "tenant" in keys else "default"}

def _row_payload_execution_receipts(r):
    k = r.keys()
    return {
        "kind": "execution_receipt", "ts": r["ts"],
        "receipt_id": r["receipt_id"], "session": r["session"],
        "tool": r["tool"], "action": r["action"], "principal": r["principal"],
        "principal_tier": r["principal_tier"],
        "authorization_before": r["authorization_before"],
        "authorization_after": r["authorization_after"],
        "policy_digest": r["policy_digest"],
        "policy_manifest_digest": r["policy_manifest_digest"],
        "intent_digest": r["intent_digest"], "payload_digest": r["payload_digest"],
        "memory_state_before": r["memory_state_before"],
        "memory_state_after": r["memory_state_after"],
        "config_digest": r["config_digest"], "witness_quorum": r["witness_quorum"],
        "human_involvement": r["human_involvement"], "result_code": r["result_code"],
        "decision": r["decision"], "detail": r["detail"],
        "canon": r["canon"], "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"] if "tenant" in k else "default",
    }

def _row_payload_principal_bindings(r):
    return {
        "ts": r["ts"], "principal": r["principal"], "tier": r["tier"],
        "pubkey_hex": r["pubkey_hex"], "identity_digest": r["identity_digest"],
        "authority_ref": r["authority_ref"], "artifact_sha256": r["artifact_sha256"],
        "signature": r["signature"], "confirmed_by": r["confirmed_by"],
        "note": r["note"], "status": r["status"],
        "tenant": r["tenant"],
    }

def _row_payload_policy_manifests(r):
    return {
        "kind": "policy_manifest", "ts": r["ts"],
        "policy_id": r["policy_id"], "version": r["version"],
        "policy_sha256": r["policy_sha256"], "rules_digest": r["rules_digest"],
        "manifest_digest": r["manifest_digest"], "signature": r["signature"],
        "signer_kid": r["signer_kid"], "signer_pubkey": r["signer_pubkey"],
        "canon": r["canon"], "alg": r["alg"], "status": r["status"],
        "tenant": r["tenant"],
    }

def _row_payload_admission_records(r):
    return {
        "kind": "admission_record", "ts": r["ts"], "admission_id": r["admission_id"],
        "session": r["session"], "tool": r["tool"], "server": r["server"],
        "principal": r["principal"], "caller_agent": r["caller_agent"],
        "txn": r["txn"], "caller_ref": r["caller_ref"], "call_digest": r["call_digest"],
        "policy_pack_digest": r["policy_pack_digest"],
        "config_integrity_digest": r["config_integrity_digest"],
        "decision": r["decision"], "confirm_seq": r["confirm_seq"],
        "reason": r["reason"], "receipt_id": r["receipt_id"],
        "canon": r["canon"], "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"],
    }

def _row_payload_config_integrity_snapshots(r):
    return {
        "kind": "config_integrity_snapshot", "ts": r["ts"],
        "snapshot_id": r["snapshot_id"], "subject": r["subject"],
        "config_digest": r["config_digest"], "files_json": r["files_json"],
        "normalized": r["normalized"], "canon": r["canon"], "alg": r["alg"],
        "signer_kid": r["signer_kid"], "signer_pubkey": r["signer_pubkey"],
        "signature": r["signature"], "tenant": r["tenant"],
    }

def _row_payload_approval_bindings(r):
    return {
        "kind": "approval_binding", "ts": r["ts"], "binding_id": r["binding_id"],
        "intent_id": r["intent_id"], "stage": r["stage"],
        "action_digest": r["action_digest"], "display_digest": r["display_digest"],
        "approver_id": r["approver_id"], "decided_via": r["decided_via"],
        "decision": r["decision"], "prior_binding_id": r["prior_binding_id"],
        "detail": r["detail"], "canon": r["canon"], "alg": r["alg"],
        "signer_kid": r["signer_kid"], "signer_pubkey": r["signer_pubkey"],
        "signature": r["signature"], "tenant": r["tenant"],
    }

def _row_payload_outcome_receipts(r):
    return {
        "kind": "outcome_receipt", "ts": r["ts"], "outcome_id": r["outcome_id"],
        "admission_id": r["admission_id"], "call_digest": r["call_digest"],
        "outcome_class": r["outcome_class"],
        "system_record_digest": r["system_record_digest"],
        "observer_pubkey": r["observer_pubkey"],
        "observer_signature": r["observer_signature"],
        "observer_verified": r["observer_verified"], "detail": r["detail"],
        "canon": r["canon"], "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"],
    }

def _row_payload_tool_trust_grants(r):
    return {
        "kind": "tool_trust_grant", "ts": r["ts"], "grant_id": r["grant_id"],
        "principal": r["principal"], "agent": r["agent"], "tool": r["tool"],
        "max_trust": r["max_trust"], "delegated_by": r["delegated_by"],
        "consent_digest": r["consent_digest"], "expires_at": r["expires_at"],
        "status": r["status"], "detail": r["detail"], "canon": r["canon"],
        "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"],
    }

def _row_payload_erasures(r):
    return {
        "proof_sha256": r["proof"], "memory_id": r["memory_id"],
        "mode": r["mode"], "ts": r["ts"],
        "tenant": r["tenant"] if "tenant" in r.keys() else "default",
    }

def _row_payload_attestations(r):
    return {
        "ts": r["ts"], "kind": r["kind"], "subject": r["subject"],
        "digest": r["digest"], "detail": r["detail"],
        "tenant": r["tenant"] if "tenant" in r.keys() else "default",
    }

def _row_payload_redactions(r):
    return {
        "ts": r["ts"], "proposal_id": r["proposal_id"], "memory_id": r["memory_id"],
        "kinds": r["kinds"], "before_sha256": r["before_sha256"],
        "after_sha256": r["after_sha256"], "tenant": r["tenant"],
    }

def _row_payload_snapshots(r):
    return {
        "ts": r["ts"], "label": r["label"], "state_digest": r["state_digest"],
        "tenant": r["tenant"],
    }

def _row_payload_rollbacks(r):
    return {
        "ts": r["ts"], "snapshot_id": r["snapshot_id"], "mode": r["mode"],
        "affected": r["affected"], "tenant": r["tenant"],
    }

def _row_payload_approvals(r):
    return approvals_chain_payload(
        r["ts"], r["proposal_id"], r["memory_id"], r["op_hash"], r["state_digest"],
        r["approved_by"], r["retroactive"], r["signature"], r["tenant"],
        r["proposed_by"] if "proposed_by" in r.keys() else None,
        r["principal"] if "principal" in r.keys() else None,
        r["alg"] if "alg" in r.keys() else None,
        r["signer_kid"] if "signer_kid" in r.keys() else None,
        r["payload_version"] if "payload_version" in r.keys() else 1)

def _row_payload_claim_events(r):
    return {
        "ts": r["ts"], "memory_id": r["memory_id"], "action": r["action"],
        "actor": r["actor"], "reason": r["reason"], "weight": r["weight"],
        "tenant": r["tenant"],
    }

def _row_payload_agent_identity(r):
    return {
        "tenant": r["tenant"], "kid": r["kid"], "pub_hex": r["pub_hex"],
        "label": r["label"], "role": r["role"], "source": r["source"],
        "verified": r["verified"], "first_seen": r["first_seen"],
    }

def _row_payload_memory_changes(r):
    return {
        "tenant": r["tenant"], "kind": r["kind"], "object_id": r["object_id"],
        "actor_kid": r["actor_kid"], "base_digest": r["base_digest"],
        "state_digest": r["state_digest"], "branch": r["branch"],
        "state_json": r["state_json"], "ts": r["ts"],
    }

def _row_payload_branch_merges(r):
    return {
        "tenant": r["tenant"], "source_branch": r["source_branch"],
        "target_branch": r["target_branch"], "memory_ids": r["memory_ids"],
        "status": r["status"], "reason": r["reason"],
        "requested_by": r["requested_by"], "approved_by": r["approved_by"],
        "decision": r["decision"], "created_at": r["created_at"],
        "resolved_at": r["resolved_at"],
    }

def _row_payload_merge_conflicts(r):
    return {
        "tenant": r["tenant"], "target": r["target"],
        "left_id": r["left_id"], "right_id": r["right_id"],
        "kind": r["kind"], "status": r["status"],
        "resolution": r["resolution"], "resolved_by": r["resolved_by"],
        "resolved_at": r["resolved_at"],
    }

def approval_payload(proposal_id, memory_id, op_hash, state_digest, approved_by,
                     signed_at, retroactive, key_id=None, proposed_by=None, principal=None,
                     alg=None, signer_kid=None, canon=None, payload_version=1, tenant=None):
    """v0.18 P0: the exact statement an approval signature attests to.

    v0.19 P0-2: payload_version 2 binds the proposer and the principal. Before
    that the certificate said who approved and what was approved, but not who
    proposed - and agent_trust computed a posterior over that unbound field.
    Version 1 payloads are rebuilt exactly as they were signed, so every
    certificate issued by v0.18 still verifies.
    """
    p = {"proposal_id": int(proposal_id),
         "memory_id": (int(memory_id) if memory_id else None),
         "op_hash": op_hash or "", "state_digest": state_digest or "",
         "approved_by": approved_by or "", "signed_at": signed_at,
         "retroactive": int(bool(retroactive)),
         "key_id": key_id or public_key_digest(), "tenant": tenant or TENANT}
    if int(payload_version or 1) >= 2:
        p["proposed_by"] = proposed_by or ""
        p["principal"] = principal
        p["alg"] = alg or SIGN_ALG
        p["signer_kid"] = signer_kid or active_signer_kid()
        p["canon"] = canon or NEW_CANON
        p["payload_version"] = 2
    return p

def approvals_chain_payload(ts, proposal_id, memory_id, op_hash, state_digest, approved_by,
                            retroactive, signature, tenant, proposed_by=None, principal=None,
                            alg=None, signer_kid=None, payload_version=1):
    """Chain payload for an approvals row. v2 binds the proposer and the signer."""
    p = {"ts": ts, "proposal_id": proposal_id, "memory_id": memory_id,
         "op_hash": op_hash, "state_digest": state_digest, "approved_by": approved_by,
         "retroactive": retroactive, "signature": signature, "tenant": tenant}
    if int(payload_version or 1) >= 2:
        p["proposed_by"] = proposed_by or ""
        p["principal"] = principal
        p["alg"] = alg or SIGN_ALG
        p["signer_kid"] = signer_kid or ""
        p["payload_version"] = 2
    return p

CHAIN_SPECS = {
    "decisions": _row_payload_decisions,
    "authority_verifications": _row_payload_authority_verifications,
    "execution_receipts": _row_payload_execution_receipts,
    "principal_bindings": _row_payload_principal_bindings,
    "policy_manifests": _row_payload_policy_manifests,
    "admission_records": _row_payload_admission_records,
    "config_integrity_snapshots": _row_payload_config_integrity_snapshots,
    "approval_bindings": _row_payload_approval_bindings,
    "outcome_receipts": _row_payload_outcome_receipts,
    "tool_trust_grants": _row_payload_tool_trust_grants,
    "erasures": _row_payload_erasures,
    "attestations": _row_payload_attestations,
    "redactions": _row_payload_redactions,
    "snapshots": _row_payload_snapshots,
    "rollbacks": _row_payload_rollbacks,
    "approvals": _row_payload_approvals,
    "claim_events": _row_payload_claim_events,
    "agent_identity": _row_payload_agent_identity,
    "memory_changes": _row_payload_memory_changes,
    "branch_merges": _row_payload_branch_merges,
    "merge_conflicts": _row_payload_merge_conflicts,
}
