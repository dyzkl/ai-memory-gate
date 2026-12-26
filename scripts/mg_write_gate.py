"""Write gate tools: memory.propose / memory.approve.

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


def tool_propose(a):
    maybe_reload_policy()
    target, content, source = a.get("target", ""), a.get("content", ""), a.get("source", "")
    if not target or not content or not source:
        return error("target / content / source are required")
    # v0.12: a sealed store must not accept a plaintext proposal. Writing into it
    # without the key would mix armored and clear rows and quietly defeat the vault.
    sealed_store = bool(vault_stored_key_id()) or bool(db.execute(
        "SELECT 1 FROM memories WHERE tenant=? AND enc=1 LIMIT 1", (TENANT,)).fetchone())
    if sealed_store:
        if not vault_enabled():
            return error("E_VAULT_KEY_REQUIRED: this store is sealed and MEMORY_GATE_VAULT_KEY "
                         "is unavailable; refusing to write plaintext into it")
        if not vault_key_matches():
            return error("E_VAULT_KEY_MISMATCH: the supplied key is not the one this store was "
                         "sealed with (id %s vs %s)" % (vault_key_id(), vault_stored_key_id()))
    # v0.33 Stage A: resolve a verified kid (or self_asserted) before policy.
    agent_id, sig_err, _auth = _effective_actor(
        a, "propose", target, "proposed_by", a.get("proposed_by", ""))
    if sig_err:
        return sig_err
    # v0.35 P4-B: sensitive writes additionally require an attributed key.
    _attr_err = attribution_refusal(a, "propose", target, _auth)
    if _attr_err:
        return _attr_err
    # v0.34 P2: a malformed team:/project: id is refused before policy, because
    # it would land outside every scope rule while looking correctly stored.
    _scope_err = scope_problem(target)
    if _scope_err:
        return error(_scope_err)
    # v0.10: policy is enforced before anything else is even scanned.
    allowed, why = policy_allows(agent_id, target, "write")
    if not allowed:
        return error(why)
    allowed, why = principal_policy_allows(a.get("proposed_by") or a.get("principal") or agent_id,
                                           target, "write")
    if not allowed:
        return error(why)
    # v0.15: graded disposition instead of one unconditional reject. `block`
    # keeps the old behaviour; `redact` masks the matched spans and writes a
    # redaction receipt; `quarantine` stores the row but keeps it out of recall
    # until a human releases it. Each branch is visible in the reply.
    extra_flags, quarantine_flag, redaction = [], 0, None
    sensitive = scan_sensitive(content)
    if sensitive:
        disp = disposition_for("secrets")
        if disp == "block":
            return error(f"Refused: sensitive data detected ({', '.join(sensitive)}); "
                         f"disposition for 'secrets' is block (redact before proposing)")
        if disp == "redact":
            before = content
            content, redacted = redact_sensitive(content)
            if not redacted:
                return error("E_REDACTION_FAILED: the screen matched but no span could be masked")
            redaction = {"kinds": redacted, "before_sha256": hashlib.sha256(
                before.encode("utf-8")).hexdigest(),
                "after_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest()}
            extra_flags.append("REDACTED: %s masked (%d span/s); a redacted row is less "
                               "dangerous, not provably safe" % (", ".join(redacted), len(redacted)))
        elif disp == "quarantine":
            quarantine_flag = 1
            extra_flags.append("QUARANTINED: stored but withheld from recall until "
                               "quarantine_release")
        else:
            extra_flags.append("SENSITIVE_ALLOWED: disposition for 'secrets' is allow")
    # v0.15: one claim per memory. A session log cannot be recalled at decision
    # time, so it is refused at the gate unless the caller overrides knowingly.
    atomic_ok, atomic_why = content_is_atomic(content)
    if not atomic_ok:
        if not a.get("allow_long_content", False):
            return error("E_NOT_ATOMIC: %s. Pass allow_long_content=true to store it anyway, "
                         "or split it into one claim per memory." % atomic_why)
        extra_flags.append("NON_ATOMIC: %s (overridden by allow_long_content)" % atomic_why)
    anomaly, anomaly_detail = size_anomaly(content)
    if anomaly:
        extra_flags.append("SIZE_ANOMALY: %s characters vs store median %s (x%d) - flagged, not blocked"
                           % (anomaly_detail["chars"], anomaly_detail["store_median"],
                              anomaly_detail["factor"]))

    # v0.13 P1: intake quality gate for rules. A "rule" that cannot be read as
    # "when X then do Y" is a diary entry, and a diary entry is not recallable
    # at decision time - so it is refused at the gate, not cleaned up later.
    kind = (a.get("kind", "") or "fact").strip().lower()
    if kind not in MEMORY_KINDS:
        return error("kind must be one of: " + ", ".join(MEMORY_KINDS))
    if kind == "rule":
        trigger = (a.get("trigger", "") or "").strip()
        action = (a.get("action", "") or "").strip()
        if not trigger or not action:
            return error("E_RULE_NOT_ACTIONABLE: a rule needs both trigger and action "
                         "(when <situation> then <do this>); content alone has no executable shape")
        missing = [w for w in RULE_BANNED_WORDS if w in action]
        if missing:
            return error("E_RULE_NOT_ACTIONABLE: action uses non-operational wording (%s); "
                         "state what to do, not what was learned" % ", ".join(missing))
    # v0.7 P0: value-level tombstone guard - a hard-erased fact cannot re-enter
    # merely by reformatting (case / whitespace) or re-extraction.
    vhash = value_hash(content)
    if vhash in erased_value_hashes():
        return error("E_ERASED_SUBJECT: content matches a value-level tombstone; re-proposal refused")
    # v0.10: duplicate detection. The same fact on the same target is confirmed,
    # not duplicated - a second row would later surface as a false contradiction.
    # v0.10: duplicate detection. The same fact on the same target is confirmed,
    # not duplicated - a second row would later surface as a false contradiction.
    # Dedup is scoped to the user partition: two users recording the same
    # sentence are not each other's duplicate.
    dup_uid = a.get("user_id", "default") or "default"
    dup = db.execute(
        "SELECT id, reconfirmed_count FROM memories WHERE tenant=? AND target=? AND value_hash=? "
        "AND user_id=? AND deleted_at IS NULL AND erased_at IS NULL AND valid_to IS NULL "
        "ORDER BY id DESC LIMIT 1", (TENANT, target, vhash, dup_uid)).fetchone()
    if dup:
        if not a.get("reconfirm", False):
            return result({"status": "duplicate", "duplicate_of": dup["id"],
                           "reconfirmed_count": dup["reconfirmed_count"],
                           "message": "Identical fact already live on this target; "
                                      "pass reconfirm=true to confirm it instead of duplicating."})
        db.execute("UPDATE memories SET reconfirmed_count=reconfirmed_count+1, mentions=mentions+1, "
                   "last_accessed=? WHERE id=? AND tenant=?", (now(), dup["id"], TENANT))
        db.commit()
        return result({"status": "reconfirmed", "memory_id": dup["id"],
                       "reconfirmed_count": dup["reconfirmed_count"] + 1,
                       "message": "Existing memory reconfirmed; no new row written."})
    # v0.7 P1: deterministic evidence binding (optional but checked when present)
    evidence = a.get("evidence", "")
    ev_ok, ev_reason, ev_detail = evidence_check(evidence, content)
    strict_evidence = bool(a.get("require_evidence", False))
    if evidence and not ev_ok:
        return error(f"E_UNGROUNDED: {ev_reason}: {canonical(ev_detail, CANON_LEGACY)}")
    if strict_evidence and not ev_ok:
        return error(f"E_UNGROUNDED: {ev_reason}: {canonical(ev_detail, CANON_LEGACY)}")
    # RFC-1 (2026-12-26): optional explicit evidence reference to a RAW conversation event.
    _eref = ""
    if a.get("evidence_ref"):
        try:
            import mg_evidence_anchor as _EA
            _eref = _EA.normalize_ref(a.get("evidence_ref"))
            if not _EA.find_event(_eref):
                return error("E_EVIDENCE_REF_NOT_FOUND: no conversation event.event_uid=%s" % _eref)
        except Exception as _e:
            return error("E_EVIDENCE_REF_INVALID: " + str(_e)[:160])
        extra_flags.append("EVIDENCE_REF: conversation event %s will be anchored on approval" % _eref)
    # v0.17 P0: the grounding check above catches a summary that asserts MORE
    # than its evidence. It cannot catch one that asserts the OPPOSITE: dropping
    # a negation keeps every noun and every number, so it passes cleanly.
    ev_text_for_qual = ""
    if evidence:
        try:
            _ev = json.loads(evidence) if isinstance(evidence, str) else dict(evidence)
            ev_text_for_qual = str(_ev.get("source_text") or _ev.get("text") or "")
        except Exception:
            ev_text_for_qual = ""
    q_ok, q_findings = qualifier_check(ev_text_for_qual, content)
    if q_findings:
        reversed_findings = [f for f in q_findings if f["type"] == "REVERSED"]
        if reversed_findings and not a.get("allow_qualifier_loss", False):
            return error("E_QUALIFIER_REVERSED: the content asserts a term the evidence negates (%s); "
                         "pass allow_qualifier_loss=true only if the summary really is correct"
                         % canonical(reversed_findings[:2], CANON_LEGACY))
        for f in q_findings:
            if f["type"] == "LOST":
                if a.get("require_qualifiers", False):
                    return error("E_QUALIFIER_LOST: the evidence limits the claim (%s) and "
                                 "require_qualifiers=true" % ", ".join(f["limiters"]))
                extra_flags.append("QUALIFIER_LOST: the evidence limits the claim with %s; "
                                   "the content does not" % ", ".join(f["limiters"]))
            else:
                extra_flags.append("QUALIFIER_REVERSED (overridden): %s" % f.get("term"))
    untr = int(not source_trust(source)[0])
    prot, susp = int(is_protected(target)), int(is_suspicious(content))
    uid = a.get("user_id", "default") or "default"
    derived = a.get("derived_from", "") or ""
    # v0.34 P1: derived_from is a citation. Audit it while the row is still a
    # proposal - after the write, the only remaining option is to distrust the
    # row, which loses the information the citation was meant to carry.
    _dprob = derivation_problems(_derived_ids(derived), agent_id or a.get("proposed_by") or "")
    if _dprob:
        extra_flags.extend("%s: %s" % (p["code"], p["detail"]) for p in _dprob)
        if STRICT_DERIVATION:
            return error("E_DERIVATION: " + "; ".join(p["detail"] for p in _dprob))
    # v0.18 P1: taint inherits along the derivation chain the way sensitivity
    # already does. Any untrusted ancestor within TAINT_INHERIT_MAX_HOPS makes
    # this row untrusted; no model decides it.
    inh_bad, inh_from, inh_depth = inherited_taint(derived)
    if inh_bad:
        # v0.18 P1: the row is marked untrusted, not retyped. Setting the
        # proposal's untrusted flag would make it a third-party claim, which
        # withholds it from recall and demands an acknowledgement - that is
        # suppression, and suppression belongs to policy, not to this check.
        extra_flags.append("TAINT_INHERITED: ancestor %s (depth %d) is untrusted; this row "
                           "is marked untrusted" % (inh_from, inh_depth))
    # v0.18 P2: the laundering channel. An agent that summarises its own store
    # and cites the summary as evidence has produced a claim whose only support
    # is another memory. Content and lineage checks cannot catch that, so the
    # row is marked untrusted at write time rather than judged later. The mark
    # is taint, not claim typing: a laundered row is still the caller's own
    # assertion, and retyping it as a third-party claim would hide it from
    # recall instead of showing it as untrusted.
    laundering, l_from = None, None
    derived_ids = _derived_ids(derived)
    if derived_ids and (not evidence or not ev_ok):
        laundering = ("the row derives from memory %s but carries no verified outside "
                      "evidence" % derived)
        l_from = derived_ids[0]
    elif evidence and ev_ok and ev_text_for_qual and not vault_enabled():
        _same = db.execute("SELECT id FROM memories WHERE tenant=? AND deleted_at IS NULL "
                           "AND content=? LIMIT 1", (TENANT, ev_text_for_qual)).fetchone()
        if _same:
            laundering = ("the cited evidence is memory %s, not an outside source"
                          % _same["id"])
            l_from = _same["id"]
    if laundering:
        inh_bad, inh_from = True, l_from
        extra_flags.append("LAUNDERING_RISK: " + laundering + "; the row is marked untrusted")
    reason = a.get("reason", "")
    # v0.5: tenant is server-enforced; caller cannot choose it.
    # generation is derived lineage depth, default 0, never negative.
    generation = max(0, int(a.get("generation", 0) or 0))
    proposer = agent_id or "agent"  # v0.33 Stage A: bound via verified kid / self_asserted
    # v0.17 P2: which git branch this was learnt on. A fact from a branch that
    # never merged must not read as the project's current state.
    branch = (a.get("branch", "") or "").strip() or None
    # v0.7 P0: corrects=<memory_id> marks a bitemporal correction of a prior fact.
    corrects = a.get("corrects")
    try:
        corrects = int(corrects) if corrects else None
    except Exception:
        return error("corrects must be a memory id")
    if corrects and not db.execute("SELECT 1 FROM memories WHERE id=? AND tenant=?",
                                   (corrects, TENANT)).fetchone():
        return error(f"corrects memory {corrects} does not exist in tenant {TENANT}")
    # v0.9 P1: provenance typing. A claim someone else made is stored as their
    # claim, not as a fact about the user, and is withheld from default recall.
    claimant = (a.get("claimant", "") or "").strip()
    claim_type = "third_party_claim" if (claimant or untr) else "user_fact"
    # v0.11 P0: provenance typing. "Who said it" (claim_type) and "how the fact
    # relates to its source" (provenance) are different questions; a summary of a
    # document and a verbatim quote carry different audit weight.
    provenance = (a.get("provenance", "") or "").strip().lower()
    extractor = (a.get("extractor", "") or "").strip()
    if provenance and provenance not in PROVENANCES:
        return error("provenance must be one of: " + ", ".join(PROVENANCES))
    if not provenance:
        ev_text = ""
        if evidence:
            try:
                ev_text = str((json.loads(evidence) if isinstance(evidence, str) else evidence)
                              .get("text") or (json.loads(evidence) if isinstance(evidence, str)
                                              else evidence).get("source_text") or "")
            except Exception:
                ev_text = ""
        if derived:
            provenance = "derived"
        elif claimant or untr:
            provenance = "asserted"
        elif evidence:
            provenance = "verbatim" if ev_text and content.strip() in ev_text else "summarised"
        else:
            provenance = "asserted"
    if provenance == "extracted" and not extractor:
        return error("E_EXTRACTOR_REQUIRED: provenance=extracted needs extractor (model+version)")
    # v0.16: bootstrap poisoning is an intake question, not only a recall question.
    # The default is to flag - summarising your own work is legitimate - but the
    # disposition can be raised to quarantine or block by policy.
    sr_reasons = self_reinforcement(_derived_ids(derived), proposer, provenance)
    if sr_reasons:
        sr_disp = disposition_for("self_reinforcement")
        why = "; ".join("%s (parent %s)" % (r["why"], r["parent"]) for r in sr_reasons[:3])
        if sr_disp == "block":
            return error("E_SELF_REINFORCEMENT: %s; disposition for 'self_reinforcement' is block" % why)
        if sr_disp == "quarantine":
            quarantine_flag = 1
            extra_flags.append("SELF_REINFORCEMENT (quarantined): " + why)
        else:
            extra_flags.append("SELF_REINFORCEMENT: " + why +
                               "; a summary of a summary is hard to tell from evidence later")
    quorum = int(a.get("quorum", 0) or 0)
    if quorum < 0 or quorum > 5:
        return error("quorum must be between 0 and 5")
    # v0.9 P1: sensitivity label, inherited upward from every parent fact.
    level = (a.get("sensitivity", "") or "internal").strip().lower()
    if level not in SENSITIVITY_LEVELS:
        return error("sensitivity must be one of: " + ", ".join(SENSITIVITY_LEVELS))
    inherited_from = []
    for part in [p.strip() for p in str(derived).split(",") if p.strip()]:
        if part.isdigit():
            prow = db.execute("SELECT sensitivity FROM memories WHERE id=? AND tenant=?",
                              (int(part), TENANT)).fetchone()
            if prow and sensitivity_rank(prow["sensitivity"] or "internal") > sensitivity_rank(level):
                level = prow["sensitivity"]
                inherited_from.append(int(part))
    # v0.10: a namespace can impose a label floor; it wins over caller input.
    floor = namespace_sensitivity_floor(target)
    if floor and sensitivity_rank(floor) > sensitivity_rank(level):
        level = floor
        inherited_from.append("namespace:" + namespace_of(target))
    # v0.19 P0-2: the proposer is part of the approved payload from version 3 on.
    ohash = op_digest(target, content, source, reason, evidence, corrects, vhash, claimant, level,
                      provenance, extractor, proposed_by=proposer, payload_version=3,
                      evidence_ref=(_eref or None))
    sdigest = state_digest_of(TENANT)
    # TTL: proposals expire; default 3600s, overridable via env (0 = no expiry).
    ttl = int(os.environ.get("MEMORY_GATE_APPROVAL_TTL", "3600") or 0)
    expire = (datetime.fromisoformat(now()).timestamp() + ttl) if ttl > 0 else None
    expires_at = datetime.fromtimestamp(expire, timezone.utc).isoformat(timespec="seconds") if expire else None
    cur = db.execute(
        "INSERT INTO proposals(ts,target,content,source,reason,protected,suspicious,untrusted,user_id,derived_from,"
        "op_hash,proposed_by,tenant,generation,state_digest,expires_at,evidence,evidence_verified,value_hash,corrects,"
        "claimant,claim_type,sensitivity,provenance,extractor,quorum,payload_version,enc,kind,quarantine,branch,"
        "taint_inherited,taint_from,evidence_ref) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (now(), target, (vault_seal(content) if vault_enabled() else content), source, reason,
         prot, susp, untr, uid, derived,
         ohash, proposer, TENANT, generation, sdigest, expires_at,
         evidence or "", int(ev_ok), vhash, corrects, claimant or "", claim_type, level,
         provenance, extractor or "", quorum, 3, 1 if vault_enabled() else 0, kind, quarantine_flag,
         branch, int(inh_bad), inh_from, _eref or ""))
    db.execute("UPDATE proposals SET proposer_kid=? WHERE id=? AND tenant=?",
               (active_signer_kid(), cur.lastrowid, TENANT))
    _pproj = str(a.get("project") or "").strip()
    if _pproj:
        db.execute("UPDATE proposals SET project=? WHERE id=? AND tenant=?", (_pproj, cur.lastrowid, TENANT))
    db.commit()
    if redaction:
        _record_redaction(cur.lastrowid, None, redaction, "disposition=redact at intake")
    flags = list(extra_flags)
    if prot:
        flags.append("PROTECTED: approval requires acknowledge_protected=true")
    if susp:
        flags.append("SUSPICIOUS: prompt injection patterns detected")
    if untr:
        flags.append("UNTRUSTED_SOURCE: approval requires acknowledge_untrusted=true")
    if claim_type == "third_party_claim":
        flags.append("THIRD_PARTY_CLAIM: stored as the claimant's assertion; withheld from default recall (" +
                     (claimant or "source marked untrusted") + ")")
    if inherited_from:
        flags.append(f"SENSITIVITY_INHERITED: {level} from parent(s) {inherited_from}")
    if provenance != "asserted":
        flags.append("PROVENANCE: " + provenance +
                     (" via " + extractor if extractor else ""))
    if quorum:
        flags.append("QUORUM: %d endorsement(s) required before approval" % quorum)
    if ev_ok:
        flags.append("GROUNDED: evidence binding verified")
    elif evidence:
        flags.append("UNVERIFIED_EVIDENCE")
    return result({"proposal_id": cur.lastrowid, "status": "pending",
                   "op_hash": ohash[:16], "state_digest": sdigest[:16],
                   "expires_at": expires_at, "tenant": TENANT,
                   "evidence_verified": bool(ev_ok), "evidence_reason": ev_reason,
                   "value_hash": vhash[:16], "corrects": corrects, "evidence_ref": _eref or None,
                   "claim_type": claim_type, "claimant": claimant,
                   "provenance": provenance, "extractor": extractor or None,
                   "quorum": quorum, "kind": kind,
                   "branch": branch,
                   "qualifier_findings": q_findings,
                   "quarantine": bool(quarantine_flag),
                   "redacted": bool(redaction),
                   "self_reinforcement": sr_reasons,
                   "sensitivity": level, "sensitivity_inherited_from": inherited_from,
                   "taint_inherited_from": inh_from,
                   "flags": flags or ["clean"], "message": "Proposal recorded; not persisted yet."})


def tool_approve(a):
    maybe_reload_policy()
    pid = a.get("proposal_id")
    row = db.execute("SELECT * FROM proposals WHERE id=? AND tenant=?", (pid, TENANT)).fetchone()
    if not row:
        return error(f"Proposal {pid} does not exist")
    if row["status"] != "pending":
        return error(f"Proposal {pid} already processed (status={row['status']})")
    _evidence_ref = (row["evidence_ref"] if "evidence_ref" in row.keys() else "") or ""
    if _evidence_ref:
        try:
            import mg_evidence_anchor as _EA
            if not _EA.find_event(_evidence_ref):
                return error("E_EVIDENCE_REF_NOT_FOUND: no conversation event.event_uid=%s" % _evidence_ref)
        except Exception as _e:
            return error("E_EVIDENCE_REF_INVALID: " + str(_e)[:160])
    # v0.12: a sealed pending payload is opened here; without the key the
    # proposal cannot be approved (and is not silently skipped).
    payload = prop_plain(row)
    if payload is None:
        return error("E_VAULT_KEY_REQUIRED: proposal payload is sealed and the vault key "
                     "is unavailable; restore MEMORY_GATE_VAULT_KEY to approve it")
    # P0-1: state-drift guard - the payload approved must equal payload on disk.
    stored_hash = row["op_hash"] if "op_hash" in row.keys() else None
    if stored_hash:
        _pv = int(row["payload_version"] if "payload_version" in row.keys() else 1) or 1
        current_hash = op_digest(
            row["target"], payload, row["source"], row["reason"],
            row["evidence"] if "evidence" in row.keys() else None,
            row["corrects"] if "corrects" in row.keys() else None,
            row["value_hash"] if "value_hash" in row.keys() else None,
            row["claimant"] if "claimant" in row.keys() else None,
            row["sensitivity"] if "sensitivity" in row.keys() else None,
            row["provenance"] if _pv >= 2 else None,
            row["extractor"] if _pv >= 2 else None,
            proposed_by=(row["proposed_by"] if "proposed_by" in row.keys() else None),
            payload_version=_pv, evidence_ref=(_evidence_ref or None))
        if not hmac.compare_digest(stored_hash, current_hash):
            db.execute("UPDATE proposals SET status='rejected', decision_note=? WHERE id=? AND tenant=?",
                       ("blocked: E_STATE_DRIFT payload changed after proposal", pid, TENANT))
            db.commit()
            return error("E_STATE_DRIFT: proposal payload was modified after submission; approval refused")
    # v0.6: single-use - an approval/proposal can only be consumed once.
    if "consumed" in row.keys() and row["consumed"]:
        return error("E_ALREADY_EXECUTED: proposal already consumed")
    # v0.6: TTL expiry.
    if "expires_at" in row.keys() and row["expires_at"]:
        try:
            if datetime.now(timezone.utc) > datetime.fromisoformat(row["expires_at"]):
                db.execute("UPDATE proposals SET status='rejected', decision_note=? WHERE id=? AND tenant=?",
                           ("expired: E_EXPIRED", pid, TENANT))
                db.commit()
                return error("E_EXPIRED: approval window closed")
        except Exception:
            pass
    # v0.6: state-drift - state the diff was computed against must not move.
    if "state_digest" in row.keys() and row["state_digest"]:
        if not hmac.compare_digest(row["state_digest"], state_digest_of(TENANT)):
            db.execute("UPDATE proposals SET status='rejected', decision_note=? WHERE id=? AND tenant=?",
                       ("blocked: E_STATE_DRIFT tenant state changed", pid, TENANT))
            db.commit()
            return error("E_STATE_DRIFT: memory state changed after proposal; re-propose")
    # v0.33 Stage A: approver identity is verified before the self-approval
    # comparison; an unsigned call is self_asserted and can never satisfy the
    # external-approval policy when policy.agents is configured.
    approver, sig_err, ap_auth = _effective_actor(
        a, "approve", row["target"], "approved_by", a.get("approved_by", ""))
    if sig_err:
        return sig_err
    # v0.35 P4-B: approving a sensitive target is itself a sensitive write.
    _attr_err = attribution_refusal(a, "approve", row["target"], ap_auth)
    if _attr_err:
        return _attr_err
    _, ip = _identity_config()
    if ip.get("require_verified_for_self_approval_check") and (POLICY or {}).get("agents") \
            and not ap_auth:
        return error("E_SELF_APPROVAL: unverified approver cannot satisfy external approval")
    if REQUIRE_EXTERNAL_APPROVAL and approver == (row["proposed_by"] or "agent"):
        return error("E_SELF_APPROVAL: policy requires approver != proposer")
    # v0.33 addendum (2026-12-16): the label check above is only a label. Refuse
    # at the key level too: the key that signs the decision must not be the key
    # that proposed it, whatever approved_by says.
    if REQUIRE_DISTINCT_APPROVAL_KEY:
        _prop_kid = (row["proposer_kid"] if "proposer_kid" in row.keys() else None) or ""
        _dec_kid = approval_signer_kid()
        if _prop_kid and _dec_kid and hmac.compare_digest(_prop_kid, _dec_kid):
            return error("E_SELF_APPROVAL_KEY: the key that decides this proposal is the "
                         "key that proposed it; point MEMORY_GATE_APPROVAL_KEY_PATH at a "
                         "separate approval key")
        # fail-closed: a proposal with no recorded proposer_kid predates the
        # key-level check, so "different key" cannot be proven here.
        if not _prop_kid:
            return error("E_SELF_APPROVAL_UNVERIFIED: this proposal has no proposer_kid, "
                         "so approval by a distinct key cannot be proven; re-propose under "
                         "the current version before enabling strict approval-key mode")
    # v0.11 P2: optional endorsement quorum. A quorum never replaces the human
    # approval - it only adds the condition that independent agents endorsed it.
    need = int(row["quorum"]) if "quorum" in row.keys() and row["quorum"] else 0
    if need:
        got = db.execute(
            "SELECT COUNT(DISTINCT agent) FROM endorsements WHERE tenant=? AND proposal_id=? "
            "AND vote='approve' AND agent<>?", (TENANT, pid, row["proposed_by"] or "agent")
        ).fetchone()[0]
        if got < need:
            return error("E_QUORUM_PENDING: %d of %d required endorsements; record them with "
                         "memory.admin(action=endorse, proposal_id=..., agent=...)" % (got, need))
    # v0.15: injection content is still refused by default, but the disposition
    # may be `quarantine`: the row is stored, kept out of recall, and a human has
    # to acknowledge the risk and release it. Silently dropping it hides the
    # attack from the audit trail, which is what let MemGhost-class payloads
    # survive in the first place.
    quarantined = int(row["quarantine"]) if "quarantine" in row.keys() and row["quarantine"] else 0
    if row["suspicious"]:
        disp = disposition_for("injection")
        if disp == "block" or disp == "redact":
            db.execute("UPDATE proposals SET status='rejected', decision_note=? WHERE id=? AND tenant=?",
                       ("blocked: suspicious content", pid, TENANT))
            db.commit()
            return error("Refused: content matches prompt-injection patterns "
                         "(disposition for 'injection' is %s)" % disp)
        if not a.get("acknowledge_suspicious", False):
            return error("E_ACK_REQUIRED: injection patterns present and disposition is "
                         "quarantine; acknowledge_suspicious=true is required to store it quarantined")
        quarantined = 1
    if row["protected"] and not a.get("acknowledge_protected", False):
        return error("Target is write-protected; acknowledge_protected=true is required")
    if row["untrusted"] and not a.get("acknowledge_untrusted", False):
        return error("Source is untrusted; acknowledge_untrusted=true is required")
    ts = now()
    uid = row["user_id"] if "user_id" in row.keys() else "default"
    derived = row["derived_from"] if "derived_from" in row.keys() else ""
    tenant = row["tenant"] if "tenant" in row.keys() else TENANT
    generation = int(row["generation"]) if "generation" in row.keys() else 0
    evidence = row["evidence"] if "evidence" in row.keys() else ""
    ev_verified = int(row["evidence_verified"]) if "evidence_verified" in row.keys() else 0
    vhash = row["value_hash"] if "value_hash" in row.keys() else value_hash(payload)
    corrects = int(row["corrects"]) if "corrects" in row.keys() and row["corrects"] else None
    claimant = (row["claimant"] if "claimant" in row.keys() else "") or ""
    claim_type = (row["claim_type"] if "claim_type" in row.keys() else "user_fact") or "user_fact"
    level = (row["sensitivity"] if "sensitivity" in row.keys() else "internal") or "internal"
    prov = (row["provenance"] if "provenance" in row.keys() else "asserted") or "asserted"
    extr = (row["extractor"] if "extractor" in row.keys() else "") or ""
    # v0.7: value-level guard at commit time too (state may have changed).
    if vhash in erased_value_hashes():
        return error("E_ERASED_SUBJECT: content matches a value-level tombstone at approval")
    valid_from = now_precise()
    # v0.12: field-level vault. When a key is supplied the stored content (and
    # therefore the Markdown mirror) is armored; the FTS row keeps its id but
    # carries no text, and recall goes through the blind index instead.
    stored_content, enc_flag, sealed_tokens = payload, 0, []
    if vault_enabled():
        if not vault_key_matches():
            return error("E_VAULT_KEY_MISMATCH: refusing to write with a key that does not "
                         "match the store (id %s vs %s)" % (vault_key_id(), vault_stored_key_id()))
        stored_content = vault_seal(payload)
        sealed_tokens = blind_tokens(payload)
        enc_flag = 1
    mem_kind = (row["kind"] if "kind" in row.keys() else "fact") or "fact"
    mem_branch = (row["branch"] if "branch" in row.keys() else None) or None
    # v0.18 P1: inheritance is re-evaluated at commit, not only at intake - an
    # ancestor can be marked untrusted between proposal and approval.
    mem_taint_inh = int(row["taint_inherited"]) if "taint_inherited" in row.keys() and row["taint_inherited"] else 0
    mem_taint_from = (row["taint_from"] if "taint_from" in row.keys() else None) or None
    _bad2, _from2, _depth2 = inherited_taint(derived)
    if _bad2:
        mem_taint_inh, mem_taint_from = 1, _from2
    cur = db.execute(
        "INSERT INTO memories(ts,target,content,source,proposal_id,tier,last_accessed,mentions,pinned,user_id,derived_from,"
        "tenant,generation,valid_from,valid_to,superseded_by,evidence,evidence_verified,value_hash,"
        "claimant,claim_type,sensitivity,provenance,extractor,enc,kind,quarantined_at,branch,"
        "taint_inherited,taint_from) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, row["target"], stored_content, row["source"], pid, "L1", ts, 0, 0, uid, derived, tenant, generation,
         valid_from, None, None, evidence or "", ev_verified, vhash,
         claimant, claim_type, level, prov, extr, enc_flag, mem_kind, (ts if quarantined else None),
         mem_branch, mem_taint_inh, mem_taint_from))
    mid = cur.lastrowid
    if "project" in row.keys() and row["project"]:
        db.execute("UPDATE memories SET project=? WHERE id=? AND tenant=?", (row["project"], mid, TENANT))
    # v0.7 bitemporal correction: close the old fact's valid interval and link it.
    superseded = None
    if corrects:
        old = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (corrects, tenant)).fetchone()
        if old:
            db.execute("UPDATE memories SET valid_to=?, superseded_by=? WHERE id=? AND tenant=?",
                       (valid_from, mid, corrects, tenant))
            superseded = corrects
    db.execute("INSERT INTO memory_fts(rowid,content,target,source) VALUES(?,?,?,?)",
               (mid, "" if enc_flag else payload, row["target"], row["source"]))
    if enc_flag:
        for tok in sealed_tokens:
            db.execute("INSERT INTO blind_tokens(memory_id,tok,tenant) VALUES(?,?,?)",
                       (mid, tok, TENANT))
        drop_grams(mid)          # sealed: a plaintext-derived index would defeat the seal
    else:
        reindex_grams(mid, row["target"], payload)
    mem = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
    md_path = write_markdown(mem)
    db.execute("UPDATE memories SET md_path=? WHERE id=? AND tenant=?", (md_path, mid, TENANT))
    db.execute("UPDATE proposals SET status='approved', decision_note=?, approved_by=?, consumed=1 WHERE id=?",
               (a.get("note", ""), approver, pid))
    # v0.18 P0: the attribution is signed and chained inside the same
    # transaction as the row it authorises, so a row and its approval cannot
    # drift apart.
    appr_id, appr_sig, appr_chain = record_approval(
        pid, mid, stored_hash,
        (row["state_digest"] if "state_digest" in row.keys() else None),
        approver, 0, ts,
        proposed_by=(row["proposed_by"] if "proposed_by" in row.keys() else None),
        principal=(a.get("principal") or None))
    # v0.33 Stage B: commit the change and the memory in the same transaction.
    record_change("approve", mid, approver if ap_auth else None,
                  row["state_digest"] if "state_digest" in row.keys() else None,
                  {"proposal_id": pid, "target": row["target"], "tier": "L1"},
                  mem_branch or "main")
    _anchor = None
    if _evidence_ref:
        try:
            import mg_evidence_anchor as _EA
            _anchor = _EA.anchor_event(mid, _evidence_ref, con=db)
        except Exception as _e:
            db.rollback()
            return error("E_EVIDENCE_REF_ANCHOR_FAILED: " + str(_e)[:160])
    db.commit()
    # R8.2 (FAVA-aligned reviewer kind): record whether the approval came from a
    # human operator or an LLM advisory reviewer. Default = human (unchanged).
    _rk = str(a.get("reviewer_kind") or "human").strip().lower()
    if _rk not in ("human", "llm_advisory", "llm_auto"):
        _rk = "human"
    try:
        db.execute("CREATE TABLE IF NOT EXISTS reviewer_kinds(proposal_id integer, memory_id integer, "
                   "reviewer_kind text, reviewer text, ts text, note text)")
        db.execute("INSERT INTO reviewer_kinds(proposal_id,memory_id,reviewer_kind,reviewer,ts,note) "
                   "VALUES(?,?,?,?,?,?)", (pid, mid, _rk, approver or "", ts, a.get("note", "")))
        db.commit()
    except Exception:
        pass
    # v0.7: impact + compliance mapping surfaced to the human approver
    impact = {"layers_written": ["memories", "memory_fts", "markdown"],
              "reversible": True, "reversal": "memory.admin(action=forget, mode=soft)",
              "supersedes": superseded, "evidence_verified": bool(ev_verified),
              "value_hash": vhash[:16],
              "claim_type": claim_type, "claimant": claimant or None,
              "sensitivity": level, "kind": mem_kind,
              "branch": mem_branch,
              "quarantined": bool(quarantined),
               "taint": ("untrusted" if (claim_type == "third_party_claim" or mem_taint_inh)
                         else ("verified" if ev_verified else "trusted")),
               "taint_inherited_from": mem_taint_from,
              "recall_note": ("QUARANTINED: stored but withheld from recall until "
                              "memory.admin(action=quarantine_release)"
                              if quarantined else
                              ("Withheld from default recall: third-party claim"
                               if claim_type == "third_party_claim" else "Admitted to default recall"))}
    return result({"memory_id": mid, "status": "approved", "tier": "L1", "md_path": md_path,
                   "evidence_anchor": ({"event_uid": _anchor["event_uid"],
                                        "quality_rank": _anchor.get("quality_rank")} if _anchor else None),
                   "quarantined": bool(quarantined),
                   "op_hash_verified": bool(stored_hash), "tenant": tenant,
                   "approval_id": appr_id, "approval_signature": appr_sig[:16],
                   "reviewer_kind": _rk,
                   "approval_chain_hash": appr_chain[:16], "approval_retroactive": False,
                   "impact": impact, "compliance": COMPLIANCE_CONTROL_MAP["write_gate"],
                   "compliance_note": "Indicative mapping only; not a legal certification."})
