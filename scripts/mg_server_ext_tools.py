# Auto-extracted by R9 kernel split from memory_gate_server.py.
# Executed in memory_gate_server's globals (exec(compile(...), globals())) to keep
# module-level name resolution identical.

def _jcs_number(x):
    """ECMAScript Number::toString, which is what RFC 8785 requires."""
    if isinstance(x, int) and not isinstance(x, bool):
        if abs(x) > _JCS_MAX_SAFE_INT:
            raise ValueError("integer beyond 2^53 cannot be canonicalised under RFC 8785 "
                             "without precision loss; refusing rather than signing a value "
                             "a verifier would read differently")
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
    n = len(ip) + exp - lead          # value == 0.<digits> * 10**n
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

def op_digest(target, content, source, reason, evidence=None, corrects=None, value_hash_value=None,
              claimant=None, sensitivity=None, provenance=None, extractor=None,
              proposed_by=None, payload_version=2, canon=None, evidence_ref=None):
    """P0-1: hash of the exact operation payload approved by the human.

    v0.7: evidence, correction target and value hash are part of the approved
    payload, so altering any of them after proposal triggers E_STATE_DRIFT.
    v0.9: claimant and sensitivity label join the payload for the same reason -
    who asserted a fact and how sensitive it is cannot be edited post-approval.
    v0.11: provenance and extractor join for payload_version >= 2.
    v0.19 P0-2: proposed_by joins for payload_version >= 3, and the digest is
    taken over RFC 8785 JCS. Payload versions 1 and 2 keep the old shape and the
    old mgc1 serialisation, so every historical op_hash still verifies. The
    proposer was previously outside the approved payload: agent_trust computed a
    posterior over a field that could be rewritten out of band.
    """
    payload = {
        "target": target, "content": content, "source": source,
        "reason": reason or "", "tenant": TENANT,
    }
    if claimant:
        payload["claimant"] = claimant
    if sensitivity and sensitivity != "internal":
        payload["sensitivity"] = sensitivity
    if int(payload_version or 1) >= 2:
        if provenance and provenance != "asserted":
            payload["provenance"] = provenance
        if extractor:
            payload["extractor"] = extractor
    if evidence:
        payload["evidence"] = evidence
    if evidence_ref and int(payload_version or 1) >= 3:
        payload["evidence_ref"] = evidence_ref
    if corrects:
        payload["corrects"] = corrects
    if value_hash_value:
        payload["value_hash"] = value_hash_value
    if int(payload_version or 1) >= 3:
        payload["proposed_by"] = proposed_by or ""
        payload["payload_version"] = 3
        return hashlib.sha256(
            canonical(payload, canon or NEW_CANON).encode("utf-8")).hexdigest()
    return hashlib.sha256(
        canonical(payload, canon or CANON_LEGACY).encode("utf-8")).hexdigest()

def _keyring():
    """kid -> key material. The KEY_PATH key is always resolvable.

    Rotation without history support is worse than no rotation: the old
    signatures would simply stop verifying. So the ring keeps every public key
    it was told about, and verification selects by signer_kid.
    """
    ring = {}
    if KEYRING_PATH and os.path.isfile(KEYRING_PATH):
        try:
            data = json.load(open(KEYRING_PATH, encoding="utf-8"))
        except Exception:
            data = {}
        for e in (data.get("keys") or []):
            try:
                seed = bytes.fromhex(e["seed_hex"]) if e.get("seed_hex") else None
                pub = bytes.fromhex(e["pub_hex"]) if e.get("pub_hex") else (
                    ed25519_mini.public_key(seed) if seed else None)
                if not pub:
                    continue
                ring[_signer_kid(pub)] = {"pub": pub, "seed": seed,
                                          "alg": e.get("alg", SIGN_ALG),
                                          "label": e.get("label", ""),
                                          "active": bool(e.get("active"))}
            except Exception:
                continue
    ring.setdefault(_signer_kid(SIGN_PUB),
                    {"pub": SIGN_PUB, "seed": SIGN_SEED, "alg": SIGN_ALG,
                     "label": "primary", "active": True})
    # Exactly one key may be active, or "which key signed this" depends on
    # dict insertion order. The ring file wins; the local key stays resolvable
    # for verification but stops signing once a rotation is configured.
    if any(e.get("active") for kid, e in ring.items() if kid != _signer_kid(SIGN_PUB)):
        ring[_signer_kid(SIGN_PUB)]["active"] = False
    return ring

def tool_scope_status(a):
    """v0.34 P2: which scopes exist, and who may write in them."""
    rows = db.execute("SELECT target, COUNT(*) AS n FROM memories WHERE tenant=? "
                      "AND deleted_at IS NULL AND erased_at IS NULL GROUP BY target",
                      (TENANT,)).fetchall()
    scopes, malformed = {}, []
    for r in rows:
        bad = scope_problem(r["target"])
        if bad:
            malformed.append({"target": r["target"], "why": bad.split(":", 1)[1].strip()})
            continue
        sc = scope_of(r["target"])["scope"] or "(unscoped)"
        slot = scopes.setdefault(sc, {"rows": 0, "targets": []})
        slot["rows"] += r["n"]
        slot["targets"].append(r["target"])
    agents = sorted({str(rule.get("agent") or "*") for rule in (POLICY.get("rules") or [])})
    for sc, slot in scopes.items():
        sample = slot["targets"][0]
        slot["write_allowed"] = {ag: bool(policy_allows(ag, sample, "write")[0]) for ag in agents}
        slot["targets"] = slot["targets"][:5]
    return result({"tenant": TENANT, "scopes": scopes, "malformed": malformed,
                   "levels": ["team:<id>", "project:<id>"],
                   "agents_seen": agents,
                   "note": ("scope is a policy prefix, not a boundary this gate invents: "
                            "a rule for team:alpha/* covers team:alpha/project:x/... and "
                            "nothing else. The tenant stays the hard boundary; scopes are "
                            "enforced by the same explicit grants as any other target.")})

def tool_agent_identity_status(a):
    """v0.34 P2: proof of key possession vs proof of who that key belongs to.

    The gate can prove a signature. It cannot prove the signer is the person a
    subject names - only the mapping file, written by whoever operates the store,
    says that. An unmapped kid is reported `unattributed` with no subject, because
    inferring a name is exactly the claim this report refuses to make.
    """
    agents, _ = _identity_config()
    mapping, path, map_err = attribution_map()
    rows = []
    for kid, entry in sorted((agents or {}).items()):
        entry = entry if isinstance(entry, dict) else {}
        pub = str(entry.get("pub_hex") or "")
        mp = mapping.get(kid) if isinstance(mapping, dict) else None
        if isinstance(mp, dict):
            mapped_hex = str(mp.get("pub_hex") or "")
            consistent = (not mapped_hex) or (mapped_hex == pub)
            attribution = "attributed" if consistent else "mismatch"
            subject = mp.get("subject") if consistent else None
            issuer = mp.get("issuer") if consistent else None
        else:
            consistent, attribution, subject, issuer = None, "unattributed", None, None
        rows.append({"kid": kid, "label": entry.get("label") or kid,
                     "role": _role_text(entry.get("role")),
                     "active": entry.get("active", True) is not False,
                     "pub_hex_prefix": pub[:16] or None,
                     "attribution": attribution, "subject": subject, "issuer": issuer,
                     "map_consistent": consistent})
    return result({"agents": rows, "map_path": path, "map_error": map_err,
                   "attributed": sum(1 for r in rows if r["attribution"] == "attributed"),
                   "unattributed": sum(1 for r in rows if r["attribution"] == "unattributed"),
                   "mismatched": sum(1 for r in rows if r["attribution"] == "mismatch"),
                   "proof": "key_possession_only",
                   "note": ("a signature proves the signer holds the key; the subject "
                   "column is a claim made by the mapping file, not a verified "
                   "identity. A kid with no mapping stays 'unattributed' on "
                   "purpose - this report will not invent a name for it.")})

def attribution_refusal(a, op, target, authenticated):
    """Refuse a sensitive write made by a key whose owner is not established.

    Off by default: identity is optional in this store, so switching the gate on
    is a deployment decision, not a silent behaviour change. When on it asks a
    narrow question - not "is this agent trustworthy" but "does the mapping file
    attribute this kid at all". An unmapped kid is refused, never guessed, and
    the error names it `proof=key_possession_only` so nobody reads this as an
    identity service.
    """
    if (os.environ.get("MEMORY_GATE_ENFORCE_ATTRIBUTION", "") or "").strip() != "1":
        return None
    if not is_sensitive_target(target, a):
        return None
    if not authenticated:
        return error("E_ATTRIBUTION_REQUIRED: %s on a sensitive target (%r) needs a verified "
                     "agent signature; an unsigned or self_asserted caller is refused "
                     "(proof=key_possession_only: a signature would show who holds the key, "
                     "and the identity map is what names them)"
                     % (op, str(target)[:60]))
    agents, _ = _identity_config()
    kid = str((a.get("agent_sig") or {}).get("kid") or "").strip()
    if not kid or kid not in (agents or {}):
        return error("E_ATTRIBUTION_REQUIRED: %s on a sensitive target needs a kid declared "
                     "in policy.agents" % op)
    state, _subject = attribution_of(kid)
    if state != "attributed":
        return error("E_ATTRIBUTION_UNMAPPED: kid %s is %s - the mapping file does not "
                     "attribute this key to any subject, so a sensitive %s is refused "
                     "(proof=key_possession_only). Add the kid to the identity map to proceed."
                     % (kid, state, op))
    return None

def load_policy():
    """Load policy.json; a present-but-broken file fails closed."""
    global POLICY, POLICY_SHA256, POLICY_SOURCE, POLICY_FILE_SHA, POLICY_MANIFEST_SHA
    path = POLICY_PATH
    if not os.path.isfile(path):
        POLICY_FILE_SHA = ""
        POLICY_MANIFEST_SHA = ""
        POLICY, POLICY_SHA256, POLICY_SOURCE, POLICY_FILE_SHA = dict(DEFAULT_POLICY), "", "", ""
        return POLICY
    raw = open(path, "rb").read()
    POLICY_SHA256 = hashlib.sha256(raw).hexdigest()
    POLICY_FILE_SHA = POLICY_SHA256
    POLICY_SOURCE = path
    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("policy must be a JSON object")
        data.setdefault("rules", [])
        data.setdefault("namespaces", {})
        data.setdefault("default", "deny")
        # v0.33 Stage A: identity config is optional. With no `agents` map the
        # gate behaves exactly as v0.32 (self_asserted), so old deployments and
        # all historical tests are unaffected.
        agents = data.get("agents")
        if agents is not None and not isinstance(agents, dict):
            raise ValueError("policy.agents must be a JSON object")
        data["agents"] = agents or {}
        ip = data.get("identity_policy") or {}
        if not isinstance(ip, dict):
            raise ValueError("policy.identity_policy must be a JSON object")
        ip.setdefault("require_verified_for_quorum", bool(agents))
        ip.setdefault("require_verified_for_self_approval_check", bool(agents))
        ip.setdefault("unverified_label", "self_asserted")
        data["identity_policy"] = ip
        POLICY = data
    except Exception as exc:
        POLICY = {"version": 1, "default": "deny", "rules": [], "namespaces": {},
                  "_error": "policy unreadable: " + str(exc)}
    manifest, _ = _active_policy_manifest()
    POLICY_MANIFEST_SHA = manifest["manifest_digest"] if manifest else ""
    if REQUIRE_POLICY_MANIFEST:
        status = _policy_manifest_status()
        if not status.get("valid"):
            POLICY = {"version": 1, "default": "deny", "rules": [], "namespaces": {},
                      "_error": status.get("reason") or "E_POLICY_MANIFEST_INVALID"}
    return POLICY

def evidence_check(evidence, content):
    """Deterministic grounding check. Returns (verified, reason, detail).

    Evidence is a JSON object with either:
      {"text": verbatim source text, "claims": [substrings asserted], "numbers": [..]}
      {"doc_hash": sha256 of source text, "byte_start": int, "byte_end": int,
       "source_text": text (optional), "claims": [...]}
    Named refusals follow Fireweed's failure vocabulary so a caller learns
    which term could not be grounded instead of receiving a bare rejection.
    """
    if not evidence:
        return False, "NO_EVIDENCE_SUPPLIED", {"note": "proposal carries no evidence span"}
    try:
        ev = json.loads(evidence) if isinstance(evidence, str) else dict(evidence)
    except Exception:
        return False, "EVIDENCE_MALFORMED", {"note": "evidence must be a JSON object"}
    if not isinstance(ev, dict):
        return False, "EVIDENCE_MALFORMED", {"note": "evidence must be an object"}
    text = ev.get("source_text") or ev.get("text") or ""
    doc_hash = ev.get("doc_hash", "")
    if doc_hash:
        if not text:
            return False, "SOURCE_TEXT_UNAVAILABLE", {"doc_hash": doc_hash}
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != doc_hash:
            return False, "DOC_HASH_MISMATCH", {"doc_hash": doc_hash}
    start, end = ev.get("byte_start"), ev.get("byte_end")
    if start is not None or end is not None:
        try:
            start, end = int(start), int(end)
        except Exception:
            return False, "BYTE_RANGE_MALFORMED", {}
        if start < 0 or end <= start or end > len(text.encode("utf-8")):
            return False, "BYTE_RANGE_OUT_OF_BOUNDS", {"start": start, "end": end}
    claims = ev.get("claims") or []
    if isinstance(claims, str):
        claims = [claims]
    span = text.encode("utf-8")[start:end].decode("utf-8", "ignore") if (start is not None and end is not None) else text
    haystack = span or text
    missing = [c for c in claims if str(c) not in haystack]
    if missing:
        return False, "ASSERTS_MORE_THAN_EVIDENCE", {"missing_claims": missing[:5]}
    # Numbers asserted in content must be present in the evidence span.
    content_numbers = re.findall(r"\b\d+(?:\.\d+)?\b", content or "")
    missing_numbers = [n for n in content_numbers if n not in haystack]
    if missing_numbers:
        return False, "NUMERAL_NOT_IN_EVIDENCE", {"missing_numbers": missing_numbers[:5]}
    return True, "GROUNDED", {"doc_hash": doc_hash or hashlib.sha256(text.encode("utf-8")).hexdigest(),
                              "claims_checked": len(claims), "numbers_checked": len(content_numbers)}

def bitemporal_visible(row, valid_at=None, tx_at=None, current_only=True):
    """Return True if a memory version is visible at the requested points.

    valid_at     : business/valid time (valid_from <= t < valid_to)
    tx_at        : transaction time (ts <= t, superseding rows after t excluded)
    current_only : when no valid_at is given, drop closed versions (current view).
                   Set False to keep history in scope (e.g. explicit SUPERSEDED recall).
    """
    vfrom = row["valid_from"] if "valid_from" in row.keys() else None
    vto = row["valid_to"] if "valid_to" in row.keys() else None
    rts = row["ts"] if "ts" in row.keys() else ""
    if valid_at:
        if vfrom and parse_ts(vfrom) > parse_ts(valid_at):
            return False
        if vto and parse_ts(vto) <= parse_ts(valid_at):
            return False
    else:
        if current_only and vto:
            return False
    if tx_at:
        if rts and parse_ts(rts) > parse_ts(tx_at):
            return False
        sup = row["superseded_by"] if "superseded_by" in row.keys() else None
        if sup:
            # A superseding row after tx_at means this version was still current then.
            nxt = db.execute("SELECT ts FROM memories WHERE id=? AND tenant=?", (sup, TENANT)).fetchone()
            if nxt and parse_ts(nxt["ts"]) <= parse_ts(tx_at):
                return False
    return True

def agent_trust_map():
    """Beta(1+held, 1+failed) posterior per proposing agent.

    `held` = approved proposals still live; `failed` = rows from that agent that
    were retracted, challenged or erased since. A posterior is a track record,
    not a verdict on any single row - it flags whose writes deserve a second
    look, which is what recall needs.
    """
    _cached = _fixed_get("trust")
    if _cached is not None:
        return _cached
    out = {}
    for r in db.execute("SELECT proposed_by, COUNT(*) AS n, "
                        "SUM(CASE WHEN payload_version>=3 THEN 1 ELSE 0 END) AS bound "
                        "FROM proposals WHERE tenant=? AND status='approved' GROUP BY proposed_by",
                        (TENANT,)):
        out[(r["proposed_by"] or "agent")] = {"held": int(r["n"]), "failed": 0,
                                              "bound_rows": int(r["bound"] or 0),
                                              "unbound_rows": int(r["n"]) - int(r["bound"] or 0)}
    # Failures are events that contradict a row. Supersession is deliberate, and
    # erasure is a data-subject action - neither says the write was wrong, so
    # neither may lower the posterior. Erased rows are reported separately.
    for r in db.execute(
            "SELECT p.proposed_by AS agent, COUNT(DISTINCT m.id) AS n FROM memories m JOIN proposals p ON p.id=m.proposal_id AND p.tenant=m.tenant WHERE m.tenant=? AND (m.erased_at IS NOT NULL OR m.deleted_at IS NOT NULL) GROUP BY p.proposed_by",
            (TENANT,)):
        out.setdefault(r["agent"] or "agent", {"held": 0, "failed": 0})["erased"] = int(r["n"])
        out.setdefault(r["agent"] or "agent", {"held": 0, "failed": 0}).setdefault("bound_rows", 0)
        out.setdefault(r["agent"] or "agent", {"held": 0, "failed": 0}).setdefault("unbound_rows", 0)
    for r in db.execute(
            "SELECT p.proposed_by AS agent, COUNT(DISTINCT e.memory_id) AS n FROM claim_events e JOIN memories m ON m.id=e.memory_id AND m.tenant=e.tenant JOIN proposals p ON p.id=m.proposal_id AND p.tenant=m.tenant WHERE e.tenant=? AND e.action IN ('challenge','retracted','retract_source') GROUP BY p.proposed_by",
            (TENANT,)):
        out.setdefault(r["agent"] or "agent", {"held": 0, "failed": 0})["failed"] += int(r["n"])
    for agent, c in out.items():
        c.setdefault("erased", 0)
        c.setdefault("bound_rows", 0)
        c.setdefault("unbound_rows", 0)
        # v0.19 P0-2: a posterior over an unbound field is advisory only. The
        # proposer became part of the approved payload in payload_version 3;
        # earlier rows can have proposed_by rewritten out of band, so the
        # numbers below say how much of this track record is actually bound.
        c["attribution_bound"] = c["unbound_rows"] == 0
        a, b = 1 + c["held"], 1 + c["failed"]
        c["alpha"], c["beta"] = a, b
        c["posterior"] = round(a / float(a + b), 3)
        c["verdict"] = "LOW" if c["posterior"] <= TRUST_THRESHOLD else "OK"
    _fixed_put("trust", out)
    return out

def verify_agent_sig(a, op, target, op_digest_value=None):
    """Verify an optional Ed25519 agent signature.

    Returns (kid_or_None, error_or_None, authenticated_bool). Absence of a
    signature is *not* an error: the caller degrades to `self_asserted`, which
    never enters quorum and never satisfies the external-approval comparison.
    Public keys come only from policy.agents - never from the request.
    """
    sig = a.get("agent_sig")
    if not sig:
        return None, None, False
    if not isinstance(sig, dict):
        return None, error("E_AGENT_SIG_INVALID: agent_sig must be an object"), False
    kid = (sig.get("kid") or "").strip()
    sig_hex = (sig.get("sig") or "").strip()
    nonce = (sig.get("nonce") or "").strip()
    ts = (sig.get("ts") or "").strip()
    if not kid or not sig_hex or not nonce or not ts:
        return None, error("E_AGENT_SIG_INVALID: kid/sig/nonce/ts are required"), False
    bad = _agent_policy_error(kid, op)
    if bad:
        return None, bad, False
    agents, _ = _identity_config()
    if not agents:
        return None, None, False
    entry = agents[kid]
    try:
        pub = bytes.fromhex(entry["pub_hex"])
        signature = bytes.fromhex(sig_hex)
    except Exception:
        return None, error("E_AGENT_SIG_INVALID: pub_hex/sig must be hex"), False
    if len(pub) != 32 or len(signature) != 64:
        return None, error("E_AGENT_SIG_INVALID: bad key/signature length"), False
    # kid must equal the RFC 7638 thumbprint of the configured public key.
    if _signer_kid(pub) != kid:
        return None, error("E_AGENT_SIG_INVALID: kid does not match pub_hex"), False
    body = {"canon": "jcs", "payload_version": 4, "op": op,
            "agent": kid, "target": target or "",
            "op_digest": op_digest_value or "", "tenant": TENANT,
            "nonce": nonce, "ts": ts}
    ok = ed25519_mini.verify(signature, jcs_dumps(body), pub)
    if not ok:
        return None, error("E_AGENT_SIG_INVALID: signature does not verify"), False
    # anti-replay: a nonce is single-use for a kid (TTL sweep on read).
    try:
        db.execute("INSERT INTO agent_nonces(kid,nonce,ts) VALUES(?,?,?)", (kid, nonce, ts))
        db.commit()
    except sqlite3.IntegrityError:
        return None, error("E_AGENT_SIG_REPLAY: nonce already used for this kid"), False
    # bind identity in the auditable table (first sighting wins; a changed key
    # for the same kid is refused by UNIQUE and reported, not silently trusted).
    prev, chain = chain_next("agent_identity", {
        "tenant": TENANT, "kid": kid, "pub_hex": entry["pub_hex"],
        "label": entry.get("label") or kid, "role": _role_text(entry.get("role")),
        "source": "policy", "verified": 1, "first_seen": now(),
    })
    try:
        db.execute("INSERT INTO agent_identity(tenant,kid,pub_hex,label,role,source,verified,"
                   "first_seen,prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (TENANT, kid, entry["pub_hex"], entry.get("label") or kid,
                    _role_text(entry.get("role")), "policy", 1, now(), prev, chain))
        db.commit()
    except sqlite3.IntegrityError:
        pass  # already bound; key material is fixed by policy
    return kid, None, True

def tool_reject(a):
    pid = a.get("proposal_id")
    row = db.execute("SELECT status FROM proposals WHERE id=? AND tenant=?", (pid, TENANT)).fetchone()
    if not row:
        return error(f"Proposal {pid} does not exist")
    if row["status"] != "pending":
        return error(f"Proposal {pid} already processed")
    db.execute("UPDATE proposals SET status='rejected', decision_note=? WHERE id=? AND tenant=?", (a.get("reason", ""), pid, TENANT))
    record_change("reject", pid, None, None, {"reason": a.get("reason", "")})
    db.commit()
    return result({"proposal_id": pid, "status": "rejected"})

def derivation_problems(derived_ids, actor):
    """v0.34 P1: what is wrong with citing these memories, before the row exists.

    A flag by default, a refusal under MEMORY_GATE_STRICT_DERIVATION, because
    v0.16 deliberately allowed a dangling citation to be recorded (a citation
    to nothing is still information) and the legacy suite depends on that.

    DERIVATION_DANGLING    cites an id this tenant does not hold
    DERIVATION_ERASED      cites a hard-erased row; citing it would revive it
    DERIVATION_UNREADABLE  the citing agent may not read the parent - summarising
                           a secret it cannot read and publishing the summary is
                           the laundering route a read ACL cannot see
    DERIVATION_CYCLE       the parent ancestry already revisits itself, so depth
                           cannot bound how far the support reaches
    """
    out = []
    if not derived_ids:
        return out
    erased = erased_memory_ids()
    for pid in derived_ids:
        row = db.execute("SELECT id,target,deleted_at FROM memories WHERE id=? AND tenant=?",
                         (pid, TENANT)).fetchone()
        if not row or row["deleted_at"]:
            out.append({"code": "DERIVATION_DANGLING", "id": pid,
                        "detail": "parent %d is not live in this tenant" % pid})
            continue
        if pid in erased:
            out.append({"code": "DERIVATION_ERASED", "id": pid,
                        "detail": "parent %d was hard-erased; a citation cannot revive it"
                                  % pid})
            continue
        if actor:
            ok_read, why = policy_allows(actor, row["target"], "read")
            if not ok_read:
                out.append({"code": "DERIVATION_UNREADABLE", "id": pid,
                            "detail": "agent '%s' may not read %s (%s); deriving from it "
                                      "would publish what the read policy withholds"
                                      % (actor, row["target"], str(why).split(":")[0])})
        cyc = _ancestry_cycle(pid)
        if cyc is not None:
            out.append({"code": "DERIVATION_CYCLE", "id": pid,
                        "detail": "ancestry of parent %d already revisits %d" % (pid, cyc)})
    return out

def tool_touch(a):
    mid = a.get("memory_id")
    if not db.execute("SELECT 1 FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone():
        return error(f"Memory {mid} does not exist")
    db.execute("UPDATE memories SET mentions=mentions+1, last_accessed=? WHERE id=? AND tenant=?", (now(), mid, TENANT))
    db.commit()
    m = db.execute("SELECT mentions,tier FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
    return result({"memory_id": mid, "mentions": m["mentions"], "tier": m["tier"]})

def tool_pin(a):
    mid, pinned = a.get("memory_id"), 1 if a.get("pinned", True) else 0
    if not db.execute("SELECT 1 FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone():
        return error(f"Memory {mid} does not exist")
    db.execute("UPDATE memories SET pinned=? WHERE id=? AND tenant=?", (pinned, mid, TENANT))
    if pinned:
        db.execute("UPDATE memories SET tier='L0' WHERE id=? AND tenant=?", (mid, TENANT))
    db.commit()
    m = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
    write_markdown(m)
    return result({"memory_id": mid, "pinned": pinned, "tier": m["tier"]})

def tool_tier_recompute(a):
    rows = db.execute("SELECT * FROM memories").fetchall()
    changed = []
    for m in rows:
        new = decay_tier(m)
        if new != m["tier"]:
            db.execute("UPDATE memories SET tier=? WHERE id=?", (new, m["id"]))
            changed.append({"id": m["id"], "from": m["tier"], "to": new})
    # v0.14: decay alone only moves a row to a colder shelf; it never asks whether
    # the row is still true. Anything past the revalidation horizon is flagged so
    # recall can say "this has not been re-examined in N days".
    stale = []
    today = datetime.now(timezone.utc)
    for m in db.execute("SELECT id,last_accessed,revalidate_required,pinned FROM memories "
                        "WHERE deleted_at IS NULL AND erased_at IS NULL").fetchall():
        if m["pinned"]:
            continue
        days = (today - parse_ts(m["last_accessed"])).days
        want = 1 if days >= REVALIDATE_DAYS else 0
        if int(m["revalidate_required"] or 0) != want:
            db.execute("UPDATE memories SET revalidate_required=? WHERE id=?", (want, m["id"]))
            if want:
                stale.append({"id": m["id"], "idle_days": days})
    l0 = db.execute("SELECT * FROM memories WHERE tier='L0' AND pinned=0 ORDER BY mentions ASC").fetchall()
    total = sum(len(m["content"]) for m in db.execute("SELECT content FROM memories WHERE tier='L0'").fetchall())
    demoted = []
    for m in l0:
        if total <= L0_CHAR_LIMIT:
            break
        db.execute("UPDATE memories SET tier='L1' WHERE id=?", (m["id"],))
        total -= len(m["content"])
        demoted.append({"id": m["id"], "reason": "L0 char limit"})
    db.commit()
    pending = db.execute("SELECT COUNT(*) FROM memories WHERE revalidate_required=1 "
                         "AND deleted_at IS NULL AND erased_at IS NULL").fetchone()[0]
    return result({"changed": changed, "l0_demoted": demoted, "l0_chars": total,
                   "limit": L0_CHAR_LIMIT, "revalidate_flagged": stale,
                   "revalidate_pending": pending, "revalidate_days": REVALIDATE_DAYS})

def tool_revalidate(a):
    """v0.14 P1: re-examination is an event with a reason, not a silent reset."""
    mid, reason = a.get("memory_id"), a.get("reason", "")
    if not mid:
        return error("memory_id is required")
    row = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (int(mid), TENANT)).fetchone()
    if not row:
        return error("memory %s does not exist in tenant %s" % (mid, TENANT))
    # Asking whether a row is due needs no justification; changing its state does.
    if not int(row["revalidate_required"] or 0):
        return result({"memory_id": int(mid), "status": "not_required",
                       "idle_days": (datetime.now(timezone.utc)
                                     - parse_ts(row["last_accessed"])).days,
                       "revalidate_days": REVALIDATE_DAYS,
                       "message": "This row is inside the revalidation horizon; nothing to do."})
    if not reason:
        return error("reason is required: re-examination without a stated basis is unauditable")
    ts = now()
    db.execute("UPDATE memories SET revalidate_required=0, last_accessed=? WHERE id=? AND tenant=?",
               (ts, int(mid), TENANT))
    _record_claim_event(int(mid), "revalidated", a.get("approved_by", "") or "agent", reason, 1, ts)
    db.commit()
    return result({"memory_id": int(mid), "status": "revalidated", "ts": ts,
                   "reason": reason,
                   "message": "Flag cleared and the re-examination is recorded in the claim "
                              "chain; the row keeps its original value and provenance."})

def tool_tier_list(a):
    rows = db.execute("SELECT id,target,tier,mentions,pinned,content FROM memories ORDER BY tier,id").fetchall()
    groups = {}
    for m in rows:
        g = groups.setdefault(m["tier"], {"count": 0, "chars": 0, "ids": []})
        g["count"] += 1
        g["chars"] += len(m["content"])
        g["ids"].append(m["id"])
    for t in groups:
        groups[t]["ids"] = groups[t]["ids"][:20]
    return result({"tiers": groups, "l0_limit": L0_CHAR_LIMIT})

def tool_decision_log(a):
    """v0.20 P0-3: a decision can name the authority artifact it acted under.

    authority_ref is still caller-supplied. It is recorded, not verified: a
    counterparty must resolve it out of band. High-risk decisions without an
    authority_ref get a chain-local attribution event saying so, so the missing
    authority is named rather than silently absent.
    """
    session, decision, reason = a.get("session", ""), a.get("decision", ""), a.get("reason", "")
    if not session or not decision or not reason:
        return error("session / decision / reason are required")
    ts = now()
    alternatives = a.get("alternatives", "")
    principal = a.get("principal") or None
    authority_ref = a.get("authority_ref") or None
    authority_basis = a.get("authority_basis") or None
    run_id = a.get("run_id") or None
    authorization_before = a.get("authorization_before")
    risk_terms = high_risk_actions(decision + " " + reason)
    authority_event = None
    if risk_terms and not authority_ref:
        authority_event = ("high_risk(%s) recorded without a resolvable authority_ref; "
                           "authority is self-reported, not independently verifiable"
                           % ",".join(risk_terms[:5]))
        authority_basis = ((authority_basis + " | ") if authority_basis else "") + authority_event
    # v0.21 P0-1: an outcome may point back to a pre-execution intent row.
    intent_id = a.get("intent_id")
    intent_refused = None
    if intent_id is not None:
        try:
            iid = int(intent_id)
        except Exception:
            return error("intent_id must be an integer decision id")
        prior = db.execute(
            "SELECT * FROM decisions WHERE id=? AND tenant=? AND record_phase='pre_execution'",
            (iid, TENANT)).fetchone()
        if not prior:
            return error("E_NO_INTENT: no pre_execution decision with that id")
        already = db.execute(
            "SELECT id FROM decisions WHERE intent_id=? AND tenant=?", (iid, TENANT)).fetchone()
        if already:
            return error("E_INTENT_CONSUMED: this intent already has an outcome")
        if not authority_ref:
            authority_ref = prior["authority_ref"] if "authority_ref" in prior.keys() else None
        if not run_id:
            run_id = prior["run_id"] if "run_id" in prior.keys() else None
        if not principal:
            principal = prior["principal"] if "principal" in prior.keys() else None
        if not authorization_before:
            authorization_before = (prior["authorization_before"]
                                    if "authorization_before" in prior.keys() else None)
        intent_id = iid
    auth_before = _auth_state_json(authorization_before)
    auth_after = _auth_state_json(a.get("authorization_after"))
    decision, k1 = chain_text(decision)
    reason, k2 = chain_text(reason)
    alternatives, k3 = chain_text(alternatives)
    authority_basis, k4 = chain_text(authority_basis or "")
    redacted = sorted(set(k1 + k2 + k3 + k4))
    # v0.22: v5 binds the before/after authorization states as well as the
    # v4 phase and intent link; older rows keep their original shape.
    prev, ch = chain_next("decisions", decisions_chain_payload(
        ts, session, decision, reason, alternatives, TENANT, principal, 5,
        authority_ref, authority_basis, run_id, "post_execution", intent_id,
        None, None, None, auth_before, auth_after))
    cur = db.execute(
        "INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant,"
        "principal,payload_version,authority_ref,authority_basis,run_id,record_phase,intent_id,"
        "authorization_before,authorization_after) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, session, decision, reason, alternatives, prev, ch, TENANT, principal, 5,
         authority_ref, authority_basis, run_id, "post_execution", intent_id,
         auth_before, auth_after))
    db.commit()
    return result({"decision_id": cur.lastrowid, "status": "logged", "chain_hash": ch[:16],
                   "authorization_before": auth_before, "authorization_after": auth_after,
                   "canon": NEW_CANON, "principal": principal,
                   "authority_ref": authority_ref, "authority_basis": authority_basis,
                   "run_id": run_id, "record_phase": "post_execution", "intent_id": intent_id,
                   "high_risk_terms": risk_terms,
                   "authority_event": authority_event, "redacted": redacted,
                   "note": ("free text was masked before hashing (%s); the chain row is "
                            "immutable, so masking had to happen first" % ", ".join(redacted))
                           if redacted else None})

def tool_intent_record(a):
    """v0.21 P0-1: record what is about to happen, before it happens.

    This is the enforcement evidence AAT expects: a pre-execution row carrying
    the proposed action, its target and the policy decision. An outcome is
    linked later by passing intent_id to decision_log. Nothing here executes
    the action — the gate records intent, it does not grant authority.
    """
    session = a.get("session", "")
    if not session:
        return error("session is required")
    action_type = (a.get("action_type", "") or "").strip()
    target = (a.get("target", "") or "").strip()
    if not action_type or not target:
        return error("action_type / target are required")
    policy_decision = (a.get("policy_decision", "") or "allow").strip().lower()
    if policy_decision not in ("allow", "deny", "escalate"):
        return error("policy_decision must be allow, deny or escalate")
    ts = now()
    intent_text = "%.120s" % (a.get("intent", "") or "")
    authority_ref = a.get("authority_ref") or None
    run_id = a.get("run_id") or None
    principal = a.get("principal") or None
    risk_terms = high_risk_actions(action_type + " " + target + " " + intent_text)
    intent_text, k1 = chain_text(intent_text)
    redacted = k1
    auth_before = _auth_state_json(a.get("authorization_before"))
    prev, ch = chain_next("decisions", decisions_chain_payload(
        ts, session, "intent:%s:%s" % (action_type, target), intent_text, "", TENANT,
        principal, 5, authority_ref, None, run_id, "pre_execution", None,
        action_type, target, policy_decision, auth_before, None))
    cur = db.execute(
        "INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant,"
        "principal,payload_version,authority_ref,authority_basis,run_id,record_phase,intent_id,"
        "action_type,target,policy_decision,authorization_before,authorization_after) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, session, "intent:%s:%s" % (action_type, target), intent_text, "", prev, ch,
         TENANT, principal, 5, authority_ref, None, run_id, "pre_execution", None,
         action_type, target, policy_decision, auth_before, None))
    db.commit()
    return result({"intent_id": cur.lastrowid, "status": "recorded", "chain_hash": ch[:16],
                   "authorization_before": auth_before,
                   "record_phase": "pre_execution", "action_type": action_type,
                   "target": target, "policy_decision": policy_decision,
                   "high_risk_terms": risk_terms, "redacted": redacted,
                   "link": "pass intent_id to memory.admin(action=decision_log)",
                   "note": "intent is evidence, not permission. It does not execute the action."})

def tool_handoff(a):
    session, limit = a.get("session", ""), min(max(int(a.get("limit", 10)), 1), 50)
    if not session:
        # v0.31: same grammar as memory.search. Two tools, one meaning, one
        # sentence - a newcomer should not have to learn this twice.
        return error("E_SESSION_REQUIRED: session is required. It is any short string "
                     "naming this conversation, used to group its injection-ledger entry, "
                     "e.g. session=\"claude-desktop-1\"")
    # v0.17 P1: a compaction drops the injected memory along with the transcript,
    # so the second half of a long session runs without it. Calling this again
    # with reason=post_compaction is how the resident context comes back.
    reason = (a.get("reason", "") or "").strip()
    header = "# Handoff Brief - %s" % session
    if reason:
        header += " (%s)" % reason
    # v0.6: handoff is tenant-scoped - never leak another tenant's state.
    mem = db.execute("SELECT id,target,content,source,tier,mentions,enc FROM memories "
                     "WHERE tenant=? ORDER BY tier,id LIMIT ?", (TENANT, limit)).fetchall()
    pending = db.execute("SELECT id,target,content,source,protected,suspicious,enc FROM proposals "
                         "WHERE status='pending' AND tenant=? ORDER BY id", (TENANT,)).fetchall()
    inj = db.execute("SELECT id,query,memory_ids,adopted,caller,on_behalf_of FROM injections "
                     "WHERE session=? ORDER BY id DESC LIMIT ?", (session, limit)).fetchall()
    decisions = db.execute("SELECT decision,reason FROM decisions WHERE session=? AND tenant=? ORDER BY id DESC LIMIT 5", (session, TENANT)).fetchall()
    lines = [header, "", "STARTUP CHECKLIST (4 steps):",
             "1. Review L0 resident memories below (authoritative context).",
             "2. Review pending proposals; approve or reject explicitly.",
             "3. Review unadopted injections; mark useful ones adopted.",
             "4. Run health.check before relying on memory state.",
             "", f"MEMORIES BY TIER (latest {len(mem)}):"]
    def _mem_line(m):
        plain = mem_plain(m)
        text = "(sealed: vault key unavailable)" if plain is None else plain[:100]
        return f"- [{m['tier']}] [{m['id']}] {m['target']} <- {m['source']}: {text}"
    lines += [_mem_line(m) for m in mem] or ["- (none)"]
    lines += ["", f"PENDING PROPOSALS ({len(pending)}):"]
    def _prop_line(r):
        plain = prop_plain(r)
        text = "(sealed: vault key unavailable)" if plain is None else plain[:80]
        return f"- [{r['id']}] {r['target']} <- {r['source']}: {text}"
    lines += [_prop_line(r) for r in pending] or ["- (none)"]
    lines += ["", f"RECENT INJECTIONS ({len(inj)}):"]
    lines += [f"- [{i['id']}] q={query_plain(i['query'])} injected="
              f"{len(json.loads(i['memory_ids']))} adopted={i['adopted']}"
              + (f" caller={i['caller']}" if i["caller"] else "")
              + (f" on_behalf_of={i['on_behalf_of']}" if i["on_behalf_of"] else "")
              for i in inj] or ["- (none)"]
    lines += ["", f"DECISIONS ({len(decisions)}):"]
    lines += [f"- {d['decision']} :: {d['reason']}" for d in decisions] or ["- (none)"]
    summary = "\n".join(lines)
    db.execute("INSERT INTO handoffs(ts,session,summary,state_json) VALUES(?,?,?,?)",
               (now(), session, summary, json.dumps({"reason": reason})))
    db.commit()
    cursors = []
    latest = db.execute("SELECT COALESCE(MAX(seq),0) FROM memory_changes WHERE tenant=?",
                        (TENANT,)).fetchone()[0]
    for c in db.execute("SELECT agent_kid,last_seq FROM agent_cursors WHERE tenant=? ORDER BY agent_kid",
                        (TENANT,)):
        cursors.append({"agent_kid": c["agent_kid"], "last_seq": c["last_seq"],
                        "behind": latest - c["last_seq"]})
    lines += ["", f"AGENT CURSORS (latest change seq {latest}):"]
    lines += [f"- {x['agent_kid']}: seq={x['last_seq']} behind={x['behind']}" for x in cursors] \
             or ["- (none registered)"]
    summary = "\n".join(lines)
    return result({"summary": summary, "reason": reason or None,
                   "memories": len(mem), "pending": len(pending),
                   "agent_cursors": cursors, "latest_change_seq": latest,
                   "note": "Call this again with reason=post_compaction after the host compacts "
                           "the conversation: the injected memory goes with the transcript."})

def _embed_health():
    """v0.39: measure the embedding channel instead of leaving it implicit.

    Search silently falls back to lexical scoring when the embed backend is
    unreachable, and the only place that showed up was `gate.backend` on an
    individual search result. An operator asking health.check "is this gate
    fully functional" deserves a direct answer, so the channel is probed here
    and reported as a verdict: ok / off (not configured, by design) / down
    (configured but unreachable) / error (the probe itself failed).
    """
    side = retrieval_sidecar()
    if side is None:
        return {"status": "error", "degraded": True,
                "error": "retrieval_sidecar unavailable"}
    getter = getattr(side, "_embed_cmd", None)
    cmd = ""
    try:
        cmd = (getter() if callable(getter) else "") or ""
    except Exception:
        cmd = ""
    if not cmd:
        return {"status": "off", "degraded": False,
                "note": "MEMORY_GATE_EMBED_CMD not set; lexical scoring only"}
    started = time.time()
    try:
        vecs, err = side._embed_texts(["health probe"])
    except Exception as exc:
        return {"status": "error", "degraded": True,
                "error": "%s: %s" % (type(exc).__name__, str(exc)[:160])}
    ms = int((time.time() - started) * 1000)
    if err:
        return {"status": "down", "degraded": True, "error": str(err)[:200], "ms": ms}
    if not vecs:
        return {"status": "down", "degraded": True, "error": "no vectors returned", "ms": ms}
    return {"status": "ok", "degraded": False, "dim": len(vecs[0]), "ms": ms}

def tool_health_check(a):
    issues = []
    l0 = db.execute("SELECT content,enc FROM memories WHERE tier='L0'").fetchall()
    l0_chars = sum(len(mem_plain(m) or "") for m in l0)
    if l0_chars > L0_CHAR_LIMIT:
        issues.append({"type": "L0_OVERFLOW", "detail": f"{l0_chars} > {L0_CHAR_LIMIT}"})
    # v0.13: a crypto-shredded row intentionally has no Markdown mirror and no
    # indexed text, so it must not be reported as a broken index.
    for m in db.execute("SELECT id,md_path,target FROM memories WHERE shredded_at IS NULL AND deleted_at IS NULL"):
        path = m["md_path"] or os.path.join(MD_DIR, safe_name(m["target"], m["id"]))
        if not os.path.isfile(path):
            issues.append({"type": "MD_MISSING", "detail": f"memory {m['id']}"})
    for m in db.execute("SELECT id FROM memories WHERE shredded_at IS NULL AND deleted_at IS NULL"):
        if not db.execute("SELECT 1 FROM memory_fts WHERE rowid=?", (m["id"],)).fetchone():
            issues.append({"type": "INDEX_MISSING", "detail": f"memory {m['id']}"})
    today = datetime.now(timezone.utc)
    for m in db.execute("SELECT id,tier,last_accessed FROM memories"):
        days = (today - parse_ts(m["last_accessed"])).days
        if days >= COLD_DAYS and m["tier"] != "L4":
            issues.append({"type": "COLD_ENTRY", "detail": f"memory {m['id']} idle {days}d at {m['tier']}"})
    targets = {}
    for m in db.execute("SELECT id,target,content,enc FROM memories"):
        targets.setdefault(m["target"], []).append(m)
    for tgt, rows in targets.items():
        if len(rows) < 2:
            continue
        texts = " ".join((mem_plain(r) or "").lower() for r in rows)
        for pos, neg in [("always", "never"), ("must", "forbid"), ("enable", "disable")]:
            if pos in texts and neg in texts:
                issues.append({"type": "CONTRADICTION", "detail": f"target {tgt}: {pos}/{neg}"})
    # v0.16 P2: references that point at nothing. A derived row whose parent was
    # erased, or a supersession pointing at a row that no longer exists, reads as
    # provenance the gate cannot actually back.
    live_ids = {r["id"] for r in db.execute("SELECT id FROM memories WHERE tenant=? AND erased_at IS NULL",
                                            (TENANT,))}
    for m in db.execute("SELECT id,derived_from,superseded_by FROM memories WHERE tenant=?", (TENANT,)):
        for pid in _derived_ids(m["derived_from"]):
            if pid not in live_ids:
                issues.append({"type": "DANGLING_DERIVED_FROM",
                               "detail": f"memory {m['id']} cites missing parent {pid}"})
        sb = m["superseded_by"]
        if sb and int(sb) not in live_ids:
            issues.append({"type": "DANGLING_SUPERSEDED_BY",
                           "detail": f"memory {m['id']} points at missing successor {sb}"})
    expected_md = {safe_name(m["target"], m["id"]) for m in
                   db.execute("SELECT id,target FROM memories WHERE tenant=?", (TENANT,))}
    if os.path.isdir(MD_DIR):
        for fn in sorted(os.listdir(MD_DIR)):
            if fn.endswith(".md") and fn not in expected_md:
                issues.append({"type": "ORPHAN_MARKDOWN", "detail": fn})
    # v0.39: approval rows sit on the hash chain, so a missing proposal/memory
    # can never be repaired by deleting the row. Surface it instead of hiding it.
    # v0.39.1: accepted-residue baseline. Orphan approvals stay on the hash
    # chain and are still surfaced; rows acknowledged in HEALTH_BASELINE.json
    # are marked acknowledged so accepted residue differs from a new break.
    _acked = set()
    try:
        _bl = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "HEALTH_BASELINE.json")
        if os.path.isfile(_bl):
            for _a in (json.load(open(_bl, encoding="utf-8")).get("acked") or []):
                if isinstance(_a, dict) and _a.get("sig"):
                    _acked.add(_a["sig"])
    except Exception:
        pass

    def _mark_orphan(kind, detail):
        row = {"type": kind, "detail": detail}
        if (kind + "|" + detail) in _acked:
            row["acknowledged"] = True
        issues.append(row)

    for ap in db.execute(
            "SELECT a.id,a.proposal_id,a.memory_id FROM approvals a "
            "WHERE a.tenant=? AND a.proposal_id NOT IN (SELECT id FROM proposals)",
            (TENANT,)):
        _mark_orphan("ORPHAN_APPROVAL",
                     "approval %s cites missing proposal %s" % (ap["id"], ap["proposal_id"]))
    for ap in db.execute(
            "SELECT a.id,a.memory_id FROM approvals a "
            "WHERE a.tenant=? AND a.memory_id IS NOT NULL "
            "AND a.memory_id NOT IN (SELECT id FROM memories)",
            (TENANT,)):
        _mark_orphan("ORPHAN_APPROVAL_MEMORY",
                     "approval %s cites missing memory %s" % (ap["id"], ap["memory_id"]))
    # v0.31: the tool surface is a health signal, not an appendix. A mismatch is
    # the one condition that makes every other line here untrustworthy.
    tfs = _toolface_state()
    if tfs["comparison"] == "mismatch":
        issues.append({"type": "TOOLFACE_PIN_MISMATCH",
                       "detail": "exposed %s..., pinned %s..."
                                 % (tfs["toolface_sha256"][:16], (tfs["pin"] or "")[:16])})
    # v0.39: the embed channel is a health condition, not a footnote a caller has
    # to infer from a fallback backend name on some later search.
    emb = _embed_health()
    if emb.get("degraded"):
        issues.append({"type": "EMBED_UNAVAILABLE" if emb.get("status") == "down"
                       else "EMBED_PROBE_ERROR",
                       "detail": ("%s: %s" % (emb.get("status"), emb.get("error", "")))[:200]})
    _open = sum(1 for _it in issues if not _it.get("acknowledged"))
    _ack = len(issues) - _open
    summary = (f"Health check: {_open} open issue(s), {_ack} acknowledged; L0 {l0_chars}/{L0_CHAR_LIMIT} chars; "
               f"{db.execute('SELECT COUNT(*) FROM memories').fetchone()[0]} memories; "
               f"embed {emb['status']}.")
    db.execute("INSERT INTO health_reports(ts,issues,summary) VALUES(?,?,?)",
               (now(), json.dumps(issues, ensure_ascii=True), summary))
    db.commit()
    return result({"issues": issues, "count": len(issues), "open_count": _open,
                   "acknowledged_count": _ack, "summary": summary,
                   "toolface": tfs, "embed": emb,
                   "build_id": BUILD_ID, "server_version": SERVER_VERSION})

def tool_changes(a):
    """v0.33: declarative incremental pull. No automatic content merge."""
    since = max(0, int(a.get("since_seq", 0) or 0))
    limit = min(max(int(a.get("limit", 50) or 50), 1), 500)
    branch = (a.get("branch", "") or "").strip()
    sql = "SELECT * FROM memory_changes WHERE tenant=? AND seq>?"
    params = [TENANT, since]
    if branch:
        sql += " AND branch=?"
        params.append(branch)
    sql += " ORDER BY seq LIMIT ?"
    params.append(limit + 1)
    rows = db.execute(sql, params).fetchall()
    out = [dict(r) for r in rows[:limit]]
    latest = db.execute("SELECT COALESCE(MAX(seq),0) FROM memory_changes WHERE tenant=?",
                        (TENANT,)).fetchone()[0]
    return result({"changes": out, "latest_seq": latest,
                   "cursor_recommended": out[-1]["seq"] if out else since,
                   "has_more": len(rows) > limit,
                   "base_digest": state_digest_of(TENANT)})

def tool_cursor(a):
    """Set or read this tenant's cursor for a named agent."""
    kid = (a.get("agent_kid", "") or "").strip()
    if not kid:
        return error("agent_kid is required")
    seq = a.get("seq")
    if seq is not None:
        seq = max(0, int(seq))
        latest = db.execute("SELECT COALESCE(MAX(seq),0) FROM memory_changes WHERE tenant=?",
                            (TENANT,)).fetchone()[0]
        if seq > latest:
            return error("E_CURSOR_AHEAD: seq %d exceeds latest %d" % (seq, latest))
        db.execute("INSERT INTO agent_cursors(tenant,agent_kid,last_seq,updated_at) "
                   "VALUES(?,?,?,?) ON CONFLICT(tenant,agent_kid) DO UPDATE SET "
                   "last_seq=excluded.last_seq, updated_at=excluded.updated_at",
                   (TENANT, kid, seq, now()))
        db.commit()
    row = db.execute("SELECT last_seq,updated_at FROM agent_cursors WHERE tenant=? AND agent_kid=?",
                     (TENANT, kid)).fetchone()
    latest = db.execute("SELECT COALESCE(MAX(seq),0) FROM memory_changes WHERE tenant=?",
                        (TENANT,)).fetchone()[0]
    last = row["last_seq"] if row else 0
    return result({"tenant": TENANT, "agent_kid": kid, "last_seq": last,
                   "updated_at": row["updated_at"] if row else None,
                   "latest_seq": latest, "behind": latest - last})

def tool_changes_export(a):
    """v0.34 P3: a signed, self-checking bundle of live memories for offline transfer.

    Not replication and not consensus. It is a snapshot plus a digest plus a
    signature: the receiver can tell whether the bytes it got are the bytes that
    were signed, and nothing more. Ordering between two stores is last-writer-wins
    by `ts`, stated in the bundle rather than discovered after an incident.
    """
    since = int(a.get("since_seq", 0) or 0)
    limit = min(max(int(a.get("limit", 200) or 200), 1), 1000)
    rows = db.execute(
        "SELECT id,target,content,source,ts,value_hash,derived_from,claim_type,"
        "sensitivity,provenance,tier FROM memories WHERE tenant=? AND deleted_at IS NULL "
        "AND erased_at IS NULL AND id>? ORDER BY id LIMIT ?", (TENANT, since, limit)).fetchall()
    records = [dict(r) for r in rows]
    body = signed_body({
        "kind": BUNDLE_KIND, "version": "v0.34", "tenant": TENANT,
        "since_seq": since, "exported_at": now(), "count": len(records),
        "head_sha256": hashlib.sha256(canonical(records, NEW_CANON).encode("utf-8")).hexdigest(),
        "records": records,
        "signer_pubkey": _active_key()[1].hex(),
        "merge_semantics": "last-writer-wins by ts; conflicts are reported at import and "
                           "never resolved by this tool",
        "note": "import turns remote facts into local proposals, not approvals: arriving "
                "over the wire does not make a fact locally decided",
    })
    body["signature"] = sign_payload(body)
    return result(body)

def tool_changes_import(a):
    """v0.34 P3: verify a bundle, report what it disagrees with, propose - never adopt.

    Three refusals happen before anything is written: an unreadable bundle, a bad
    signature, and records that do not hash to the stated head. After that every
    acceptable record becomes a *proposal*, so the local approve gate still decides.
    A conflict means the two stores disagree; it is listed, not silenced by an
    incoming timestamp.
    """
    bundle = a.get("bundle")
    if isinstance(bundle, str):
        try:
            bundle = json.loads(bundle)
        except Exception:
            return error("E_BUNDLE_UNREADABLE: bundle must be an object or a JSON string")
    if not isinstance(bundle, dict) or bundle.get("kind") != BUNDLE_KIND:
        return error("E_BUNDLE_SHAPE: bundle must be a %s object produced by changes_export"
                     % BUNDLE_KIND)
    records = bundle.get("records") or []
    if not isinstance(records, list):
        return error("E_BUNDLE_SHAPE: records must be a list")
    head = hashlib.sha256(canonical(records, NEW_CANON).encode("utf-8")).hexdigest()
    # Digest before signature: these two failures mean different things and an
    # operator needs the right one. Digest = the payload is not what was
    # declared; signature = the declarer is not who it claims.
    if head != bundle.get("head_sha256"):
        return error("E_BUNDLE_DIGEST: records hash to %s, the bundle declares %s; the payload "
                     "was altered after signing" % (head[:16], str(bundle.get("head_sha256"))[:16]))
    sig = str(bundle.get("signature") or "")
    body = {k: v for k, v in bundle.items() if k != "signature"}
    if not verify_signature(body, sig, pubkey=bundle.get("signer_pubkey")):
        return error("E_BUNDLE_SIGNATURE: the signature does not verify against the supplied "
                     "key; an unverifiable bundle is not imported")
    batch = head[:12]
    src_label = "remote:%s" % (bundle.get("tenant") or "unknown")
    created, skipped, conflicts = [], [], []
    for rec in records[:500]:
        target = str((rec or {}).get("target") or "").strip()
        content = str((rec or {}).get("content") or "")
        if not target or not content:
            skipped.append({"target": target, "reason": "empty target or content"})
            continue
        vh = value_hash(content)
        same = db.execute("SELECT id FROM memories WHERE tenant=? AND value_hash=? "
                          "AND deleted_at IS NULL AND erased_at IS NULL",
                          (TENANT, vh)).fetchone()
        if same:
            skipped.append({"target": target, "memory_id": same["id"],
                            "reason": "identical content already present"})
            continue
        live = db.execute("SELECT id,ts FROM memories WHERE tenant=? AND target=? "
                          "AND deleted_at IS NULL AND erased_at IS NULL ORDER BY id DESC LIMIT 1",
                          (TENANT, target)).fetchone()
        if live:
            conflicts.append({"target": target, "local_memory_id": live["id"],
                              "local_ts": live["ts"], "remote_ts": rec.get("ts"),
                              "why": "a live row already holds this target; the bundle does not "
                                     "win by arriving later"})
        prop = tool_propose({"target": target, "content": content,
                             "source": src_label,
                             "proposed_by": a.get("imported_by") or "remote-import",
                             "derived_from": rec.get("derived_from") or ""})
        # tool_propose answers through the MCP envelope; unwrap before reading it.
        parsed = {}
        if isinstance(prop, dict) and isinstance(prop.get("content"), list):
            try:
                parsed = json.loads(prop["content"][0].get("text", ""))
            except Exception:
                parsed = {"error": str(prop)[:200]}
        elif isinstance(prop, str):
            try:
                parsed = json.loads(prop)
            except Exception:
                parsed = {"error": prop[:200]}
        else:
            parsed = {"error": str(prop)[:200]}
        if parsed.get("proposal_id"):
            created.append({"target": target, "proposal_id": parsed["proposal_id"],
                            "conflict": bool(live)})
        else:
            skipped.append({"target": target,
                            "reason": str(parsed.get("error") or "proposal refused")[:200]})
    db.commit()
    return result({"import_batch": batch, "verified": True,
                   "source_tenant": bundle.get("tenant"),
                   "proposals_created": len(created), "created": created,
                   "skipped": skipped, "conflicts": conflicts,
                   "conflict_count": len(conflicts),
                   "merge_semantics": "last-writer-wins by ts; conflicts reported, not applied",
                   "next": "each created proposal still needs memory.approve by a different actor",
                   "note": "an import is a set of proposals, not a replication stream: this store "
                           "did not adopt the remote ordering, and a conflict means the stores "
                           "disagree, not that one of them is stale"})

def tool_memory_sync(a):
    """v0.33 Stage B: alias retained - real implementation is reindex_md.

    New callers should use memory.admin(action=changes) to pull increments.
    This legacy name keeps rebuilding Markdown and now declares the alias.
    """
    if a.get("since_seq") is not None:
        # New semantics requested on the old name: delegate to declarative pull
        # but mark the alias so no caller mistakes it for auto-merge.
        r = tool_changes(a)
        payload = json.loads(r["content"][0]["text"])
        payload["deprecated_alias"] = True
        payload["note"] = "sync(since_seq) is a declarative pull; use action=changes. " \
                          "Markdown reindex moved to action=reindex_md."
        return result(payload)
    mismatches = []
    rows = db.execute("SELECT id,target,content,md_path,pinned,mentions,tier,ts,source FROM memories").fetchall()
    for m in rows:
        path = os.path.join(MD_DIR, safe_name(m["target"], m["id"]))
        if not os.path.isfile(path) or not m["md_path"] or os.path.basename(m["md_path"]) != os.path.basename(path):
            new_path = write_markdown(m)
            db.execute("UPDATE memories SET md_path=? WHERE id=?", (new_path, m["id"]))
            mismatches.append({"id": m["id"], "action": "recreated_md"})
    expected = {safe_name(m["target"], m["id"]) for m in rows}
    for fn in os.listdir(MD_DIR):
        if fn.endswith(".md") and fn not in expected:
            mismatches.append({"file": fn, "action": "orphan_md"})
    db.commit()
    return result({"mismatches": mismatches, "markdown_dir": MD_DIR,
                   "message": "Markdown is the source of truth; index is derived.",
                   "deprecated_alias": True,
                   "canonical_action": "reindex_md"})

def tool_audit(a):
    # v0.6: audit is tenant-scoped.
    stats = rows_to_dicts(db.execute("SELECT status, COUNT(*) n FROM proposals WHERE tenant=? GROUP BY status", (TENANT,)).fetchall())
    prot = db.execute("SELECT COUNT(*) n FROM proposals WHERE protected=1 AND status='approved' AND tenant=?", (TENANT,)).fetchone()["n"]
    inj = db.execute("SELECT COUNT(*) n FROM injections").fetchone()["n"]
    adop = db.execute("SELECT COUNT(*) n FROM injections WHERE adopted=1").fetchone()["n"]
    dec = db.execute("SELECT COUNT(*) n FROM decisions WHERE tenant=?", (TENANT,)).fetchone()["n"]
    return result({"proposal_stats": stats, "protected_writes_approved": prot,
                   "decisions": dec,
                   "injection_accounting": {"total": inj, "adopted": adop, "arrival_vs_useful": f"{adop}/{inj}"}})

def tool_mark_adopted(a):
    iid = a.get("injection_id")
    cur = db.execute("UPDATE injections SET adopted=1 WHERE id=?", (iid,))
    db.commit()
    if cur.rowcount == 0:
        return error(f"Injection record {iid} does not exist")
    return result({"injection_id": iid, "adopted": 1})

def tool_export(a):
    """P3: portable JSON snapshot containing all memory state + Markdown bodies."""
    path = a.get("path") or os.path.join(DATA_DIR, "export.json")
    memories = []
    # v0.5: export is tenant-scoped; cross-tenant data never leaves in a snapshot.
    for m in db.execute("SELECT * FROM memories WHERE tenant=? ORDER BY id", (TENANT,)):
        d = dict(m)
        d["content_encrypted"] = bool(d.get("enc"))
        md = d.get("md_path")
        d["markdown"] = open(md, encoding="utf-8").read() if md and os.path.isfile(md) else ""
        memories.append(d)
    snapshot = {
        "format": "ai-memory-gate/v1",
        "exported_at": now(),
        "tenant": TENANT,
        "count": len(memories),
        "memories": memories,
        "decisions": rows_to_dicts(db.execute("SELECT * FROM decisions WHERE tenant=? ORDER BY id", (TENANT,)).fetchall()),
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, ensure_ascii=True, indent=2)
    return result({"path": path, "count": len(memories), "format": snapshot["format"]})

def tool_import(a):
    """P3: load a snapshot, re-insert memories, rebuild FTS + Markdown."""
    path = a.get("path", "")
    if not path or not os.path.isfile(path):
        return error(f"Snapshot file not found: {path}")
    try:
        snap = json.load(open(path, encoding="utf-8"))
    except Exception as exc:
        return error(f"Invalid snapshot: {exc}")
    if snap.get("format") != "ai-memory-gate/v1":
        return error(f"Unsupported snapshot format: {snap.get('format')}")
    merge = bool(a.get("merge", True))
    imported, skipped = 0, 0
    for d in snap.get("memories", []):
        content = d.get("content", "")
        sens = scan_sensitive(content)
        if sens:
            skipped += 1
            continue
        exists = db.execute("SELECT 1 FROM memories WHERE target=? AND content=?",
                            (d.get("target", ""), content)).fetchone()
        if exists and merge:
            skipped += 1
            continue
        cur = db.execute(
            "INSERT INTO memories(ts,target,content,source,proposal_id,tier,last_accessed,mentions,pinned,tenant,generation,derived_from) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (d.get("ts", now()), d.get("target", ""), content, d.get("source", "import"),
             d.get("proposal_id", 0), d.get("tier", "L2"), d.get("last_accessed", now()),
             d.get("mentions", 0), d.get("pinned", 0), TENANT,
             int(d.get("generation", 0) or 0), d.get("derived_from", "")))
        mid = cur.lastrowid
        db.execute("INSERT INTO memory_fts(rowid,content,target,source) VALUES(?,?,?,?)",
                   (mid, content, d.get("target", ""), d.get("source", "import")))
        reindex_grams(mid, d.get("target", ""), content)
        row = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
        db.execute("UPDATE memories SET md_path=? WHERE id=? AND tenant=?", (write_markdown(row), mid, TENANT))
        imported += 1
    for dec in snap.get("decisions", []):
        db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,status,tenant) VALUES(?,?,?,?,?,?,?)",
                   (dec.get("ts", now()), dec.get("session", "import"), dec.get("decision", ""),
                    dec.get("reason", ""), dec.get("alternatives", ""), dec.get("status", "active"), TENANT))
    db.commit()
    return result({"imported": imported, "skipped": skipped, "merge": merge, "tenant": TENANT})

def tool_forget(a):
    mode = a.get("mode", "soft")
    mid = a.get("memory_id")
    scope = a.get("scope", "")
    content_match = a.get("content_match", "")
    uid = a.get("user_id", "")
    if mode not in ("soft", "hard"):
        return error("mode must be soft or hard; rank decay is via tier.recompute")
    dry_run = bool(a.get("dry_run", False))
    # v0.5: every selection is tenant-scoped. Cross-tenant erasure is impossible.
    if mid:
        rows = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchall()
    elif content_match:
        rows = db.execute("SELECT * FROM memories WHERE content LIKE ? AND tenant=?", (f"%{content_match}%", TENANT)).fetchall()
    elif uid:
        rows = db.execute("SELECT * FROM memories WHERE user_id=? AND tenant=?", (uid, TENANT)).fetchall()
    elif scope == "all":
        rows = db.execute("SELECT * FROM memories WHERE tenant=?", (TENANT,)).fetchall()
    else:
        return error("provide memory_id / content_match / user_id / scope=all")
    if not rows:
        return error("no memories matched")
    affected = [r["id"] for r in rows]

    # P2: check derivation links before erasure
    derived = []
    for r in rows:
        kids = db.execute("SELECT id FROM memories WHERE derived_from LIKE ? AND tenant=?",
                          (f"%{r['id']}%", TENANT)).fetchall()
        if kids:
            derived.append({"source": r["id"], "children": [k["id"] for k in kids]})
    # v0.5 P1: dry-run previews the blast radius without touching any layer.
    if dry_run:
        return result({"status": "preview", "dry_run": True, "mode": mode,
                       "affected": affected, "derived": derived, "tenant": TENANT,
                       "layers_would_touch": ERASURE_LAYERS if mode == "hard"
                       else ["sqlite:deleted_at", "retrieval:filtered"],
                       "cascade_required": bool(derived) and not a.get("cascade", False),
                       "message": "Preview only; nothing was erased. Re-run with dry_run=false to apply."})
    if derived and not a.get("cascade", False):
        return result({"status": "blocked", "reason": "derived memories exist; set cascade=true to proceed",
                       "derived": derived, "affected": affected})

    layers_touched = []
    if mode == "soft":
        for r in rows:
            db.execute("UPDATE memories SET deleted_at=? WHERE id=?", (now(), r["id"]))
        layers_touched = ["sqlite:deleted_at", "retrieval:filtered"]
    else:
        # hard delete: six-layer propagation
        for r in rows:
            rid = r["id"]
            # 1. sqlite
            db.execute("DELETE FROM memories WHERE id=? AND tenant=?", (rid, TENANT))
            # 2. fts
            db.execute("DELETE FROM memory_fts WHERE rowid=?", (rid,))
            # 2b. 2-gram index (v0.32): leaving it behind would let a deleted row
            # still be found by its id through the index.
            drop_grams(rid)
            # 3. markdown
            path = r["md_path"] or os.path.join(MD_DIR, safe_name(r["target"], rid))
            if os.path.isfile(path):
                os.remove(path)
            # 4. injections: purge references from memory_ids JSON
            for inj in db.execute("SELECT id,memory_ids FROM injections"):
                ids = [x for x in json.loads(inj["memory_ids"]) if x != rid]
                db.execute("UPDATE injections SET memory_ids=? WHERE id=?", (json.dumps(ids), inj["id"]))
            # 5. decisions: mark references in alternatives text (best-effort)
            db.execute("UPDATE decisions SET alternatives=? WHERE alternatives LIKE ?",
                       ("[redacted]", f"%{rid}%"))
        # 6. exports: remove from any snapshot files under data/
        for f in glob.glob(os.path.join(DATA_DIR, "*.json")):
            try:
                snap = json.load(open(f, encoding="utf-8"))
                if snap.get("format") == "ai-memory-gate/v1":
                    snap["memories"] = [m for m in snap.get("memories", []) if m.get("id") not in affected]
                    json.dump(snap, open(f, "w", encoding="utf-8"), ensure_ascii=True, indent=2)
            except Exception:
                pass
        # v0.6: write a tombstone for every hard-erased memory at erase time,
        # so recall-time filtering works even if forget_verify is never called.
        # verified=0 means proof pending; tombstone filtering still applies.
        for rid in affected:
            ts_t = now()
            src_row = next((r for r in rows if r["id"] == rid), None)
            vh = value_hash(src_row["content"] if src_row else "")
            # v0.9 P1: the sensitivity label survives the erasure in the tombstone,
            # so an auditor can still see what class of data was removed.
            lvl = (src_row["sensitivity"] if src_row is not None and "sensitivity" in src_row.keys()
                   else None)
            prev, ch = chain_next("erasures", {
                "proof_sha256": "tombstone-pending-proof", "memory_id": rid, "mode": "hard",
                "ts": ts_t, "tenant": TENANT})
            db.execute(
                "INSERT INTO erasures(ts,memory_id,user_id,mode,layers,proof,verified,signature,boundary,recheck,"
                "proof_payload,prev_hash,chain_hash,tenant,value_hash,sensitivity) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts_t, rid, a.get("user_id", "default"), "hard",
                 json.dumps({k: True for k in ERASURE_LAYERS}, ensure_ascii=True),
                 "tombstone-pending-proof", 0, "", "", "", "", prev, ch, TENANT, vh, lvl))
        layers_touched = list(ERASURE_LAYERS)
    db.commit()
    return result({"mode": mode, "affected": affected, "layers": layers_touched,
                   "semantics": ("access-control erasure: the row is filtered, the bytes are "
                                 "unchanged" if mode == "soft"
                                 else "physical deletion of the layers listed above"),
                   "crypto_alternative": "memory.admin(action=vault_shred, memory_id=...) destroys "
                                         "the per-record content key instead, so ciphertext left in "
                                         "backups becomes unreadable",
                   "derived": derived, "message": "Forget applied; run forget_verify for proof"})

def _recovery_scan(mid, content_match):
    """One adversarial pass across all six layers; returns bool per layer."""
    checks = {}
    # 1. sqlite: live rows only (soft-deleted are filtered from retrieval)
    if mid:
        checks["sqlite"] = db.execute(
            "SELECT 1 FROM memories WHERE id=? AND tenant=? AND deleted_at IS NULL", (mid, TENANT)).fetchone() is None
    else:
        checks["sqlite"] = db.execute(
            "SELECT 1 FROM memories WHERE content LIKE ? AND tenant=? AND deleted_at IS NULL",
            (f"%{content_match}%", TENANT)).fetchone() is None
    # 2. fts: exact rowid when id is present; token match otherwise
    if mid:
        checks["fts"] = db.execute("SELECT 1 FROM memory_fts WHERE rowid=?", (mid,)).fetchone() is None
    else:
        tokens = [t for t in re.findall(r"[\w\u4e00-\u9fff]+", content_match, re.UNICODE) if len(t) >= 3]
        fts_clean = True
        for t in tokens[:3]:
            if db.execute("SELECT 1 FROM memory_fts WHERE memory_fts MATCH ?", ('"' + t + '"',)).fetchone():
                fts_clean = False
                break
        checks["fts"] = fts_clean
    # 3. markdown: scan for id marker or content fragment
    md_clean = True
    marker = f"id: {mid}" if mid else content_match
    for f in glob.glob(os.path.join(MD_DIR, "*.md")):
        try:
            if marker and marker in open(f, encoding="utf-8").read():
                md_clean = False
                break
        except Exception:
            pass
    checks["markdown"] = md_clean
    # 4. injections
    if mid:
        inj_bad = any(mid in json.loads(i["memory_ids"]) for i in db.execute("SELECT memory_ids FROM injections"))
        checks["injections"] = not inj_bad
    else:
        checks["injections"] = True
    # 5. decisions
    checks["decisions"] = True if mid else not any(
        content_match in (d["alternatives"] or "") for d in db.execute("SELECT alternatives FROM decisions"))
    # 6. exports
    exp_clean = True
    for f in glob.glob(os.path.join(DATA_DIR, "*.json")):
        try:
            txt = open(f, encoding="utf-8").read()
            needle = f'"id": {mid}' if mid else content_match
            if needle and needle in txt:
                exp_clean = False
                break
        except Exception:
            pass
    checks["exports"] = exp_clean
    return checks

def tool_forget_verify(a):
    """P0-2: adversarial verification -> signed, offline-verifiable proof certificate.

    Runs an independent second recovery pass after the first, records both,
    signs the canonical payload with the server HMAC key, and appends to the
    tamper-evident audit hash chain.
    """
    mid = a.get("memory_id")
    content_match = a.get("content_match", "")
    if not mid and not content_match:
        return error("provide memory_id or content_match")
    mode = a.get("mode", "hard")

    # Pass 1: immediate recovery attempt across all six layers.
    first = _recovery_scan(mid, content_match)
    # Pass 2: independent re-check (adversarial: try to recover again after a beat).
    second = _recovery_scan(mid, content_match)
    checks = first
    clean = all(first.values()) and all(second.values())

    recheck = {"pass1": first, "pass2": second, "consistent": first == second,
               "clean": clean, "attempts": 2}

    proof_payload = {
        "memory_id": int(mid) if mid else 0,
        "content_match": content_match or "",
        "mode": mode,
        "tenant": TENANT,
        "checks": first,
        "recheck": recheck,
        "boundary": BOUNDARY,
        "verified": clean,
        "ts": now(),
        # v0.9 P0: declared, not implied. A local clock cannot be verified by a
        # third party, and the proof says which clock produced this timestamp.
        "clock_basis": CLOCK_BASIS,
        "key_location": key_location(),
    }
    proof_payload = signed_body(proof_payload)
    signature = sign_payload(proof_payload)
    proof_payload_json = canonical(proof_payload, proof_payload["canon"])
    digest = hashlib.sha256(proof_payload_json.encode("utf-8")).hexdigest()

    # P2: append to erasures with hash chain.
    prev, ch = chain_next("erasures", {
        "proof_sha256": digest, "memory_id": int(mid) if mid else 0,
        "mode": mode, "ts": proof_payload["ts"], "tenant": TENANT,
    })
    # v0.9 P1: the label recorded at erase time carries into the proof row, so the
    # certificate still says what class of data was removed.
    level = a.get("sensitivity", None)
    if not level and mid:
        prior = db.execute(
            "SELECT sensitivity FROM erasures WHERE memory_id=? AND tenant=? AND sensitivity IS NOT NULL "
            "ORDER BY id DESC LIMIT 1", (int(mid), TENANT)).fetchone()
        level = prior["sensitivity"] if prior else None
    db.execute(
        "INSERT INTO erasures(ts,memory_id,user_id,mode,layers,proof,verified,signature,boundary,recheck,proof_payload,"
        "prev_hash,chain_hash,tenant,value_hash,sensitivity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (proof_payload["ts"], int(mid) if mid else 0, a.get("user_id", "default"), mode,
         json.dumps(first, ensure_ascii=True), digest, int(clean), signature, BOUNDARY,
         json.dumps(recheck, ensure_ascii=True), proof_payload_json, prev, ch, TENANT,
         value_hash(a.get("content_match", "")), level))
    db.commit()
    return result({
        "verified": clean, "checks": checks, "proof_sha256": digest,
        "signature": signature, "sig_algo": "ed25519",
        "public_key": SIGN_PUB.hex(), "key_id": public_key_digest(),
        "boundary": BOUNDARY, "recheck": recheck,
        "clock_basis": CLOCK_BASIS, "key_location": key_location(),
        "chain_hash": ch[:16],
        "message": "Signed proof of erasure issued" if clean else "Residual copies found",
    })

def tool_lineage(a):
    """P2: report derivation chain coverage with generation depth."""
    mid = a.get("memory_id")
    if mid:
        row = db.execute("SELECT id,derived_from,generation,tenant FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
        if not row or row["tenant"] != TENANT:
            return error(f"Memory {mid} does not exist in tenant {TENANT}")
        parent = row["derived_from"] or ""
        children = [r["id"] for r in db.execute(
            "SELECT id FROM memories WHERE derived_from LIKE ? AND tenant=?",
            (f"%{mid}%", TENANT))]
        return result({"memory_id": mid, "derived_from": parent, "children": children,
                       "generation": row["generation"] if "generation" in row.keys() else 0,
                       "tenant": TENANT})
    total = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=?", (TENANT,)).fetchone()[0]
    linked = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND derived_from IS NOT NULL AND derived_from != ''",
                        (TENANT,)).fetchone()[0]
    return result({"total": total, "with_derivation_link": linked,
                   "ratio": f"{linked}/{total}", "tenant": TENANT,
                   "message": "Fraction of memories carrying recoverable derivation links"})

def tool_proof_verify(a):
    """v0.6: verification of a signed proof, with external public key support.

    Third parties can verify with only the public key (no secret): pass
    proof_payload + signature + public_key. Erasure id verifies stored proofs.
    """
    rid = a.get("erasure_id")
    pubkey = a.get("public_key", "")
    sig_algo = a.get("sig_algo") or None
    if rid:
        row = db.execute("SELECT * FROM erasures WHERE id=? AND tenant=?", (rid, TENANT)).fetchone()
        if not row:
            return error(f"Erasure {rid} not found in tenant {TENANT}")
        try:
            payload = json.loads(row["proof_payload"])
        except Exception:
            return error("Stored proof_payload is not valid JSON")
        signature = row["signature"]
    else:
        payload_text = a.get("proof_payload", "")
        signature = a.get("signature", "")
        if not payload_text or not signature:
            return error("provide proof_payload + signature, or erasure_id")
        try:
            payload = json.loads(payload_text)
        except Exception:
            return error("proof_payload is not valid JSON")
    valid = verify_signature(payload, signature, pubkey or None, sig_algo)
    digest = hashlib.sha256(
        canonical(payload, (payload.get("canon") if isinstance(payload, dict) else None)
                  or CANON_LEGACY).encode("utf-8")).hexdigest()
    return result({"signature_valid": valid, "proof_sha256": digest,
                   "verified_claim": payload.get("verified"),
                   "verified_with": "external_public_key" if pubkey else "server_key",
                   "key_id": public_key_digest(),
                   "boundary": payload.get("boundary", ""),
                   "message": "Signature valid" if valid else "Signature mismatch - proof tampered or wrong key"})

def decisions_chain_payload(ts, session, decision, reason, alternatives, tenant,
                            principal=None, payload_version=1, authority_ref=None,
                            authority_basis=None, run_id=None, record_phase=None,
                            intent_id=None, action_type=None, target=None,
                            policy_decision=None, authorization_before=None,
                            authorization_after=None):
    """Chain payload for a decisions row.

    v2 binds the principal, v3 the authority artifact and the run, v4 the
    execution phase and its intent link, v5 the before/after authorization
    state. Every version is recomputed from the row on verify, so an old row
    is never re-hashed under a newer shape.
    """
    p = {"ts": ts, "session": session, "decision": decision,
         "reason": reason, "alternatives": alternatives, "tenant": tenant}
    if int(payload_version or 1) >= 2:
        p["principal"] = principal
        p["payload_version"] = 2
    if int(payload_version or 1) >= 3:
        p["authority_ref"] = authority_ref
        p["authority_basis"] = authority_basis
        p["run_id"] = run_id
        p["payload_version"] = 3
    if int(payload_version or 1) >= 4:
        p["record_phase"] = record_phase
        p["intent_id"] = intent_id
        p["action_type"] = action_type
        p["target"] = target
        p["policy_decision"] = policy_decision
        p["payload_version"] = 4
    if int(payload_version or 1) >= 5:
        p["authorization_before"] = authorization_before
        p["authorization_after"] = authorization_after
        p["payload_version"] = 5
    return p

def anchor_tail_check():
    """v0.34 P3: a chain cannot detect its own tail truncation - an anchor can.

    Every surviving row links to its predecessor, so deleting the last row leaves a
    chain whose links all still verify: the removed row is referenced by nothing
    that remains. The only local evidence is an anchor written earlier - if the head
    hash it recorded is no longer in the table, the tail moved after attestation.
    Tables that no anchor covered are listed as `unanchored` rather than reported
    clean, because "not checked" and "checked and fine" are different answers.
    """
    rec = last_anchor_record()
    if not rec or not isinstance(rec.get("heads"), dict):
        return {"status": "no_anchor", "checked": [], "findings": [],
                "unanchored": sorted(CHAIN_SPECS), "note": ANCHOR_FREE_NOTE,
                "detail": "no anchor exists; write one with memory.admin(action=chain_anchor)"}
    findings, checked = [], []
    for tbl, head in (rec.get("heads") or {}).items():
        if tbl not in CHAIN_SPECS:
            continue
        checked.append(tbl)
        if not head:
            continue
        cols = {c[1] for c in db.execute("PRAGMA table_info({0})".format(tbl))}
        sql = "SELECT 1 FROM {0} WHERE chain_hash=?".format(tbl)
        params = [head]
        if "tenant" in cols:  # anchors are per-store; the query is per-tenant
            sql += " AND tenant=?"
            params.append(TENANT)
        still_there = db.execute(sql + " LIMIT 1", params).fetchone()
        if still_there:
            continue
        findings.append({"table": tbl, "anchored_head": str(head)[:16],
                         "reason": "the head hash recorded by anchor seq %s is no longer present: "
                                   "rows were removed or rewritten after it was attested"
                                   % rec.get("seq")})
    return {"status": "truncated" if findings else "intact",
            "anchor_seq": rec.get("seq"), "anchor_ts": rec.get("ts"),
            "checked": checked, "findings": findings,
            "unanchored": sorted(set(CHAIN_SPECS) - set(checked)), "note": ANCHOR_FREE_NOTE}

def tool_chain_verify(a):
    """P2: verify tamper-evident hash chains (recompute every row hash).

    Link pointers alone are insufficient: an attacker could edit a row payload
    while leaving chain_hash untouched. We rebuild each row's canonical payload
    from stored columns and recompute chain_hash, catching content tampering.

    v0.19 P0-3: the verdict is three-valued. `valid` means every row was inside
    the verified scope. `bounded` means nothing broke but some rows could not be
    recomputed (rows written before chaining existed), so the green light would
    overstate what was checked. `broken` means a link or a content hash failed.
    """
    report = {}
    for tbl, payload_fn in CHAIN_SPECS.items():
        rows = db.execute(f"SELECT * FROM {tbl} ORDER BY {_chain_order_col(tbl)}").fetchall()
        prev_expected = "0" * 64
        broken = []
        checked = 0
        legacy = 0
        canons = {}
        for r in rows:
            # Rows created before v0.5 have no chain_hash. They are outside the
            # verified scope, not evidence of tampering.
            if not r["chain_hash"]:
                legacy += 1
                continue
            _pk = _chain_order_col(tbl)
            _rid = r[_pk] if _pk in r.keys() else r["rowid"]
            if r["prev_hash"] != prev_expected:
                broken.append({"id": _rid, "reason": "prev_hash link mismatch"})
            used = chain_row_canon(payload_fn(r), prev_expected, r["chain_hash"])
            if used is None:
                broken.append({"id": _rid, "reason": "content hash mismatch"})
            else:
                canons[used] = canons.get(used, 0) + 1
            prev_expected = r["chain_hash"]
            checked += 1
        report[tbl] = {"checked": checked, "legacy_rows": legacy,
                       "canons": canons,
                       "intact": len(broken) == 0, "broken": broken}
    any_broken = any(v["broken"] for v in report.values())
    out_of_scope = sum(v["legacy_rows"] for v in report.values())
    verdict = "broken" if any_broken else ("bounded" if out_of_scope else "valid")
    # v0.30: `chain_valid: false` used to mean two different things - "a link or a
    # content hash failed" and "nothing failed, but some rows predate chaining and
    # were never recomputed". Only the first is a verdict; the second is an
    # absence of evidence, and a boolean that reads as "the chain is broken" when
    # the chain is fine is the kind of field an auditor quotes back at you.
    chain_valid_verdict = (True if verdict == "valid" else
                           None if verdict == "bounded" else False)
    return result({
        "verdict": verdict,
        "chain_valid": chain_valid_verdict,
        "chain_valid_reason": {
            "valid": "every chained row recomputed and linked",
            "bounded": ("nothing broke, but %d row(s) predate chaining and were never "
                        "recomputed; this is not a statement that the chain is intact"
                        % out_of_scope),
            "broken": "a link or a content hash failed recomputation",
        }[verdict],
        "no_break": not any_broken,
        "verified_scope": {
            "tables": len(report),
            "rows_recomputed": sum(v["checked"] for v in report.values()),
            "rows_outside_scope": out_of_scope,
            "canons": sorted({c for v in report.values() for c in v["canons"]}),
            "note": "rows_outside_scope are rows written before the table was chained; "
                    "they are reported, never silently counted as verified",
        },
        "tables": report,
        # v0.34 P3: the chain verdict cannot see its own tail; the anchor can.
        "anchor_check": anchor_tail_check(),
        "message": {"valid": "Every chained row recomputed and linked",
                    "bounded": "No break found, but %d row(s) are outside the verified scope"
                               % out_of_scope,
                    "broken": "Tampering detected in audit chain"}[verdict],
    })

def tool_chain_anchor(a):
    """v0.6 P1: export a signed anchor of the current audit chain heads.

    v0.9 P0: anchors are no longer independent snapshots - each carries its seq
    and the previous anchor's hash, so back-dating one anchor is detectable
    against any earlier anchor a third party already holds.
    v0.10 P0: if the previous anchor carries a third-party timestamp that
    verifies and agrees with its claimed time, this anchor may declare
    clock_basis=external. A disagreement is recorded as TIME_MISMATCH and the
    anchor keeps the weaker claim - logically consistent, factually honest.
    """
    heads = {tbl: chain_head(tbl) for tbl in ("decisions", "erasures", "approvals", "claim_events")}
    seq, prev_anchor = next_anchor_seq()
    prev_rec = last_anchor_record()
    # A token supplied now is taken to attest the previous anchor (chain-head
    # anchoring); with no previous anchor it attests this one, bound afterwards.
    token = a.get("tsa_token_b64", "")
    token_attested, token_serial, token_raw, token_path = "", "", b"", ""
    if token:
        import base64
        try:
            token_raw = base64.b64decode(token)
        except Exception:
            return error("tsa_token_b64 is not valid base64")
        if token_raw:
            os.makedirs(TS_DIR, exist_ok=True)
            token_path = os.path.join(TS_DIR, "incoming-%d.tsr" % int(datetime.now().timestamp() * 1000))
            with open(token_path, "wb") as f:
                f.write(token_raw)
            parsed = _ts_run(["ts", "-reply", "-in", token_path, "-text"])
            token_attested, token_serial = parse_tsr_text(
                (parsed.stdout or b"").decode(errors="replace") if parsed else "")
            token_attested, token_serial = parse_tsr_text(
                (parsed.stdout or b"").decode(errors="replace") if parsed else "")

    time_check = {"status": "NO_TIMESTAMP",
                  "detail": "no third-party attestation for the previous anchor"}
    prev_timestamp = None
    effective_clock = CLOCK_BASIS
    if prev_rec:
        row = timestamp_for_digest(prev_rec.get("anchor_hash", ""))
        attested = (token_attested or (row["attested_time"] if row and row["attested_time"] else ""))
        verified = bool(row and row["verified"] == 1)
        serial = token_serial or (row["serial"] if row and row["serial"] else "")
        if attested:
            try:
                delta = int(abs((parse_ts(attested) - parse_ts(prev_rec.get("ts", ""))).total_seconds()))
            except Exception:
                delta = -1
            ok = delta >= 0 and delta <= TSA_SKEW_SECONDS
            time_check = {"status": "OK" if ok else "TIME_MISMATCH",
                          "attested_time": attested,
                          "anchor_ts": prev_rec.get("ts"),
                          "delta_seconds": delta,
                          "tolerance_seconds": TSA_SKEW_SECONDS,
                          "verified": verified,
                          "detail": "attested time agrees with the anchor's claimed time" if ok
                                    else "attested time disagrees with the anchor's claimed time"}
            prev_timestamp = {"digest": prev_rec.get("anchor_hash"), "attested_time": attested,
                              "serial": serial, "verified": verified}
            if ok and verified:
                effective_clock = "external"
    body = {"tenant": TENANT, "heads": heads, "ts": now(),
            "type": "audit-chain-anchor", "key_id": public_key_digest(),
            "seq": seq, "prev_anchor_hash": prev_anchor,
            "clock_basis": effective_clock, "key_location": key_location(),
            "prev_timestamp": prev_timestamp, "time_check": time_check}
    body = signed_body(body)
    anchor_hash = hashlib.sha256(canonical(body, body["canon"]).encode("utf-8")).hexdigest()
    signed_payload = {**body, "anchor_hash": anchor_hash}
    signature = sign_payload(signed_payload)
    anchor = {**signed_payload, "signature": signature, "public_key": SIGN_PUB.hex(),
              "algorithm": "Ed25519"}
    # Append-only log is the chain; the .json file stays the latest anchor for
    # single-file offline verification (backward compatible).
    with open(anchor_log_path(), "a", encoding="utf-8") as f:
        # The record is what is signed; the line on disk stays ASCII-safe.
        f.write(canonical(anchor, CANON_LEGACY) + "\n")
    anchor_path = os.path.join(DATA_DIR, "audit_anchor.json")
    with open(anchor_path, "w", encoding="utf-8") as f:
        json.dump(anchor, f, ensure_ascii=True, indent=2)
    timestamp_ref = None
    if token_raw:
        bound_digest = prev_anchor or anchor_hash
        verified_flag = True if (time_check["status"] == "OK" and time_check.get("verified")) else None
        timestamp_ref, _ = store_timestamp(
            bound_digest, "anchor", token_raw, a.get("tsa_url", "") or TSA_URL, a.get("note", ""),
            token_attested, token_serial, verified_flag, token_path, "sha256")
    return result({"anchor": anchor, "path": anchor_path, "log": anchor_log_path(),
                   "seq": seq, "anchor_hash": anchor_hash,
                   "timestamp_ref": timestamp_ref,
                   "prev_timestamp": prev_timestamp, "time_check": time_check,
                   "clock_basis": effective_clock, "key_location": key_location(),
                   "message": "Signed chain anchor exported with sequence link"})

def tool_timestamp_attach(a):
    """v0.9 P2: store an external timestamp token bound to a digest.

    The server does not fetch or parse TSA tokens (that would need DER parsing
    and a trusted CA store). It stores the token and binds it to a digest by
    SHA-256, so a third party can check the binding and, with the token, query
    the TSA itself. Storage + binding, not verification.
    """
    digest = (a.get("digest", "") or "").strip()
    token = (a.get("tsa_token_b64", "") or "").strip()
    if not digest or not token:
        return error("digest and tsa_token_b64 are required")
    cur = db.execute(
        "INSERT INTO timestamps(ts,digest,kind,token,token_sha256,tsa_url,note,tenant) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (now(), digest, a.get("kind", "proof"), token,
         hashlib.sha256(token.encode("utf-8")).hexdigest(),
         a.get("tsa_url", ""), a.get("note", ""), TENANT))
    db.commit()
    return result({"timestamp_id": cur.lastrowid, "digest": digest,
                   "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                   "clock_basis": CLOCK_BASIS,
                   "note": "Binding stored; token validity must be checked with the TSA - not a verification."})

def tool_timestamp_list(a):
    digest = a.get("digest", "")
    sql = "SELECT id,ts,digest,kind,token_sha256,tsa_url,note FROM timestamps WHERE tenant=?"
    params = [TENANT]
    if digest:
        sql += " AND digest=?"
        params.append(digest)
    rows = rows_to_dicts(db.execute(sql + " ORDER BY id DESC LIMIT 50", params).fetchall())
    return result({"count": len(rows), "timestamps": rows, "clock_basis": CLOCK_BASIS})

def _mth_verify_consistency(m, n, old_root, new_root, proof):
    if m > n or n == 0:
        return False
    if m == 0:
        return True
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
            fr = _mth_node(c, fr)
            sr = _mth_node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _mth_node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root

def _cbor_dec(buf, i=0):
    """Definite-length only. Indefinite-length CBOR is refused, not guessed."""
    if i >= len(buf):
        raise ValueError("truncated CBOR")
    b = buf[i]
    i += 1
    major, add = b >> 5, b & 0x1F
    if add < 24:
        n = add
    elif add == 24:
        n = buf[i]
        i += 1
    elif add == 25:
        n = int.from_bytes(buf[i:i + 2], "big")
        i += 2
    elif add == 26:
        n = int.from_bytes(buf[i:i + 4], "big")
        i += 4
    elif add == 27:
        n = int.from_bytes(buf[i:i + 8], "big")
        i += 8
    else:
        raise ValueError("indefinite-length CBOR is not accepted here")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major == 2:
        return bytes(buf[i:i + n]), i + n
    if major == 3:
        return buf[i:i + n].decode("utf-8"), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = _cbor_dec(buf, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = _cbor_dec(buf, i)
            v, i = _cbor_dec(buf, i)
            out[k] = v
        return out, i
    if major == 6:
        return _cbor_dec(buf, i)
    if major == 7:
        # nil / true / false only. A detached payload is nil, so a decoder that
        # cannot read major type 7 cannot read the very object it is checking.
        if add == 20:
            return False, i
        if add == 21:
            return True, i
        if add in (22, 23):
            return None, i
        raise ValueError("CBOR floats are not used here")
    raise ValueError("unsupported CBOR major type %d" % major)

def tool_tsa_anchor(a):
    """v0.10 P0: real RFC 3161 anchor. Only the digest leaves this machine.

    Query is built by `openssl ts -query -digest`, posted to the TSA, and the
    token is verified against a caller-supplied CA (`openssl ts -verify`).
    Without openssl the action refuses rather than pretending.
    """
    digest = (a.get("digest", "") or "").strip().lower()
    if a.get("use_anchor"):
        digest = last_anchor_hash()
    algo = (a.get("hash_algo", "sha256") or "sha256").strip().lower()
    if algo not in ("sha256", "sha512"):
        return error("hash_algo must be sha256 or sha512")
    expect = 64 if algo == "sha256" else 128
    if len(digest) != expect or not re.fullmatch(r"[0-9a-f]+", digest):
        return error("digest must be %d hex chars for %s" % (expect, algo))
    if not openssl_bin():
        return error("E_TSA_UNAVAILABLE: openssl not found in PATH; "
                     "install openssl or fall back to timestamp_attach (binding only)")
    os.makedirs(TS_DIR, exist_ok=True)
    # v0.32: a comma-separated list, tried in order. One authority is a single
    # point of failure, and the failure mode is bad: the whole anchor step fails
    # on a service we do not control. CA files are aligned by index, because two
    # TSAs almost never share an issuer and borrowing the wrong CA would record
    # a "verified" that means nothing.
    urls = [u.strip() for u in (a.get("tsa_url") or TSA_URL).split(",") if u.strip()]
    ca_list = [c.strip() for c in (a.get("ca_file") or "").split(",")]
    cert_list = [c.strip() for c in (a.get("tsa_cert_file") or "").split(",")]

    def _pick(seq, i):
        return seq[i] if i < len(seq) else ""

    tsa_url, ca_file, tsa_cert_file = "", "", ""
    token, attempts = None, []
    if a.get("response_file"):
        if not os.path.isfile(a["response_file"]):
            return error("response_file not found")
        token = open(a["response_file"], "rb").read()
        tsa_url, ca_file = (a.get("tsa_url") or "response_file"), _pick(ca_list, 0)
        tsa_cert_file = _pick(cert_list, 0)
        attempts = [{"url": "response_file", "ok": True}]
    else:
        req_path = os.path.join(TS_DIR, "req-%s-%s.tsq" % (algo, digest[:16]))
        r = _ts_run(["ts", "-query", "-digest", digest, "-" + algo, "-cert", "-out", req_path])
        if r is None or r.returncode != 0:
            return error("E_TSA_QUERY_FAILED: " + ((r.stderr or b"").decode(errors="replace")[:200]
                                                  if r else "openssl unavailable"))
        body = open(req_path, "rb").read()
        for idx, url in enumerate(urls):
            try:
                req = urllib.request.Request(
                    url, data=body,
                    headers={"Content-Type": "application/timestamp-query",
                             "User-Agent": "ai-memory-gate/0.32"})
                with urllib.request.urlopen(req, timeout=25) as resp:
                    token = resp.read()
                attempts.append({"url": url, "ok": True, "bytes": len(token or b""),
                                 "ca": _pick(ca_list, idx) or None})
                tsa_url, ca_file, tsa_cert_file = (url, _pick(ca_list, idx),
                                                   _pick(cert_list, idx))
                break
            except Exception as exc:
                attempts.append({"url": url, "ok": False, "detail": str(exc)[:160]})
                token = None
        if not token:
            # Every authority failed. Refusing is the point: recording a timestamp
            # nobody issued would be worse than having none.
            return error("E_TSA_UNREACHABLE: all %d source(s) failed: %s"
                         % (len(urls), "; ".join("%s -> %s" % (t["url"], t.get("detail", "?"))
                                                 for t in attempts)[:400]))
    if not token:
        return error("E_TSA_EMPTY_RESPONSE")
    seq = db.execute("SELECT COUNT(*) FROM timestamps WHERE tenant=? AND digest=?",
                     (TENANT, digest)).fetchone()[0] + 1
    tsr_path = os.path.join(TS_DIR, "%s-%s-%d.tsr" % (algo, digest[:16], seq))
    with open(tsr_path, "wb") as f:
        f.write(token)
    parsed = _ts_run(["ts", "-reply", "-in", tsr_path, "-text"])
    attested, serial = parse_tsr_text((parsed.stdout or b"").decode(errors="replace") if parsed else "")
    verified = None
    verify_note = "no CA supplied: binding only"
    if ca_file:
        vargs = ["ts", "-verify", "-digest", digest, "-in", tsr_path, "-CAfile", ca_file]
        if a.get("tsa_cert_file"):
            vargs += ["-untrusted", a["tsa_cert_file"]]
        v = _ts_run(vargs)
        verified = bool(v and v.returncode == 0)
        verify_note = ("openssl ts -verify OK" if verified else
                       "openssl ts -verify FAILED: " +
                       ((v.stderr or b"").decode(errors="replace")[:200] if v else "openssl unavailable"))
    ts_id, token_b64 = store_timestamp(digest, a.get("kind", "proof"), token, tsa_url,
                                       a.get("note", ""), attested, serial, verified,
                                       tsr_path, algo)
    return result({"timestamp_id": ts_id, "digest": digest, "hash_algo": algo,
                   "attested_time": attested, "serial": serial,
                   "verified": verified, "verify_note": verify_note,
                   "token_path": tsr_path, "token_sha256": hashlib.sha256(token).hexdigest(),
                   "tsa_url": tsa_url,
                   "sources_tried": attempts,
                   "source_answered": tsa_url,
                   "ca_used": ca_file or None,
                   "message": "Trusted timestamp obtained; time now independently attested"
                              if verified else "Token stored; verification limited or not performed"})

def tool_tsa_verify(a):
    digest = (a.get("digest", "") or "").strip().lower()
    tsr_path = a.get("tsr_path", "") or a.get("path", "")
    ca_file = a.get("ca_file", "")
    if not digest or not tsr_path or not ca_file:
        return error("digest, tsr_path and ca_file are required")
    if not openssl_bin():
        return error("E_TSA_UNAVAILABLE: openssl not found in PATH")
    vargs = ["ts", "-verify", "-digest", digest, "-in", tsr_path, "-CAfile", ca_file]
    if a.get("tsa_cert_file"):
        vargs += ["-untrusted", a["tsa_cert_file"]]
    v = _ts_run(vargs)
    text = ((v.stdout or b"") + (v.stderr or b"")).decode(errors="replace") if v else ""
    parsed = _ts_run(["ts", "-reply", "-in", tsr_path, "-text"])
    attested, serial = parse_tsr_text((parsed.stdout or b"").decode(errors="replace") if parsed else "")
    return result({"valid": bool(v and v.returncode == 0), "attested_time": attested,
                   "serial": serial, "output": text.strip()[-400:],
                   "message": "Token verifies against the supplied CA" if v and v.returncode == 0
                              else "Token does not verify"})

def tool_policy_show(a):
    load_policy()
    return result({"policy_path": POLICY_SOURCE or None, "policy_sha256": POLICY_SHA256 or None,
                   "default": POLICY.get("default", "allow"),
                   "rule_count": len(POLICY.get("rules", []) or []),
                   "namespaces": POLICY.get("namespaces", {}) or {},
                   "policy": POLICY,
                   "message": "Policy loaded from file" if POLICY_SOURCE else "No policy file: allow by default"})

def tool_evidence_pack(a):
    """v0.10 P1: one evidence pack, two wire forms bound by a single root hash."""
    base = a.get("path") or os.path.join(DATA_DIR, "evidence_pack")
    if base.endswith(".json") or base.endswith(".html"):
        base = base.rsplit(".", 1)[0]
    # A caller-supplied nested path must not fail with a bare Errno.
    os.makedirs(os.path.dirname(os.path.abspath(base)) or ".", exist_ok=True)
    frm, to = a.get("from_ts", ""), a.get("to_ts", "")
    def window(sql, params):
        if frm:
            sql += " AND ts >= ?"
            params.append(frm)
        if to:
            sql += " AND ts <= ?"
            params.append(to)
        return sql, params
    ds, dp = window("SELECT id,ts,session,decision,reason,chain_hash FROM decisions WHERE tenant=?",
                    [TENANT])
    es, ep = window("SELECT id,ts,memory_id,mode,proof,verified,sensitivity,chain_hash,signature "
                    "FROM erasures WHERE tenant=?", [TENANT])
    decisions = rows_to_dicts(db.execute(ds + " ORDER BY id", dp).fetchall())
    erasures = rows_to_dicts(db.execute(es + " ORDER BY id", ep).fetchall())
    stamps = rows_to_dicts(db.execute(
        "SELECT id,digest,attested_time,serial,verified,tsa_url,hash_algo FROM timestamps "
        "WHERE tenant=? ORDER BY id", (TENANT,)).fetchall())
    anchors = []
    if os.path.isfile(anchor_log_path()):
        with open(anchor_log_path(), "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    anchors.append({k: rec.get(k) for k in
                                    ("seq", "ts", "anchor_hash", "prev_anchor_hash",
                                     "clock_basis", "key_location", "key_id")})
    receipts = [r["chain_hash"] for r in decisions + erasures if r.get("chain_hash")]
    payload = {
        "format": "ai-memory-gate/evidence-pack/v1",
        "generated_at": now(), "tenant": TENANT,
        "window": {"from_ts": frm or None, "to_ts": to or None},
        "clock_basis": CLOCK_BASIS, "key_location": key_location(),
        "key_id": public_key_digest(), "public_key": SIGN_PUB.hex(),
        "counts": {"decisions": len(decisions), "erasures": len(erasures),
                   "timestamps": len(stamps), "anchors": len(anchors)},
        "decisions": decisions, "erasures": erasures,
        "timestamps": stamps, "anchors": anchors,
        "receipt_merkle_root": merkle_root(receipts) if receipts else "",
        "merkle": NEW_MERKLE,
        "boundary": BOUNDARY,
        "note": "Evidence pack covers this store only; timestamps are third-party attested "
                "only where attested_time is present and verified=1.",
    }
    payload = signed_body(payload)
    root_hash = hashlib.sha256(canonical(payload, payload["canon"]).encode("utf-8")).hexdigest()
    signed = {**payload, "root_hash": root_hash}
    json_path, html_path = base + ".json", base + ".html"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({**signed, "signature": sign_payload({**payload, "root_hash": root_hash}),
                   "sig_algo": "ed25519"}, f, ensure_ascii=True, indent=2)
    rows_html = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            d["id"], d["ts"], d["session"], d["decision"]) for d in decisions)
    era_html = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            e["id"], e["ts"], e["memory_id"], e["mode"], e.get("sensitivity") or "-")
        for e in erasures)
    html = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Evidence pack</title>
<style>body{{font-family:system-ui,sans-serif;margin:40px;color:#111}}
table{{border-collapse:collapse;width:100%;margin:12px 0 24px}}
th,td{{border:1px solid #ccc;padding:6px 8px;font-size:13px;text-align:left}}
code{{background:#f4f4f4;padding:2px 4px;word-break:break-all}}
h1{{font-size:20px}} h2{{font-size:15px;margin-top:24px}}
@media print{{body{{margin:12mm}}}}</style></head><body>
<h1>AI Memory Gate - Evidence Pack</h1>
<p>Tenant <code>{tenant}</code> &middot; generated <code>{gen}</code><br>
Clock basis <code>{clock}</code> &middot; key location <code>{kloc}</code> &middot; key id <code>{keyid}</code></p>
<p><strong>Root hash</strong><br><code>{root}</code></p>
<p>Receipts merkle root: <code>{mroot}</code></p>
<h2>Decisions ({nd})</h2>
<table><tr><th>id</th><th>ts</th><th>session</th><th>decision</th></tr>{rows}</table>
<h2>Erasures ({ne})</h2>
<table><tr><th>id</th><th>ts</th><th>memory</th><th>mode</th><th>sensitivity</th></tr>{era}</table>
<h2>Timestamps ({nt})</h2>
<table><tr><th>digest</th><th>attested</th><th>serial</th><th>verified</th></tr>{tst}</table>
<h2>Anchors ({na})</h2>
<table><tr><th>seq</th><th>ts</th><th>anchor hash</th></tr>{anc}</table>
<p style="font-size:12px;color:#555">{boundary}</p>
</body></html>""".format(
        tenant=TENANT, gen=payload["generated_at"], clock=CLOCK_BASIS, kloc=key_location(),
        keyid=public_key_digest(), root=root_hash,
        mroot=payload["receipt_merkle_root"] or "-", nd=len(decisions), rows=rows_html,
        ne=len(erasures), era=era_html, nt=len(stamps), tst="".join(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                s["digest"][:16], s.get("attested_time") or "-", s.get("serial") or "-",
                s.get("verified")) for s in stamps),
        na=len(anchors), anc="".join("<tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            a.get("seq"), a.get("ts"), (a.get("anchor_hash") or "")[:32]) for a in anchors),
        boundary=BOUNDARY)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    return result({"json": json_path, "html": html_path, "root_hash": root_hash,
                   "counts": payload["counts"],
                   "message": "Evidence pack written in two forms bound by root_hash"})

def tool_witness_attach(a):
    """Store a receipt from a party the operator does not control.

    `kind=timestamp` only says a digest existed at a time. `kind=countersign`
    says another party saw that digest. The two are never interchangeable, and
    this function refuses to guess which one a caller meant.
    """
    kind = (a.get("kind", "") or "").strip().lower()
    if kind not in ("timestamp", "countersign"):
        return error("kind must be 'timestamp' or 'countersign'")
    digest = (a.get("digest", "") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        return error("digest must be a 64-char lowercase hex sha256")
    provider = (a.get("provider", "") or "").strip()
    if not provider:
        return error("provider is required: name the party that produced the receipt")
    receipt = a.get("receipt")
    if isinstance(receipt, str):
        try:
            receipt = json.loads(receipt)
        except Exception:
            receipt = {"raw": receipt}
    if not isinstance(receipt, dict) or not receipt:
        return error("receipt must be a non-empty object or a JSON string")
    rec = {"ts": now(), "kind": kind, "provider": provider, "digest": digest,
           "receipt": receipt, "tenant": TENANT,
           "note": (a.get("note", "") or "")}
    rec["local_sha256"] = hashlib.sha256(
        canonical(rec, CANON_LEGACY).encode("utf-8")).hexdigest()
    os.makedirs(os.path.dirname(os.path.abspath(WITNESS_RECEIPT_PATH)) or ".", exist_ok=True)
    with open(WITNESS_RECEIPT_PATH, "a", encoding="utf-8") as f:
        f.write(canonical(rec, CANON_LEGACY) + "\n")
    return result({"status": "attached", "kind": kind, "provider": provider,
                   "digest": digest, "local_sha256": rec["local_sha256"],
                   "path": WITNESS_RECEIPT_PATH,
                   "independence": "caller-declared; the server does not contact the provider",
                   "claim": ("another party saw this digest" if kind == "countersign"
                             else "a digest existed at the time stated in the receipt")})

def tool_witness_list(a):
    rows = witness_receipts()
    by_kind = {}
    for r in rows:
        k = r.get("kind", "?")
        by_kind[k] = by_kind.get(k, 0) + 1
    return result({"path": WITNESS_RECEIPT_PATH, "count": len(rows), "by_kind": by_kind,
                   "receipts": rows,
                   "note": "timestamp and countersign are stored separately and never "
                           "promoted into each other; no receipt is fetched or verified here"})

def _witness_readiness():
    """Is this deployment actually being witnessed, and what is missing if not.

    v0.30: every witness-grade feature (cosignature, quorum, split-view proof,
    add_checkpoint) is dormant until a pin exists, and "dormant" used to look
    exactly like "working" in a policy dump: fields present, counts zero. Saying
    which piece is absent is the difference between a capability and a
    configuration.
    """
    pins = _load_witness_pins_full()
    kids = sorted(pins)
    needs, ok = [], bool(pins)
    if not pins:
        needs.append("MEMORY_GATE_WITNESS_PINS: a key this log did not generate")
    if pins and len(kids) < max(1, CHECKPOINT_WITNESS_MIN):
        needs.append("at least %d distinct witnesses; %d pinned"
                     % (CHECKPOINT_WITNESS_MIN, len(kids)))
    if CHECKPOINT_REQUIRE_WITNESSES:
        missing = [k for k in CHECKPOINT_REQUIRE_WITNESSES if k not in pins]
        if missing:
            needs.append("pins for the named witnesses: " + ", ".join(missing))
    states = db.execute("SELECT COUNT(*) FROM witness_states WHERE tenant=?",
                        (TENANT,)).fetchone()[0]
    countersigns = db.execute("SELECT COUNT(*) FROM attestations WHERE tenant=? AND "
                              "kind='checkpoint_countersign'", (TENANT,)).fetchone()[0]
    cosigns = db.execute("SELECT COUNT(*) FROM attestations WHERE tenant=? AND "
                         "kind='receipt_checkpoint_note_cosign'", (TENANT,)).fetchone()[0]
    # v0.31: "needs" said what was missing and left the reader to invent the
    # steps. A list of gaps is not an onboarding. These two are the whole
    # procedure on this host, and the second one is not something a script can
    # do: it is the point where a second operator has to exist.
    onboarding = {
        "step_1_second_key_on_this_host": [
            "set MEMORY_GATE_WITNESS_PINS to a kid:pubkey that this log did not generate",
            "run scripts/witness_drill.py - it drives both sides and prints what it "
            "cannot do",
            "publish a checkpoint and cosign it from the witness key "
            "(receipt_checkpoint_note_sign), then read receipt_checkpoint_verify"],
        "step_2_second_operator_elsewhere": [
            "hand the witness key to an organisation that is not you",
            "have them run the same server with MEMORY_GATE_WITNESS_PINS pointing at "
            "your key, so the relationship is mutual rather than one-way",
            "exchange pins over a channel that is not this machine"],
        "why_step_2_is_not_scriptable": "a key on this host is one operator whatever the "
                                        "kid says; the drill proves the mechanics and "
                                        "cannot prove independence",
    }
    return {"enabled": ok, "pins": len(kids), "kids": kids,
            "required": list(CHECKPOINT_REQUIRE_WITNESSES),
            "min_witnesses": CHECKPOINT_WITNESS_MIN,
            "min_alg": CHECKPOINT_MIN_ALG,
            "states": states, "countersigns": countersigns, "note_cosignatures": cosigns,
            "needs": needs,
            "onboarding": onboarding,
            "what_it_buys": "a second signature over one root, so a fork needs two keys "
                            "to stay hidden instead of one",
            "what_it_does_not_buy": "independence. A pin is a key, not an organisation; "
                                    "two keys on one machine are one operator.",
            # v0.32: name the configuration instead of leaving it to the reader.
            # A deployment where every pin was generated by this log is a
            # self-witness: it proves the mechanism works and proves nothing
            # about independence, and it must never be reported as "witnessed".
            "witness_mode": _witness_mode(pins, kids),
            "witness_mode_rule": {
                "self_witness": "every pinned key was generated by this log, or no pin "
                                "exists; the mechanism is exercised, independence is zero",
                "mixed": "at least one pinned key is external and at least one is not",
                "external_only": "every pinned key came from somewhere else; independence "
                                  "is still unverified, only possible",
                "equal_to_independent": False,
                "why": "a mode is a description of keys, not of organisations",
            },
            # v0.31: the honest number. The public witness network still has no
            # production list, and the largest pool of devices belongs to one
            # operator, so "how many independent witnesses" cannot be answered
            # from the outside - including by us.
            "independence_is_not_verifiable": {
                "checked": ["pin store contents on this host",
                            "witness_states rows for this tenant",
                            "countersign k_ids that verified"],
                "not_checked": ["whether two k_ids belong to different organisations",
                                "whether any public witness network lists this origin"],
                "state": "unverifiable_from_here",
                "detail": "no production witness-network list exists to consult, and device "
                          "count is not operator count. A quorum of keys is a quorum of "
                          "keys; calling it a quorum of organisations would be a claim "
                          "this deployment cannot support."},
            "drill": "scripts/witness_drill.py exercises this path with a second key and "
                     "a second store on this host"}

def _pqc_signing_status():
    """Whether this deployment can *issue* a post-quantum cosignature.

    v0.29: verification and issuance are different capabilities, and reporting
    only the first is how a deployment ends up demanding from its witnesses an
    algorithm it cannot itself produce. `available` is true only when a module
    and a key are both present; the refusal names which one is missing.
    """
    backend = None
    try:
        from pqcrypto.sign import ml_dsa_44, ml_dsa_65    # noqa: F401  # type: ignore
        backend = "pqcrypto"
    except Exception:
        try:
            import oqs                                    # type: ignore
            if "ML-DSA-44" in oqs.get_enabled_sig_mechanisms():
                backend = "oqs"
        except Exception:
            backend = None
    has_key = bool(PQC_KEY_FILE and os.path.exists(PQC_KEY_FILE))
    if backend and has_key:
        return {"available": True, "backend": backend, "key_file": True,
                "algs": ["ml-dsa-44", "ml-dsa-65"], "refuses": [],
                "note": "signing works; the key file holds pubkey_hex and secret_hex"}
    if not backend:
        return {"available": False, "backend": None, "key_file": has_key,
                "algs": [], "refuses": ["E_PQC_UNAVAILABLE"],
                "note": "neither pqcrypto nor oqs is importable here. Post-quantum "
                        "verification and issuance are both unavailable, and this is "
                        "reported rather than replaced with Ed25519."}
    return {"available": False, "backend": backend, "key_file": False,
            "algs": [], "refuses": ["E_NO_PQC_KEY"],
            "note": "a backend is installed but MEMORY_GATE_PQC_KEY_FILE is unset or "
                    "missing; refusing beats signing with a key nobody pinned"}

def _pqc_sign(msg_bytes, alg):
    """Issue one post-quantum signature. (sig_hex, pubkey_hex, reason).

    Fail closed: no silent Ed25519 fallback, because a signature under the wrong
    algorithm still verifies as *something*, and an auditor reading "ml-dsa-44"
    on the row would never learn that it was not.
    """
    st = _pqc_signing_status()
    if not st["available"]:
        return None, None, st["refuses"][0]
    alg = (alg or "").strip().lower()
    if alg not in ("ml-dsa-44", "ml-dsa-65"):
        return None, None, "E_ALG_UNKNOWN"
    try:
        with open(PQC_KEY_FILE, "r", encoding="utf-8") as f:
            blob = json.load(f)
        sk = bytes.fromhex(blob["secret_hex"])
        pk = bytes.fromhex(blob["pubkey_hex"])
    except Exception:
        return None, None, "E_BAD_PQC_KEY"
    if st["backend"] == "pqcrypto":
        try:
            from pqcrypto.sign import ml_dsa_44, ml_dsa_65    # type: ignore
            mod = ml_dsa_44 if alg == "ml-dsa-44" else ml_dsa_65
            return mod.sign(sk, msg_bytes).hex(), pk.hex(), "OK"
        except Exception:
            return None, None, "E_PQC_SIGN_FAILED"
    try:
        import oqs                                        # type: ignore
        name = "ML-DSA-44" if alg == "ml-dsa-44" else "ML-DSA-65"
        with oqs.Signature(name, secret_key=sk) as s:
            return s.sign(msg_bytes).hex(), pk.hex(), "OK"
    except Exception:
        return None, None, "E_PQC_SIGN_FAILED"

def _verify_countersign(pinned, msg, sig_hex, alg):
    """Verify one countersignature. (ok, reason).

    Post-quantum verification is real only when a module that implements it is
    installed. Absent that, this refuses with E_PQC_UNAVAILABLE and never counts
    the signature - an unverifiable signature is not a weaker witness, it is no
    witness.
    """
    alg = (alg or "ed25519").strip().lower()
    try:
        sig = bytes.fromhex(sig_hex or "")
    except Exception:
        return False, "E_BAD_SIGNATURE"
    if alg == "ed25519":
        return ((True, "OK") if verify_signature(msg, sig_hex, pinned["pubkey"])
                else (False, "E_BAD_SIGNATURE"))
    if alg.startswith("ml-dsa"):
        verifier = None
        try:                                    # pqcrypto: name -> (verify, siglen)
            from pqcrypto.sign import ml_dsa_44, ml_dsa_65    # type: ignore
            verifier = ml_dsa_44 if alg == "ml-dsa-44" else ml_dsa_65
        except Exception:
            try:
                import oqs                        # type: ignore
                name = "ML-DSA-44" if alg == "ml-dsa-44" else "ML-DSA-65"
                if name in oqs.get_enabled_sig_mechanisms():
                    body = (canonical(msg, NEW_CANON) if isinstance(msg, dict) else str(msg))
                    with oqs.Signature(name) as v:
                        return (bool(v.verify(body.encode("utf-8"), sig, pinned)), "OK")
                return False, "E_PQC_UNAVAILABLE"
            except Exception:
                return False, "E_PQC_UNAVAILABLE"
        body = (canonical(msg, NEW_CANON) if isinstance(msg, dict) else str(msg))
        try:
            verifier.verify(pinned, body.encode("utf-8"), sig)
            return True, "OK"
        except Exception:
            return False, "E_BAD_SIGNATURE"
    return False, "E_ALG_UNKNOWN"

def tool_witness_trust(a):
    """Pin a witness public key from a source outside the bundle."""
    kid = (a.get("kid", "") or "").strip()
    pub = (a.get("pubkey_hex", "") or "").strip()
    if not kid:
        return error("kid is required")
    alg = (a.get("alg") or "ed25519").strip().lower()
    if alg not in CHECKPOINT_ALG_RANK:
        return error("alg must be one of: " + ", ".join(sorted(CHECKPOINT_ALG_RANK)))
    try:
        pk = bytes.fromhex(pub)
    except Exception:
        return error("pubkey_hex must be hex")
    # v0.27: an algorithm is a property of the pinned key, not of the claim. A
    # 32-byte key is Ed25519; a post-quantum key is longer and must say so here,
    # or a verifier would try to check it as Ed25519 and reject honest work.
    expect = 32 if alg == "ed25519" else None
    if expect and len(pk) != expect:
        return error("pubkey_hex must be a 32-byte Ed25519 public key")
    if not expect and len(pk) < 64:
        return error("a %s public key is longer than 32 bytes; check the encoding" % alg)
    if not a.get("confirm_out_of_band"):
        return error("E_NO_PIN: confirm_out_of_band=true is required; a key taken "
                     "from a receipt cannot establish trust in that receipt")
    pins = {}
    if os.path.isfile(WITNESS_PIN_PATH):
        try:
            pins = json.load(open(WITNESS_PIN_PATH, encoding="utf-8")).get("witnesses") or {}
        except Exception:
            pins = {}
    old = pins.get(kid)
    if old and (old.get("pubkey_hex") if isinstance(old, dict) else old) != pub:
        return error("E_PIN_CONFLICT: that kid is already pinned to a different key")
    # v0.28: rotation is a lineage, not a replacement. A witness that rotates its
    # key must keep its old countersignatures verifiable, so the old pin is never
    # deleted - the new one records what it supersedes.
    supersedes = (a.get("supersedes") or "").strip()
    if supersedes:
        if supersedes == kid:
            return error("E_SELF_SUPERSEDE: a pin cannot supersede itself")
        if supersedes not in pins:
            return error("E_UNKNOWN_SUPERSEDE: no pin for %r to supersede" % supersedes)
    pins[kid] = {"pubkey_hex": pub, "alg": alg, "pinned_at": now(),
                 "note": (a.get("note", "") or ""),
                 "supersedes": supersedes or None}
    os.makedirs(os.path.dirname(os.path.abspath(WITNESS_PIN_PATH)) or ".", exist_ok=True)
    with open(WITNESS_PIN_PATH, "w", encoding="utf-8") as f:
        json.dump({"witnesses": pins}, f, ensure_ascii=True, indent=2)
    return result({"status": "pinned", "kid": kid, "alg": alg, "path": WITNESS_PIN_PATH,
                   "supersedes": supersedes or None, "count": len(pins),
                   "note": "pin came from the caller and is stored outside the receipt log. "
                           "A rotation never deletes the old pin: historical "
                           "countersignatures stay verifiable, and the lineage is what "
                           "tells you the two kids are one witness."})

def tool_witness_pin_history(a):
    """The pin store's lineage: who superseded whom, oldest first."""
    pins = {}
    if os.path.isfile(WITNESS_PIN_PATH):
        try:
            pins = json.load(open(WITNESS_PIN_PATH, encoding="utf-8")).get("witnesses") or {}
        except Exception:
            pins = {}
    entries = []
    for kid, entry in pins.items():
        if isinstance(entry, dict):
            entries.append({"kid": kid, "alg": entry.get("alg") or "ed25519",
                            "pinned_at": entry.get("pinned_at"),
                            "supersedes": entry.get("supersedes"),
                            "pubkey_sha256": hashlib.sha256(
                                bytes.fromhex(str(entry.get("pubkey_hex") or ""))
                            ).hexdigest() if entry.get("pubkey_hex") else None})
        else:
            entries.append({"kid": kid, "alg": "ed25519", "pinned_at": None,
                            "supersedes": None,
                            "pubkey_sha256": hashlib.sha256(
                                bytes.fromhex(str(entry))).hexdigest()})
    entries.sort(key=lambda e: (str(e.get("pinned_at") or ""), e["kid"]))
    active = [e["kid"] for e in entries
              if e["kid"] not in {x.get("supersedes") for x in entries if x.get("supersedes")}]
    return result({"count": len(entries), "pins": entries, "active": sorted(active),
                   "path": WITNESS_PIN_PATH,
                   "note": "rotation is recorded, never destructive: retired kids keep "
                           "verifying their own signatures. `active` means nothing else "
                           "superseded them - it is not a claim about who holds the key."})

def tool_witness_verify(a):
    """Verify a countersign receipt against pinned keys, refusing split-view.

    A witness receipt must carry an Ed25519 signature over a canonical statement
    {kind, log_id, size, root, kid}. The signer's public key is taken ONLY from
    the out-of-band pin store. Two different roots at the same size are a
    split-view attempt and are refused even if both signatures verify.

    v0.23 P0-1: WITNESS_MIN distinct pinned kids must agree on the same root at
    the same size. A single compromised key can no longer manufacture
    "witnessed" when N>1 is configured. Missing quorum is not "witnessed".
    """
    rows = witness_receipts()
    target = witness_receipts() if not a.get("local_sha256") else [
        r for r in rows if r.get("local_sha256") == a["local_sha256"]]
    pins = _load_witness_pins()
    if not pins:
        return error("E_NO_WITNESS_PINS: pin at least one key with witness_trust first")
    try:
        minimum = max(1, int(a.get("min_witnesses", WITNESS_MIN) or WITNESS_MIN))
    except Exception:
        return error("min_witnesses must be an integer")
    seen_by_size, checked = {}, []  # size -> {root: set(kid)}
    for r in target:
        rcpt = r.get("receipt") or {}
        if r.get("kind") != "countersign":
            checked.append({"local_sha256": r.get("local_sha256"), "verified": False,
                            "reason": "not_countersign"})
            continue
        kid = rcpt.get("kid") or ""
        stmt = rcpt.get("statement") or {}
        sig = rcpt.get("signature") or ""
        if kid not in pins:
            checked.append({"local_sha256": r.get("local_sha256"), "verified": False,
                            "reason": "E_UNPINNED_KID", "kid": kid})
            continue
        if stmt.get("log_id") not in (None, LOG_ID):
            checked.append({"local_sha256": r.get("local_sha256"), "verified": False,
                            "reason": "E_LOG_ID_MISMATCH"})
            continue
        # The statement was signed by the witness with its own key. Rebuilding
        # it through signed_body() would inject our local signer_kid/alg and
        # invalidate a good signature; use the shared constructor instead.
        statement = witness_statement(LOG_ID, stmt.get("size"), stmt.get("root"),
                                      kid, stmt.get("canon"))
        ok = verify_signature(statement, sig, pins[kid])
        size = stmt.get("size")
        root = (stmt.get("root") or "").lower()
        split = False
        if ok and isinstance(size, int):
            roots = seen_by_size.setdefault(size, {})
            if roots and root not in roots:
                split = True
            roots.setdefault(root, set()).add(kid)
        checked.append({"local_sha256": r.get("local_sha256"),
                        "verified": bool(ok and not split), "kid": kid,
                        "size": size, "root": root,
                        "reason": "E_SPLIT_VIEW" if split else ("OK" if ok else "E_BAD_SIGNATURE")})
    # A size is witnessed only if >=minimum DISTINCT pinned kids signed the
    # same root. Duplicate receipts from one kid never add up to a quorum.
    quorum = []
    for size, roots in seen_by_size.items():
        for root, kids in roots.items():
            if len(kids) >= minimum:
                quorum.append({"size": size, "root": root, "kids": sorted(kids)})
    verified = [c for c in checked if c["verified"]]
    split_seen = any(c["reason"] == "E_SPLIT_VIEW" for c in checked)
    if split_seen:
        verdict = "E_SPLIT_VIEW"
    elif quorum:
        verdict = "witnessed"
    else:
        verdict = "unverified"
    return result({"checked": len(checked), "verified": len(verified),
                   "results": checked, "pinned_kids": sorted(pins.keys()),
                   "min_witnesses": minimum, "quorum": quorum, "verdict": verdict,
                   "note": "public keys come from the out-of-band pin store, never from the "
                           "receipt. A witness that signs two roots at one size is refused. "
                           "Distinct kids must agree on one root to reach the threshold."})

def tool_scope_check(a):
    """Name steps outside a declared delegation instead of burying them."""
    path = a.get("path") or os.path.join(DATA_DIR, "audit.jsonl")
    if not os.path.isfile(path):
        return error("E_NO_EXPORT: run memory.admin(action=audit_export) first")
    scope = a.get("scope")
    if isinstance(scope, str):
        try:
            scope = json.loads(scope)
        except Exception:
            return error("scope must be an object or a JSON string")
    if not isinstance(scope, dict):
        scope = POLICY.get("delegation") or {}
    if not scope:
        return result({"ok": None, "findings": [], "scope": None,
                       "note": "no delegation scope configured; nothing to check"})
    targets = set(scope.get("targets") or [])
    locations = set(scope.get("locations") or [])
    labels = set(scope.get("labels") or [])
    max_records = int(scope.get("max_records") or 0)
    findings, seen = [], 0
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        rec = json.loads(line)
        seen += 1
        payload = rec.get("payload") or {}
        target = payload.get("target")
        location = payload.get("location")
        data_labels = payload.get("data_labels") or payload.get("tags") or []
        if targets and target is not None and target not in targets:
            findings.append({"chain": rec.get("chain"), "seq": rec.get("seq"),
                             "check": "scope.target", "value": target})
        if locations and location is not None and location not in locations:
            findings.append({"chain": rec.get("chain"), "seq": rec.get("seq"),
                             "check": "scope.location", "value": location})
        if labels:
            for lab in data_labels:
                if lab not in labels:
                    findings.append({"chain": rec.get("chain"), "seq": rec.get("seq"),
                                     "check": "scope.label", "value": lab})
        if max_records and seen > max_records:
            findings.append({"chain": rec.get("chain"), "seq": rec.get("seq"),
                             "check": "scope.max_records", "value": seen})
    strict = a.get("strict", False) is True or str(a.get("strict", "")).lower() == "true"
    return result({"ok": not findings if strict else None, "strict": strict,
                   "records_checked": seen, "scope": scope, "findings": findings,
                   "note": "findings name steps outside the declared scope. They do not "
                           "fail verification unless strict=true; a finding says out-of-scope, "
                           "not harmful. Missing target/location/label fields are not guessed."})

def tool_authority_verify(a):
    """v0.21 P0-3: verify an externally signed authorization artifact.

    The artifact is an Ed25519 signature over a canonical body naming the
    authority_ref it grants, the agent it grants to and a validity window.
    The public key must come from a caller-supplied `signer_pubkey`; keys
    embedded in the artifact are never trusted. The result is a NEW chained
    row — the decision it attests is never rewritten.
    """
    ref = (a.get("authority_ref", "") or "").strip()
    if not ref:
        return error("authority_ref is required")
    body = a.get("artifact")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except Exception:
            return error("artifact must be an object or a JSON string")
    if not isinstance(body, dict) or not body:
        return error("artifact must be a non-empty object")
    sig = (a.get("signature", "") or "").strip()
    pub = (a.get("signer_pubkey", "") or "").strip()
    if not sig or not pub:
        return error("signature / signer_pubkey are required")
    try:
        pk = bytes.fromhex(pub)
        if len(pk) != 32:
            return error("signer_pubkey must be a 32-byte Ed25519 public key (64 hex chars)")
    except Exception:
        return error("signer_pubkey must be hex")
    canon = body.get("canon") or CANON_JCS
    canonical_text = canonical(body, canon)
    ok = ed25519_mini.verify(bytes.fromhex(sig), canonical_text, pk)
    kid = (a.get("signer_kid", "") or "").strip() or None
    reason = "OK" if ok else "E_BAD_SIGNATURE"
    artifact_sha = hashlib.sha256(canonical_text.encode("utf-8")).hexdigest()
    prev, ch = chain_next("authority_verifications", {
        "ts": now(), "authority_ref": ref, "artifact_sha256": artifact_sha,
        "verified": 1 if ok else 0, "signer_kid": kid, "signer_pubkey": pub,
        "reason": reason, "detail": a.get("note", "") or "", "tenant": TENANT})
    db.execute(
        "INSERT INTO authority_verifications(ts,authority_ref,artifact_sha256,verified,"
        "signer_kid,signer_pubkey,reason,detail,tenant,prev_hash,chain_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (now(), ref, artifact_sha, 1 if ok else 0, kid, pub, reason,
         a.get("note", "") or "", TENANT, prev, ch))
    db.commit()
    return result({"status": "recorded", "verified": ok, "reason": reason,
                   "authority_ref": ref, "artifact_sha256": artifact_sha,
                   "signer_kid": kid, "chain_hash": ch[:16],
                   "trust": "signature valid under the supplied key; whether that key is "
                            "the right authority is a decision for the verifier",
                   "note": "this is a separate chain row; no decision row was rewritten"})

def tool_recorder_status(a):
    return result({"mode": "delegated_signing" if RECORDER_CMD else "in_process",
                   "recorder_configured": bool(RECORDER_CMD),
                   "exclusive_key_custody": False,
                   "declared_kid": RECORDER_KID or None,
                   "local_key_custody": ("delegated; local seed is not used for new signatures"
                                         if RECORDER_CMD else
                                         "in-process; the recorder cannot attest it never held the key"),
                   "claim": "signing is delegated, not hardware-attested",
                   "note": "A separate signing process removes the agent's ability to mint a "
                           "new signature on its own. It does not prove the recorder ran "
                           "unmodified software, and it does not provide a principal trust anchor."})

def tool_proxy_status(a):
    decision, basis = _proxy_policy("*")
    return result({"enabled": bool(PROXY_CMD), "downstream": bool(PROXY_CMD),
                   "downstream_tools": [t.get("name") for t in _PROXY_TOOLS],
                   "default": PROXY_DEFAULT, "calls_forwarded": _PROXY_CALLS,
                   "max_calls": PROXY_MAX_CALLS,
                   "policy_sha256": POLICY_SHA256 or None,
                   "approve_mode": PROXY_APPROVE,
                   "approve_url_configured": bool(PROXY_APPROVE_URL),
                   "principal": PROXY_PRINCIPAL or None,
                   "namespace": PROXY_NAMESPACE or None,
                   "downstream_fingerprint": _DOWNSTREAM_FINGERPRINT or None,
                   "require_pinned_fingerprint": REQUIRE_DOWNSTREAM_FINGERPRINT,
                   "forwards_other_methods": True,
                   "note": "tools/call is gated; all other MCP methods (including "
                           "SEP-3415 events/*) are forwarded untouched. escalate is "
                           "resolved through approve_mode, deny by default."})

def _proxy_approval(tool, payload_sha, session):
    """Resolve an escalate decision through an out-of-band channel.

    Returns (granted, detail). Never grants by default: an unconfigured or
    failing channel is a denial. The approved artifact is the exact payload
    digest, so an approval cannot be replayed for different arguments.
    No WYSIWYS or human-identity claim is made: approval is a signed/human
    statement delivered through a channel we do not control.
    """
    question = {"tool": tool, "payload_sha256": payload_sha,
                "session": session, "principal": PROXY_PRINCIPAL or None}
    if PROXY_APPROVE == "deny":
        return False, {"channel": "deny", "reason": "E_PROXY_ESCALATION_REQUIRED"}
    if PROXY_APPROVE == "webhook":
        if not PROXY_APPROVE_URL:
            return False, {"channel": "webhook", "reason": "E_NO_APPROVE_URL"}
        try:
            req = urllib.request.Request(
                PROXY_APPROVE_URL,
                data=json.dumps(question, ensure_ascii=True).encode("utf-8"),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=PROXY_APPROVE_TIMEOUT) as r:
                ans = json.loads(r.read().decode("utf-8"))
            granted = ans.get("decision", "").strip().lower() == "allow"
            return granted, {"channel": "webhook", "approver": ans.get("approver"),
                             "decision": ans.get("decision"),
                             "approved_sha256": ans.get("payload_sha256")}
        except Exception as exc:
            return False, {"channel": "webhook", "reason": "E_APPROVE_ERROR: %s" % exc}
    # tty: read one line from the controlling terminal. Fail closed when no
    # terminal is attached (MCP stdio is used for JSON-RPC, never for input).
    try:
        tty = open("/dev/tty", "r+", encoding="ascii")
    except Exception:
        try:
            tty = open("CONIN$", "r+", encoding="ascii")
        except Exception:
            return False, {"channel": "tty", "reason": "E_NO_TTY"}
    try:
        tty.write("approve %s sha256=%s [allow/deny]: " % (tool, payload_sha[:16]))
        tty.flush()
        line = tty.readline().strip().lower()
    finally:
        try:
            tty.close()
        except Exception:
            pass
    granted = line == "allow"
    return granted, {"channel": "tty", "decision": line or "none"}

def _proxy_gate(name, args, session):
    """Two receipts around a downstream call, both on the decisions chain."""
    global _PROXY_CALLS
    if _PROXY_START_ERROR:
        return error("E_PROXY_START: downstream failed to start; no call forwarded")
    decision, basis = _proxy_policy(name)
    if REQUIRE_DOWNSTREAM_FINGERPRINT and PROXY_CMD:
        pinned = _active_downstream_fingerprint()
        if not pinned or pinned != _DOWNSTREAM_FINGERPRINT:
            decision, basis = "deny", "E_DOWNSTREAM_DRIFT"
    min_tier = _min_tier_for(name, "execute")
    if min_tier and _tier_rank(principal_tier(PROXY_PRINCIPAL)) < _tier_rank(min_tier):
        decision, basis = "deny", "E_PRINCIPAL_TIER"
    # v0.25 P0: the serving side refuses when its own configuration moved, and
    # (opt-in) when the calling agent has no grant reaching the tool's trust
    # level. Both are local checks; neither is a claim about the peer. A policy
    # deny is never downgraded by these - the first refusal wins.
    if REQUIRE_CONFIG_INTEGRITY and decision == "allow":
        cfg = _config_integrity_status("default")
        if cfg["verdict"] != "match":
            decision, basis = "deny", ("E_CONFIG_DRIFT" if cfg["verdict"] == "drift"
                                       else "E_CONFIG_UNRESOLVED")
    if TOOL_TRUST_ENFORCE and decision == "allow":
        required_trust = _tool_trust_level(name)
        calling_agent = ""
        if isinstance(args, dict):
            calling_agent = str(args.get("caller_agent") or args.get("agent") or "")
        grant = _tool_trust_grant_active(PROXY_PRINCIPAL or "", calling_agent, name)
        if grant is None or (TOOL_TRUST_RANK.get(grant["max_trust"], 0)
                             < TOOL_TRUST_RANK.get(required_trust, 0)):
            decision, basis = "deny", "E_TOOL_TRUST"
    if PROXY_MAX_CALLS > 0 and _PROXY_CALLS >= PROXY_MAX_CALLS:
        decision, basis = "deny", "budget"
    approved = None
    if decision == "escalate":
        payload_sha = hashlib.sha256(
            canonical({"tool": name, "arguments": args}, NEW_CANON).encode("utf-8")).hexdigest()
        granted, approved = _proxy_approval(name, payload_sha, session)
        if granted:
            decision, basis = "allow", "approval.%s" % approved.get("channel")
        else:
            decision, basis = "deny", "escalate.%s" % approved.get("channel", "deny")
    recorded_name = ("%s:%s" % (PROXY_NAMESPACE, name)) if PROXY_NAMESPACE else name
    before = {"tool": recorded_name, "decision": decision, "basis": basis,
              "budget_max": PROXY_MAX_CALLS, "calls_before": _PROXY_CALLS,
              "policy_sha256": POLICY_SHA256 or None,
              "namespace": PROXY_NAMESPACE or None, "approval": approved}
    # v0.25 P0: the admission is written by the side that serves the call, so a
    # downstream receipt can be checked against something the caller did not
    # produce. A refusal is admitted and recorded too - silence is not evidence.
    try:
        admission_id = _record_admission(
            recorded_name, args if isinstance(args, dict) else {},
            "", "allow" if decision == "allow" else "deny", basis, session,
            (args.get("txn") or "") if isinstance(args, dict) else "",
            (args.get("caller_ref") or "") if isinstance(args, dict) else "")
    except Exception:
        admission_id = ""
    before["admission_id"] = admission_id or None
    intent = _inner(tool_intent_record({
        "session": session, "action_type": "mcp_tool_call", "target": recorded_name,
        "intent": "proxy call to %s" % name, "policy_decision": decision,
        "authorization_before": before,
        "run_id": args.get("run_id"),
        "principal": PROXY_PRINCIPAL or args.get("principal")}))
    iid = intent.get("intent_id")
    if decision != "allow":
        after = {"decision": decision, "basis": basis, "forwarded": False,
                 "reason": "E_PROXY_ESCALATION_REQUIRED" if decision == "escalate"
                           else (basis if str(basis).startswith("E_")
                                 else "E_PROXY_POLICY_DENIED")}
        tool_decision_log({"session": session,
                           "decision": "proxy %s refused: %s" % (name, decision),
                           "reason": "no downstream call was made",
                           "intent_id": iid, "authorization_after": after})
        if admission_id:
            try:
                tool_outcome_receipt({"outcome_class": "blocked", "admission_id": admission_id,
                                      "detail": "proxy denied: %s" % basis})
            except Exception:
                pass
        return {"content": [{"type": "text",
                             "text": after["reason"] + ": " + name}], "isError": True}
    _proxy_start()
    fwd = dict(args)
    for k in ("run_id", "principal"):
        fwd.pop(k, None)
    resp = _proxy_send({"jsonrpc": "2.0", "id": 9000 + _PROXY_CALLS,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": fwd}})
    _PROXY_CALLS += 1
    # handle() wraps our return in a JSON-RPC result; return only the MCP
    # content block from downstream, not its whole envelope.
    if resp.get("error"):
        resp = {"content": [{"type": "text",
                             "text": "E_PROXY_DOWNSTREAM: " + str(resp["error"])}],
                "isError": True}
    else:
        resp = resp.get("result") or {"content": [], "isError": True}
    after = {"decision": "allow", "basis": basis, "forwarded": True,
             "calls_after": _PROXY_CALLS,
             "downstream_error": bool(resp.get("isError"))}
    tool_decision_log({"session": session,
                       "decision": "proxy call to %s completed" % name,
                       "reason": "downstream response returned to caller",
                       "intent_id": iid, "authorization_after": after})
    # v0.25 P1: the observed outcome, bound to the call digest and (when known)
    # to the admission, so "allowed" and "worked" are separate records.
    if admission_id:
        try:
            tool_outcome_receipt({"outcome_class": "error" if resp.get("isError") else "success",
                                  "admission_id": admission_id,
                                  "detail": "proxy call to %s" % recorded_name})
        except Exception:
            pass
    return resp

def tool_federation_pair(a):
    """v0.23 P1: pin a peer identity out of band before any grant exists.

    A pair is a frozen agreement binding on the attestations chain. It is a
    local record: no certificate is fetched, no handshake is run, and no
    identity is proved. confirm_out_of_band is mandatory, matching witness
    pinning - a peer cannot vouch for itself.
    """
    peer = (a.get("peer_id") or "").strip()
    digest = (a.get("identity_digest") or "").strip()
    if not peer or not digest:
        return error("peer_id / identity_digest are required")
    if not a.get("confirm_out_of_band"):
        return error("E_NO_PAIR: confirm_out_of_band=true is required; a peer "
                     "cannot pin its own identity")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        return error("identity_digest must be 64 hex characters")
    digest = digest.lower()
    earlier = db.execute(
        "SELECT detail FROM attestations WHERE kind='federation_pair' AND tenant=? "
        "AND subject=? ORDER BY id DESC LIMIT 1", (TENANT, peer)).fetchone()
    if earlier:
        try:
            old = json.loads(earlier["detail"]).get("identity_digest")
        except Exception:
            old = None
        if old and old != digest:
            return error("E_PAIR_CONFLICT: peer already pinned to a different identity")
        return result({"status": "already_paired", "peer_id": peer,
                       "identity_digest": digest,
                       "note": "re-pinning the same identity is idempotent"})
    payload = {"peer_id": peer, "identity_digest": digest,
               "pinned_by": a.get("pinned_by", ""), "note": a.get("note", "")}
    detail = canonical(payload, NEW_CANON)
    ts = now()
    body = {"ts": ts, "kind": "federation_pair", "subject": peer,
            "digest": hashlib.sha256(detail.encode("utf-8")).hexdigest(),
            "detail": detail, "tenant": TENANT}
    prev, ch = chain_next("attestations", body)
    db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,prev_hash,chain_hash) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "federation_pair", peer, body["digest"], detail, TENANT, prev, ch))
    db.commit()
    return result({"status": "paired", "peer_id": peer, "identity_digest": digest,
                   "chain_hash": ch[:16],
                   "note": "frozen local agreement; no certificate was fetched and "
                           "no identity was proved"})

def tool_federation_grant(a):
    frm = (a.get("from_domain") or "").strip()
    to = (a.get("to_domain") or "").strip()
    direction = (a.get("direction") or "").strip().lower()
    if not frm or not to or direction not in ("read", "copy", "write"):
        return error("from_domain / to_domain required; direction must be read, copy or write")
    if frm == to:
        return error("a federation grant must cross domains")
    peer_id = (a.get("peer_id") or "").strip()
    pair_digest = None
    if peer_id:
        paired = db.execute(
            "SELECT detail FROM attestations WHERE kind='federation_pair' AND tenant=? "
            "AND subject=? ORDER BY id DESC LIMIT 1", (TENANT, peer_id)).fetchone()
        if not paired:
            return error("E_NO_PAIR: peer is not pinned; call federation_pair first")
        try:
            pair_digest = json.loads(paired["detail"]).get("identity_digest")
        except Exception:
            return error("E_PAIR_UNREADABLE")
    scope = a.get("scope") or []
    if isinstance(scope, str):
        try:
            scope = json.loads(scope)
        except Exception:
            return error("scope must be a list or JSON list")
    if not isinstance(scope, list) or not scope:
        return error("scope must be a non-empty list")
    exposure = a.get("agent_exposure") or []
    if isinstance(exposure, str):
        try:
            exposure = json.loads(exposure)
        except Exception:
            exposure = []
    gid = (a.get("grant_id") or "").strip() or hashlib.sha256(
        ("%s|%s|%s|%s|%s" % (frm, to, direction, now(), scope)).encode("utf-8")
    ).hexdigest()[:16]
    detail = _federation_detail(frm, to, direction, scope, gid, a.get("note", ""),
                                {"granted_by": a.get("granted_by", ""),
                                 "expires_at": a.get("expires_at") or None,
                                 "peer_id": peer_id or None,
                                 "pair_identity_digest": pair_digest,
                                 "agent_exposure": exposure})
    ts = now()
    body = {"ts": ts, "kind": "federation_grant", "subject": gid,
            "digest": hashlib.sha256(detail.encode("utf-8")).hexdigest(),
            "detail": detail, "tenant": TENANT}
    prev, ch = chain_next("attestations", body)
    db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,prev_hash,chain_hash) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "federation_grant", gid, body["digest"], detail, TENANT, prev, ch))
    db.commit()
    return result({"status": "granted", "grant_id": gid, "from": frm, "to": to,
                   "direction": direction, "scope": scope, "chain_hash": ch[:16],
                   "expires_at": a.get("expires_at") or None,
                   "note": "local, directed, revocable. No cross-domain consensus, "
                           "identity proof or hardware attestation is claimed."})

def tool_federation_revoke(a):
    gid = (a.get("grant_id") or "").strip()
    if not gid:
        return error("grant_id is required")
    detail = canonical({"grant_id": gid, "revoked_by": a.get("revoked_by", ""),
                        "reason": a.get("reason", ""), "revoked_at": now()}, NEW_CANON)
    ts = now()
    body = {"ts": ts, "kind": "federation_revoke", "subject": gid,
            "digest": hashlib.sha256(detail.encode("utf-8")).hexdigest(),
            "detail": detail, "tenant": TENANT}
    prev, ch = chain_next("attestations", body)
    db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,prev_hash,chain_hash) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "federation_revoke", gid, body["digest"], detail, TENANT, prev, ch))
    db.commit()
    return result({"status": "revoked", "grant_id": gid, "chain_hash": ch[:16],
                   "note": "revocation is an appended row; the original grant is never edited"})

def tool_federation_list(a):
    rows = db.execute("SELECT * FROM attestations WHERE tenant=? AND kind IN "
                      "(?,?) ORDER BY id", (TENANT, "federation_grant",
                                            "federation_revoke")).fetchall()
    parsed = []
    for r in rows:
        try:
            parsed.append((r, json.loads(r["detail"])))
        except Exception:
            continue
    revokes = {d.get("grant_id") for r, d in parsed
               if r["kind"] == "federation_revoke"}
    grants = []
    for r, d in parsed:
        if r["kind"] != "federation_grant":
            continue
        grants.append({"grant_id": d.get("grant_id"), "from": d.get("from"),
                       "to": d.get("to"), "direction": d.get("direction"),
                       "scope": d.get("scope"), "expires_at": d.get("expires_at"),
                       "chain_hash": (r["chain_hash"] or "")[:16],
                       "revoked": d.get("grant_id") in revokes})
    return result({"grants": grants, "count": len(grants),
                   "revoked_count": len(revokes),
                   "note": "a grant is valid only if not revoked and not past expires_at; "
                           "expiry is reported, not enforced by cross-domain consensus"})

def tool_event_export(a):
    path = a.get("path") or os.path.join(DATA_DIR, "events.jsonl")
    tables = a.get("tables") or sorted(CHAIN_SPECS.keys())
    if isinstance(tables, str):
        tables = [t for t in tables.split(",") if t.strip()]
    unknown = [t for t in tables if t not in CHAIN_SPECS]
    if unknown:
        return error("unknown chain(s): " + ",".join(unknown))
    events = []
    for table in tables:
        _ord = _chain_order_col(table)
        for r in db.execute('SELECT * FROM "%s" WHERE tenant=? ORDER BY %s' % (table, _ord), (TENANT,)):
            events.append({"chain": table, "seq": r[_ord], "ts": r["ts"],
                           "payload": CHAIN_SPECS[table](r)})
    events.sort(key=lambda e: (e["ts"], e["chain"], e["seq"]))
    prev = "0" * 64
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for i, e in enumerate(events):
            body = {"index": i, "chain": e["chain"], "seq": e["seq"],
                    "ts": e["ts"], "payload": e["payload"], "prev_event_hash": prev}
            h = hashlib.sha256(canonical(body, NEW_CANON).encode("utf-8")).hexdigest()
            f.write(json.dumps({"event": body, "event_hash": h, "canon": NEW_CANON},
                               ensure_ascii=True) + "\n")
            prev = h
    return result({"path": path, "events": len(events), "last_event_hash": prev,
                   "chains": tables, "canon": NEW_CANON,
                   "note": "order is (ts, chain, seq); replay recomputes the same hashes"})

def tool_event_replay(a):
    path = a.get("path") or os.path.join(DATA_DIR, "events.jsonl")
    if not os.path.isfile(path):
        return error("E_NO_EXPORT: run event_export first")
    prev, seen, broken, idx = "0" * 64, 0, [], 0
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        row = json.loads(line)
        body, claimed = row.get("event") or {}, row.get("event_hash") or ""
        if body.get("index") != idx or body.get("prev_event_hash") != prev:
            broken.append({"index": idx, "reason": "E_ORDER_OR_LINK"})
        h = hashlib.sha256(canonical(body, NEW_CANON).encode("utf-8")).hexdigest()
        if h != claimed:
            broken.append({"index": idx, "reason": "E_EVENT_HASH"})
        prev, seen, idx = h, seen + 1, idx + 1
    return result({"events": seen, "broken": broken, "no_break": not broken,
                   "last_event_hash": prev,
                   "note": "replay verifies the event stream itself; chain rows are "
                           "verified separately by chain_verify and audit-*"})

def tool_event_replay_state(a):
    """v0.23 P2: rebuild per-chain heads at a point in the event stream.

    Idempotent by construction: replaying the same prefix twice yields the same
    digest. This reconstructs stream state (last event per chain), NOT memory
    state - it does not execute events or claim to recreate a document store.
    """
    path = a.get("path") or os.path.join(DATA_DIR, "events.jsonl")
    if not os.path.isfile(path):
        return error("E_NO_EXPORT: run event_export first")
    at = a.get("at")
    try:
        at = int(at) if at not in (None, "") else None
    except Exception:
        return error("at must be an event index")
    prev, idx, heads = "0" * 64, 0, {}
    broken = []
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        row = json.loads(line)
        body, claimed = row.get("event") or {}, row.get("event_hash") or ""
        h = hashlib.sha256(canonical(body, NEW_CANON).encode("utf-8")).hexdigest()
        if body.get("index") != idx or body.get("prev_event_hash") != prev or h != claimed:
            broken.append(idx)
        if at is None or idx < at:
            heads[body.get("chain")] = {"seq": body.get("seq"), "ts": body.get("ts"),
                                        "event_hash": h, "index": idx}
        prev, idx = h, idx + 1
    state = canonical(heads, NEW_CANON)
    digest = hashlib.sha256(state.encode("utf-8")).hexdigest()
    return result({"events_total": idx, "at": at, "heads": heads,
                   "state_digest": digest, "broken": broken,
                   "note": "stream state only: last event per chain at the given "
                           "index. Not a replay of memory documents."})

def tool_audit_mapping(a):
    mapping = [
        {"topic": "cross-domain audit trail",
         "covered_by": "federation_grant/revoke on the attestations chain; event_export",
         "status": "partial",
         "gap": "no cross-domain transport, peer consensus or third-party log"},
        {"topic": "delegation context",
         "covered_by": "decisions v3/v4/v5: principal, authority_ref, run_id, intent_id",
         "status": "partial",
         "gap": "principal and authority_ref are caller-supplied strings"},
        {"topic": "authorization before/after",
         "covered_by": "intent_record(authorization_before) -> decision_log(authorization_after)",
         "status": "covered",
         "gap": "states are caller-supplied evidence, not proof of an external policy engine"},
        {"topic": "interaction identifier",
         "covered_by": "run_id on decision rows and on the proxy call receipts",
         "status": "partial",
         "gap": "no global unique identifier namespace"},
        {"topic": "post-hoc traceability",
         "covered_by": "9-chain audit export, RFC 6962, offline verifier",
         "status": "covered",
         "gap": "does not prove events were not suppressed before reaching the log"},
    ]
    doc = {"format": "ai-memory-gate/audit-charter-mapping/v1",
           "generated_at": now(), "version": SERVER_VERSION,
           "charter_status": "IETF AUDIT BoF charter discussion; no formal standing",
           "deliverable": "Deliverable 2 (mapping only, not conformance)",
           "mapping": mapping,
           "claim": "alignment mapping, not conformance",
           "note": "The AAT author was asked to stop citing the individual draft in the "
                   "AUDIT BoF mailing list. Treat both as unfinished work."}
    path = a.get("path")
    if path:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=True, indent=2)
    return result(doc)

def tool_audit_stream(a):
    """v0.23 P2: stream chain-preserving audit records to a sink.

    A file sink writes the exact exported lines. A webhook sink POSTs each
    line with a SHA-256 delta so the receiver can detect reordering without
    trusting the transport. Delivery is at-least-once in intent only: no
    acknowledgement or retry queue is implemented, and the tool says so.
    """
    source = a.get("path") or os.path.join(DATA_DIR, "audit.jsonl")
    if not os.path.isfile(source):
        return error("E_NO_EXPORT: run audit_export first")
    sink = (a.get("sink") or "file").strip().lower()
    url = (a.get("url") or "").strip()
    if sink == "file":
        out = a.get("out") or os.path.join(DATA_DIR, "audit-stream.jsonl")
        shutil.copyfile(source, out)
        return result({"sink": "file", "path": out,
                       "note": "byte-for-byte copy of the exported audit trail"})
    # v0.25 P2: the two SIEM shapes most collectors actually ingest. The record
    # itself is never summarised - it is carried whole under a namespace - so a
    # receiver can still recompute the chain hash from what it stored.
    if sink in ("elastic", "splunk"):
        out = a.get("out") or os.path.join(DATA_DIR, "audit-%s.ndjson" % sink)
        rows = 0
        with open(out, "w", encoding="utf-8") as f:
            for line in open(source, encoding="utf-8"):
                if not line.strip():
                    continue
                rec = json.loads(line)
                if sink == "elastic":
                    shaped = {"@timestamp": rec.get("ts"),
                              "event": {"kind": rec.get("record_phase"),
                                        "action": rec.get("action_class"),
                                        "id": rec.get("record_id"),
                                        "dataset": "ai_memory_gate.%s" % rec.get("chain")},
                              "ai_memory_gate": rec}
                else:
                    shaped = {"time": rec.get("ts"),
                              "host": "ai-memory-gate", "source": "ai-memory-gate",
                              "sourcetype": "_json",
                              "event": {"chain": rec.get("chain"),
                                        "record": rec}}
                f.write(json.dumps(shaped, ensure_ascii=True) + "\n")
                rows += 1
        posted = None
        if url:
            sent, failed = 0, 0
            for line in open(out, encoding="utf-8"):
                body = line.strip()
                headers = {"Content-Type": "application/json"}
                if sink == "splunk" and a.get("token"):
                    headers["Authorization"] = "Splunk " + str(a.get("token"))
                try:
                    req = urllib.request.Request(url, data=body.encode("utf-8"),
                                                 headers=headers, method="POST")
                    with urllib.request.urlopen(req, timeout=PROXY_APPROVE_TIMEOUT) as r:
                        r.read()
                    sent += 1
                except Exception:
                    failed += 1
            posted = {"sent": sent, "failed": failed}
        return result({"sink": sink, "path": out, "records": rows, "posted": posted,
                       "note": "mapping only; no schema registration, index template or "
                               "collector-side verification is performed here"})
    if sink == "webhook":
        if not url:
            return error("url is required for webhook sink")
        sent, failed = 0, 0
        prev = "0" * 64
        for line in open(source, encoding="utf-8"):
            if not line.strip():
                continue
            digest = hashlib.sha256((prev + line.strip()).encode("utf-8")).hexdigest()
            payload = json.dumps({"prev_sha256": prev, "sha256": digest,
                                  "record": line.strip()}, ensure_ascii=True)
            try:
                req = urllib.request.Request(
                    url, data=payload.encode("utf-8"),
                    headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=PROXY_APPROVE_TIMEOUT) as r:
                    r.read()
                sent += 1
            except Exception:
                failed += 1
            prev = digest
        return result({"sink": "webhook", "sent": sent, "failed": failed,
                       "last_sha256": prev,
                       "note": "no retry queue or acknowledgement log; a failed POST "
                               "is counted, not silently retried"})
    return error("sink must be file, webhook, elastic or splunk")

def tool_policy_replay(a):
    """Re-run the current proxy policy over recorded tool calls.

    `fail_on_change=true` makes a drift between what the policy would decide
    now and what was recorded a failure. This is a replay of decisions, not
    a re-execution of the downstream tool.
    """
    rows = db.execute(
        "SELECT * FROM decisions WHERE tenant=? AND action_type='mcp_tool_call' "
        "AND record_phase='pre_execution' ORDER BY id", (TENANT,)).fetchall()
    findings, checked = [], 0
    for r in rows:
        d = json.loads(_auth_state_json(r["authorization_before"]) or "{}")
        tool = (d.get("tool") or r["target"] or "").split(":")[-1]
        original = d.get("decision")
        now_decision, now_basis = _proxy_policy(tool)
        checked += 1
        if now_decision != original:
            findings.append({"id": r["id"], "tool": tool,
                             "recorded": original, "now": now_decision,
                             "basis": now_basis})
    fail = bool(findings) and str(a.get("fail_on_change", "")).lower() == "true"
    return result({"ok": (not findings) if fail else None,
                   "fail_on_change": fail, "checked": checked,
                   "findings": findings,
                   "note": "replays policy.json decisions against recorded "
                           "authorization_before states. No tool was re-run."})

def tool_memory_preflight(a):
    """Deterministic pre-action verdict on a target's current memory state.

    Mirrors the four-value USE/WARN/ASK/BLOCK shape used by deterministic
    memory governance gates. It reads recall-integrity signals already in
    this store and never mutates state. It is not an LLM judgement and not a
    truth test: BLOCK means a recorded signal, not that content is false.
    """
    target = (a.get("target") or "").strip()
    if not target:
        return error("target is required")
    rows = db.execute(
        "SELECT * FROM memories WHERE target=? AND tenant=? AND deleted_at IS NULL "
        "ORDER BY id DESC LIMIT 50", (target, TENANT)).fetchall()
    if not rows:
        return result({"verdict": "USE", "target": target, "rows": 0,
                       "signals": [], "note": "no stored memory for this target; "
                       "verdict reflects absence, not truth"})
    signals = []
    for r in rows:
        st = (r["state"] if "state" in r.keys() else "ACTIVE")
        if st in ("DISPUTED", "SUPERSEDED"):
            signals.append({"memory_id": r["id"], "signal": st})
    # Taint and sensitivity come from columns when present.
    for r in rows:
        keys = r.keys()
        if "taint_inherited" in keys and r["taint_inherited"]:
            signals.append({"memory_id": r["id"], "signal": "TAINT_INHERITED"})
        sens = r["sensitivity"] if "sensitivity" in keys else None
        if sens in ("confidential", "restricted"):
            signals.append({"memory_id": r["id"], "signal": "SENSITIVE:" + sens})
    blocked = any(s["signal"] in ("DISPUTED", "SENSITIVE:restricted") for s in signals)
    ask = any(s["signal"] == "TAINT_INHERITED" for s in signals)
    warn = any(s["signal"] in ("SUPERSEDED", "SENSITIVE:confidential") for s in signals)
    verdict = "BLOCK" if blocked else ("ASK" if ask else ("WARN" if warn else "USE"))
    return result({"verdict": verdict, "target": target, "rows": len(rows),
                   "signals": signals,
                   "note": "deterministic pre-action gate from recorded state; "
                           "not an LLM judgement and not a claim about truth"})

def tool_auth_continuity(a):
    """Decide whether an executed action stayed inside its recorded authority.

    Three values only, derived from chain rows - never from a claim:
      preserved  - an intent exists, its outcome is linked, the recorded
                   authorization stayed within the declared scope;
      violated   - name the invariant that broke and the party whose own
                   signed record departed from authority first;
      unresolved - required evidence is absent. Missing evidence is NEVER
                   counted as success.

    A scope may be supplied explicitly or is read from POLICY['delegation'].
    This is alignment with draft-stafordtituss-agentic-mandate-evidence-02,
    an individual Internet-Draft with no formal standing, not conformance.
    """
    iid = a.get("intent_id")
    try:
        iid = int(iid) if iid not in (None, "") else None
    except Exception:
        return error("intent_id must be an integer")
    if iid is None:
        return error("intent_id is required: name the intent to evaluate")
    intent = db.execute(
        "SELECT * FROM decisions WHERE id=? AND tenant=? AND record_phase='pre_execution'",
        (iid, TENANT)).fetchone()
    outcome = db.execute(
        "SELECT * FROM decisions WHERE intent_id=? AND tenant=? AND record_phase='post_execution'",
        (iid, TENANT)).fetchone()
    missing = []
    if not intent:
        missing.append("intent row (pre_execution) with that id")
    if not outcome:
        missing.append("outcome row (post_execution) linked by intent_id")
    keys = intent.keys() if intent else ()
    ib = _auth_state_json(intent["authorization_before"]) if (
        intent and "authorization_before" in keys) else None
    oa = _auth_state_json(outcome["authorization_after"]) if (
        outcome and "authorization_after" in keys) else None
    if not ib:
        missing.append("intent.authorization_before")
    if not oa:
        missing.append("outcome.authorization_after")
    if missing:
        verdict_doc = {"verdict": "unresolved", "intent_id": iid,
                       "missing_evidence": missing,
                       "note": "missing evidence is never treated as success"}
        return result(verdict_doc)

    ibo = json.loads(ib)
    oao = json.loads(oa)
    violations = []
    # Invariant 1: an outcome must not be forwarded when the intent was
    # denied or merely escalated.
    idec = (intent["policy_decision"] if "policy_decision" in keys else None) or ""
    if idec.strip().lower() in ("deny", "escalate") and oao.get("forwarded") is True:
        violations.append({"invariant": "outcome.forwarded contradicts intent.policy_decision",
                           "party": intent["principal"] if "principal" in keys else None,
                           "source": "intent.policy_decision + outcome.authorization_after"})
    # Invariant 2: the recorded before and after decisions must agree.
    if ibo.get("decision") and oao.get("decision") and ibo.get("decision") != oao.get("decision"):
        violations.append({"invariant": "authorization decision changed before vs after",
                           "party": intent["principal"] if "principal" in keys else None,
                           "source": "intent.authorization_before + outcome.authorization_after"})
    # Invariant 3: explicit scope, if supplied, must not be exceeded.
    scope = a.get("scope")
    if isinstance(scope, str):
        try:
            scope = json.loads(scope)
        except Exception:
            scope = None
    if not isinstance(scope, dict):
        scope = POLICY.get("delegation") or {}
    allowed = set(scope.get("targets") or []) if scope else set()
    target = intent["target"] if "target" in keys else None
    if allowed and target is not None and target not in allowed:
        violations.append({"invariant": "intent.target outside declared scope",
                           "party": intent["principal"] if "principal" in keys else None,
                           "source": "intent.target + delegation.targets"})

    verdict = "violated" if violations else "preserved"
    doc = {"verdict": verdict, "intent_id": iid,
           "principal": intent["principal"] if "principal" in keys else None,
           "target": target, "violations": violations,
           "evidence": {"intent_chain_hash": intent["chain_hash"],
                        "outcome_chain_hash": outcome["chain_hash"],
                        "intent_payload_version": intent["payload_version"],
                        "outcome_payload_version": outcome["payload_version"]},
           "claim": "alignment with AMEP individual Internet-Draft, not conformance",
           "note": "derived from chain rows; a preserved verdict does not prove the "
                   "underlying authorization was correct, only that the records agree"}
    return result(doc)

def _transparency_payload():
    """Shared body for export and publish: anchor metadata only."""
    anchors = _read_anchors()
    hashes = [x["anchor_hash"] for x in anchors if x.get("anchor_hash")]
    version = NEW_MERKLE
    root = merkle_root(hashes, version) if hashes else ""
    prev = _prev_checkpoint()
    prev_size = int(prev["size"]) if prev else 0
    prev_root = (prev["root"] if prev else "") or ""
    prev_version = ((prev["merkle"] if prev and "merkle" in prev.keys() else None)
                    or MERKLE_LEGACY)
    prefix_root = merkle_root(hashes[:prev_size], prev_version) if prev_size else ""
    holds = (prev_size == 0 and not prev_root) or prefix_root == prev_root
    # v0.19 P1-1: when both sides use RFC 6962 the export carries a real O(log n)
    # consistency proof. When the previous checkpoint predates it, the prefix is
    # recomputed under the old construction and labelled as such - a proof
    # against a root that was built differently would be theatre.
    if prev_version == version and prev_size:
        proof = merkle_consistency(hashes, prev_size, version)
        try:
            self_ok = _mth_verify_consistency(
                prev_size, len(hashes), bytes.fromhex(prev_root), bytes.fromhex(root),
                [bytes.fromhex(h) for h in proof])
        except Exception:
            self_ok = False
        if self_ok:
            consistency = {"proof_kind": "rfc6962",
                           "old_size": prev_size, "old_root": prev_root,
                           "new_size": len(hashes), "new_root": root,
                           "proof": proof,
                           "self_verified": True,
                           "holds": holds}
        else:
            # Never export a proof we cannot verify ourselves. This branch is
            # unreachable unless the generator and the verifier disagree, which
            # the brute-force self-tests rule out; if it ever fires, say so
            # instead of shipping unverifiable evidence.
            consistency = {"proof_kind": "prefix_recompute",
                           "old_size": prev_size, "old_root": prev_root,
                           "new_size": len(hashes), "new_root": root,
                           "old_merkle": prev_version, "new_merkle": version,
                           "holds": holds,
                           "downgrade_reason": "generated rfc6962 consistency proof "
                                               "failed self-verification",
                           "note": "the prefix is recomputed under %s because the "
                                   "generated proof did not verify" % version}
    else:
        consistency = {"proof_kind": "prefix_recompute",
                       "old_size": prev_size, "old_root": prev_root,
                       "new_size": len(hashes), "new_root": root,
                       "old_merkle": prev_version, "new_merkle": version,
                       "holds": holds,
                       "note": "the previous checkpoint was built with %s, so the prefix is "
                               "recomputed under that construction" % prev_version}
    checkpoint = {"log_id": LOG_ID, "size": len(hashes), "root": root,
                  "prev_size": prev_size, "prev_root": prev_root, "ts": now(),
                  "merkle": version}
    body = {"format": "ai-memory-gate/transparency/v3", "merkle": version,
            "generated_at": now(),
            "tenant": TENANT, "key_id": public_key_digest(), "public_key": SIGN_PUB.hex(),
            "anchor_count": len(anchors), "anchors": anchors,
            "anchor_merkle_root": root, "checkpoint": checkpoint, "consistency": consistency,
            "contains": "anchor metadata only: no memory content, no user identifiers",
            "clock_basis": CLOCK_BASIS}
    body = signed_body(body)
    body["root_hash"] = hashlib.sha256(canonical(body, body["canon"]).encode("utf-8")).hexdigest()
    body["signature"] = sign_payload({k: v for k, v in body.items()})
    return body

def tool_transparency_export(a):
    """v0.10 P2: sanitized public view of the anchor chain (no content, no secrets)."""
    path = a.get("path") or os.path.join(DATA_DIR, "transparency.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    body = _transparency_payload()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(body, f, ensure_ascii=True, indent=2)
    return result({"path": path, "anchor_count": body["anchor_count"],
                   "anchor_merkle_root": body["anchor_merkle_root"],
                   "message": "Sanitized transparency file written"})

def record_approval(proposal_id, memory_id, op_hash, state_digest, approved_by,
                    retroactive=0, ts=None, proposed_by=None, principal=None,
                    payload_version=2):
    """v0.18 P0: sign the attribution and put it on its own hash chain.

    approved_by used to be a plain text column: anyone holding the file could
    rewrite who approved a row, and the audit could only prove the field was
    not empty. The signature binds the attribution to the payload that was
    approved and to the moment it was signed. retroactive=1 says out loud that
    the signature was made after the write rather than at it - a backfill is
    recorded as a backfill, never as a contemporaneous approval.
    """
    ts = ts or now()
    version = int(payload_version or 1)
    if version < 2:
        raise ValueError("payload_version 1 certificates cannot be issued any more: they "
                         "carry no canon marker and no proposer binding")
    payload = approval_payload(proposal_id, memory_id, op_hash, state_digest,
                               approved_by, ts, retroactive,
                               proposed_by=proposed_by, principal=principal,
                               payload_version=version)
    _apk = _approval_key()
    if _apk:
        # A separate approval key signs it, and the kid names that key, so a
        # reader can tell which secret decided this proposal.
        payload = dict(payload)
        payload["signer_kid"] = _apk[2]
        # key_id is inside the signed payload, so it has to move with the key,
        # otherwise the certificate verifies against a field it never covered.
        _keyid = hashlib.sha256(_apk[1]).hexdigest()[:16]
        payload["key_id"] = _keyid
        sig = sign_payload(payload, seed=_apk[0])
    else:
        sig = sign_payload(payload)
        _keyid = public_key_digest()
    prev, ch = chain_next("approvals", approvals_chain_payload(
        ts, int(proposal_id), (int(memory_id) if memory_id else None), op_hash or "",
        state_digest or "", approved_by or "", int(bool(retroactive)), sig, TENANT,
        proposed_by, principal, payload.get("alg"), payload.get("signer_kid"), version))
    cur = db.execute(
        "INSERT INTO approvals(ts,proposal_id,memory_id,op_hash,state_digest,approved_by,"
        "retroactive,signature,key_id,prev_hash,chain_hash,tenant,payload_version,proposed_by,"
        "principal,alg,signer_kid,canon) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, int(proposal_id), (int(memory_id) if memory_id else None), op_hash or "",
         state_digest or "", approved_by or "", int(bool(retroactive)), sig,
         _keyid, prev, ch, TENANT, version, proposed_by or "",
         principal, payload.get("alg"), payload.get("signer_kid"), payload.get("canon")))
    return cur.lastrowid, sig, ch

def tool_retract(a):
    """v0.11 P0: retract a source and let the damage propagate downstream.

    forget removes data; retract withdraws the *claim*. Descendants stay on disk
    for the audit trail but leave the live view, so nothing keeps citing a source
    that was pulled.
    """
    mid = a.get("memory_id")
    reason = a.get("reason", "")
    if not mid:
        return error("memory_id is required")
    if not reason:
        return error("reason is required: a retraction without a stated cause is unauditable")
    src = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (int(mid), TENANT)).fetchone()
    if not src:
        return error("memory %s does not exist in tenant %s" % (mid, TENANT))
    edges = {}
    for row in db.execute("SELECT id,derived_from FROM memories WHERE tenant=? AND deleted_at IS NULL", (TENANT,)):
        for part in str(row["derived_from"] or "").split(","):
            part = part.strip()
            if part.isdigit():
                edges.setdefault(int(part), []).append(row["id"])
    seen, stack, affected = {int(mid)}, [int(mid)], []
    while stack:
        cur = stack.pop()
        for child in edges.get(cur, []):
            if child in seen:
                continue
            seen.add(child)
            affected.append(child)
            stack.append(child)
    if a.get("dry_run"):
        return result({"status": "dry_run", "memory_id": int(mid), "affected": affected,
                       "count": len(affected),
                       "message": "These memories derive from the source and would leave the live view."})
    ts = now()
    closed = []
    for child in affected:
        upd = db.execute(
            "UPDATE memories SET valid_to=?, superseded_by=? WHERE id=? AND tenant=? AND valid_to IS NULL",
            (now_precise(), int(mid), child, TENANT))
        if upd.rowcount:
            closed.append(child)
            _record_claim_event(child, "retracted", a.get("approved_by", "") or "agent",
                                "source %s retracted: %s" % (mid, reason), 1, ts)
    _record_claim_event(int(mid), "retract_source", a.get("approved_by", "") or "agent", reason, 0, ts)
    payload = {"ts": ts, "session": "retract", "decision": "retract:%s" % mid,
               "reason": reason, "alternatives": "", "tenant": TENANT}
    prev, ch = chain_next("decisions", payload)
    db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "retract", "retract:%s" % mid, reason, "", prev, ch, TENANT))
    db.commit()
    return result({"status": "retracted", "memory_id": int(mid), "affected": closed,
                   "count": len(closed), "decision_chain_hash": ch[:16],
                   "message": "%d derived memory(ies) left the live view; the source itself is "
                              "still present and now marked retracted." % len(closed)})

def tool_merge_propose(a):
    source = (a.get("source_branch", "") or "").strip()
    ids = a.get("memory_ids") or []
    reason = (a.get("reason", "") or "").strip()
    if not source or not ids:
        return error("source_branch and memory_ids are required")
    if isinstance(ids, str):
        try:
            ids = json.loads(ids)
        except Exception:
            return error("memory_ids must be a JSON array of integers")
    ids = [int(x) for x in ids]
    who, sig_err, auth = _effective_actor(
        a, "merge_propose", source, "requested_by", a.get("requested_by", ""))
    if sig_err:
        return sig_err
    # detect conflicts among the named memories (same target, different values)
    conflicts = []
    rows = db.execute(
        "SELECT id,target,value_hash,content FROM memories WHERE tenant=? AND deleted_at IS NULL "
        "AND erased_at IS NULL", (TENANT,)).fetchall()
    by_id = {r["id"]: r for r in rows}
    grouped = {}
    for mid in ids:
        r = by_id.get(mid)
        if r:
            grouped.setdefault(r["target"], []).append(r)
    for target, group in grouped.items():
        vals = {(g["value_hash"] or value_hash(g["content"])) for g in group}
        if len(vals) > 1:
            for i in range(len(group)):
                for j in range(i + 1, len(group)):
                    if (group[i]["value_hash"] or value_hash(group[i]["content"])) != \
                            (group[j]["value_hash"] or value_hash(group[j]["content"])):
                        conflicts.append((target, group[i]["id"], group[j]["id"],
                                          "same_target_diff_value"))
    prev, chain = chain_next("branch_merges", {
        "tenant": TENANT, "source_branch": source,
        "target_branch": (a.get("target_branch") or "main"),
        "memory_ids": json.dumps(ids), "status": "pending", "reason": reason,
        "requested_by": who, "approved_by": "", "decision": "",
        "created_at": now(), "resolved_at": "",
    })
    cur = db.execute(
        "INSERT INTO branch_merges(tenant,source_branch,target_branch,memory_ids,status,reason,"
        "requested_by,created_at,prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (TENANT, source, a.get("target_branch") or "main", json.dumps(ids), "pending",
         reason, who, now(), prev, chain))
    db.commit()
    mid = cur.lastrowid
    for target, left, right, kind in conflicts:
        p2, c2 = chain_next("merge_conflicts", {
            "tenant": TENANT, "target": target, "left_id": left, "right_id": right,
            "kind": kind, "status": "open", "resolution": "", "resolved_by": "",
            "resolved_at": "",
        })
        db.execute(
            "INSERT INTO merge_conflicts(tenant,target,left_id,right_id,kind,status,prev_hash,chain_hash) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (TENANT, target, left, right, kind, "open", p2, c2))
    db.commit()
    return result({"merge_id": mid, "status": "pending", "source_branch": source,
                   "conflicts": [{"target": t, "left_id": l, "right_id": r, "kind": k}
                                 for t, l, r, k in conflicts],
                   "message": "Merge proposed. Conflicts are recorded, never silently resolved."
                              if conflicts else "Merge proposed with no conflicting values."})

def tool_merge_approve(a):
    mid = a.get("merge_id")
    if mid is None:
        return error("merge_id is required")
    row = db.execute("SELECT * FROM branch_merges WHERE id=? AND tenant=?",
                     (int(mid), TENANT)).fetchone()
    if not row:
        return error("merge %s does not exist" % mid)
    if row["status"] != "pending":
        return error("merge %s is not pending (status=%s)" % (mid, row["status"]))
    decision = (a.get("decision", "") or "keep_both").strip().lower()
    if decision not in ("duplicate", "reconfirm", "keep_both", "tombstone"):
        return error("decision must be one of: duplicate|reconfirm|keep_both|tombstone")
    approver, sig_err, ap_auth = _effective_actor(
        a, "merge_approve", row["source_branch"], "approved_by", a.get("approved_by", ""))
    if sig_err:
        return sig_err
    _, ip = _identity_config()
    if (POLICY or {}).get("agents") and not ap_auth:
        return error("E_SELF_APPROVAL: unverified approver cannot approve a merge")
    if approver == row["requested_by"]:
        return error("E_SELF_APPROVAL: merge approver must differ from requester")
    # signature over the decision, chained with the merge row
    sig_hex = ""
    if isinstance(a.get("agent_sig"), dict):
        sig_hex = (a["agent_sig"].get("sig") or "")[:32]
    prev, chain = chain_next("branch_merges", {
        "tenant": TENANT, "source_branch": row["source_branch"],
        "target_branch": row["target_branch"], "memory_ids": row["memory_ids"],
        "status": "approved", "reason": row["reason"],
        "requested_by": row["requested_by"], "approved_by": approver,
        "decision": decision, "created_at": row["created_at"], "resolved_at": now(),
    })
    db.execute("UPDATE branch_merges SET status='approved', approved_by=?, approval_sig=?, "
               "decision=?, resolved_at=?, prev_hash=?, chain_hash=? WHERE id=? AND tenant=?",
               (approver, sig_hex, decision, now(), prev, chain, int(mid), TENANT))
    record_change("arbitrate", "merge:%d" % int(mid), approver, None,
                  {"merge_id": int(mid), "decision": decision,
                   "source_branch": row["source_branch"]}, row["source_branch"])
    db.commit()
    effective, approved, unverified = _effective_merged_branches()
    return result({"merge_id": int(mid), "status": "approved", "decision": decision,
                   "merged_branches": sorted(approved),
                   "applied_memory_ids": json.loads(row["memory_ids"]),
                   "approval_sig": sig_hex,
                   "message": "Merge approved. Memory rows were not modified."})

def tool_merge_status(a):
    mid = a.get("merge_id")
    if mid is None:
        return error("merge_id is required")
    row = db.execute("SELECT * FROM branch_merges WHERE id=? AND tenant=?",
                     (int(mid), TENANT)).fetchone()
    if not row:
        return error("merge %s does not exist" % mid)
    return result(dict(row))

def tool_conflict_scan(a):
    """v0.35 P4-C: register currently-ambiguous targets so they can be decided.

    In v0.33 a conflict row is only created by a merge proposal, so a store that
    never merged can hold same-target rows with different values while nothing
    is listed to decide. Scanning finds them and registers them; it never
    resolves anything and never touches a memory row.
    """
    target = (a.get("target", "") or "").strip()
    sql = ("SELECT id,target,value_hash,content FROM memories WHERE tenant=? "
           "AND deleted_at IS NULL AND erased_at IS NULL AND valid_to IS NULL "
           "AND challenged_at IS NULL AND quarantined_at IS NULL")
    params = [TENANT]
    if target:
        sql += " AND target=?"
        params.append(target)
    rows = db.execute(sql + " ORDER BY target, id", params).fetchall()
    groups = {}
    for r in rows:
        groups.setdefault(r["target"], []).append(r)
    ambiguous = registered = already = 0
    pairs = []
    for tgt, grp in groups.items():
        if len(grp) < 2:
            continue
        hashes = {(r["value_hash"] or value_hash(r["content"])) for r in grp}
        if len(hashes) < 2:
            continue
        ambiguous += 1
        for i in range(len(grp) - 1):
            left, right = int(grp[i]["id"]), int(grp[i + 1]["id"])
            pairs.append({"target": tgt, "left_id": left, "right_id": right})
            exists = db.execute(
                "SELECT 1 FROM merge_conflicts WHERE tenant=? AND left_id=? AND right_id=? "
                "AND status IN ('open','deferred') LIMIT 1",
                (TENANT, left, right)).fetchone()
            if exists:
                already += 1
                continue
            prev, chain = chain_next("merge_conflicts", {
                "tenant": TENANT, "target": tgt, "left_id": left, "right_id": right,
                "kind": "ambiguous_branch", "status": "open", "resolution": "",
                "resolved_by": "", "resolved_at": "",
            })
            db.execute(
                "INSERT INTO merge_conflicts(tenant,target,left_id,right_id,kind,status,prev_hash,chain_hash) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (TENANT, tgt, left, right, "ambiguous_branch", "open", prev, chain))
            registered += 1
    db.commit()
    return result({"scanned_rows": len(rows), "ambiguous_targets": ambiguous,
                   "registered": registered, "already_open": already,
                   "pairs": pairs[:20],
                   "note": "Registration only: nothing was resolved and no memory row changed. "
                           "Decide with conflict_resolve keep_left|keep_right|keep_both|drop_both|defer."})

def tool_conflict_list(a):
    status = (a.get("status", "") or "open").strip()
    target = (a.get("target", "") or "").strip()
    sql = "SELECT * FROM merge_conflicts WHERE tenant=?"
    params = [TENANT]
    if status and status != "all":
        sql += " AND status=?"
        params.append(status)
    if target:
        sql += " AND target=?"
        params.append(target)
    sql += " ORDER BY id"
    rows = db.execute(sql, params).fetchall()
    return result({"conflicts": [dict(r) for r in rows], "count": len(rows)})

def tool_conflict_resolve(a):
    cid = a.get("conflict_id")
    resolution = (a.get("resolution", "") or "").strip()
    if cid is None or not resolution:
        return error("conflict_id and resolution are required")
    # v0.35 P4-C: a resolution that names a decision also closes the losing row,
    # so deciding a conflict actually removes the ambiguity instead of only
    # labelling it. Free text keeps the v0.33 meaning: status only, rows intact.
    decision = resolution.lower()
    if decision not in CONFLICT_DECISIONS:
        decision = ""
    row = db.execute("SELECT * FROM merge_conflicts WHERE id=? AND tenant=?",
                     (int(cid), TENANT)).fetchone()
    if not row:
        return error("conflict %s does not exist" % cid)
    if row["status"] not in ("open", "deferred"):
        return error("conflict %s is already %s" % (cid, row["status"]))
    who, sig_err, auth = _effective_actor(
        a, "conflict_resolve", row["target"], "resolved_by", a.get("resolved_by", ""))
    if sig_err:
        return sig_err
    if (POLICY or {}).get("agents") and not auth:
        return error("E_RESOLUTION_UNVERIFIED: resolution needs a verified agent kid")
    new_status = "deferred" if decision == "defer" else "resolved"
    at = now()
    prev, chain = chain_next("merge_conflicts", {
        "tenant": TENANT, "target": row["target"],
        "left_id": row["left_id"], "right_id": row["right_id"],
        "kind": row["kind"], "status": new_status, "resolution": resolution,
        "resolved_by": who, "resolved_at": at,
    })
    db.execute("UPDATE merge_conflicts SET status=?, resolution=?, resolved_by=?, "
               "resolved_at=?, prev_hash=?, chain_hash=? WHERE id=? AND tenant=?",
               (new_status, resolution, who, at, prev, chain, int(cid), TENANT))
    closed = []
    winner = {"keep_left": row["left_id"], "keep_right": row["right_id"]}.get(decision)
    if decision in ("keep_left", "keep_right", "drop_both"):
        losers = ([row["right_id"]] if decision == "keep_left" else
                  [row["left_id"]] if decision == "keep_right" else
                  [row["left_id"], row["right_id"]])
        for lid in losers:
            cur = db.execute(
                "UPDATE memories SET valid_to=?, superseded_by=? WHERE id=? AND tenant=? "
                "AND deleted_at IS NULL AND valid_to IS NULL",
                (at, (int(winner) if winner is not None else None), int(lid), TENANT))
            if cur.rowcount:
                closed.append(int(lid))
        if closed:
            record_change("conflict_resolve", "conflict:%d" % int(cid), who, None,
                          {"conflict_id": int(cid), "decision": decision,
                           "closed": closed,
                           "kept": (int(winner) if winner is not None else None)},
                          row["target"])
    db.commit()
    note = ("Decision applied: the losing row(s) were closed with valid_to and "
            "superseded_by - history is kept, the current view is unambiguous."
            if closed else
            "Only the conflict status changed; both memory rows remain.")
    return result({"conflict_id": int(cid), "status": new_status, "decision": decision or None,
                   "resolution": resolution, "resolved_by": who, "closed_ids": closed,
                   "note": note})

def tool_arbitrate(a):
    """v0.11 P0: when two live memories disagree, say who wins and why - or refuse."""
    rule = (a.get("arbitration", "") or a.get("rule", "") or "latest_wins").strip().lower()
    if rule not in ARBITRATION_RULES:
        return error("arbitration must be one of: " + ", ".join(ARBITRATION_RULES))
    target = a.get("target", "")
    if not target and a.get("memory_id"):
        row = db.execute("SELECT target FROM memories WHERE id=? AND tenant=?",
                         (int(a["memory_id"]), TENANT)).fetchone()
        target = row["target"] if row else ""
    if not target:
        return error("target or memory_id is required")
    rows = db.execute(
        "SELECT id,ts,content,value_hash,evidence_verified,claim_type,provenance,"
        "reconfirmed_count,sensitivity FROM memories WHERE tenant=? AND target=? "
        "AND deleted_at IS NULL AND erased_at IS NULL AND valid_to IS NULL "
        "AND challenged_at IS NULL ORDER BY id", (TENANT, target)).fetchall()
    groups = {}
    for r in rows:
        groups.setdefault(r["value_hash"] or value_hash(r["content"]), []).append(r)
    candidates = [{"id": r["id"], "value_hash": (r["value_hash"] or "")[:12],
                   "evidence_verified": bool(r["evidence_verified"]),
                   "claim_type": r["claim_type"], "provenance": r["provenance"],
                   "reconfirmed": r["reconfirmed_count"]} for r in rows]
    def authority(r):
        return (2 * int(r["evidence_verified"]) + (1 if r["claim_type"] == "user_fact" else 0)
                + min(int(r["reconfirmed_count"] or 0), 3))
    if len(groups) <= 1:
        return result({"target": target, "status": "NO_CONFLICT", "candidates": candidates,
                       "message": "All live memories on this target assert the same value."})
    winner, why = None, ""
    if rule == "unanimous":
        why = "unanimity required but the live rows assert %d different values" % len(groups)
    elif rule == "latest_wins":
        top = sorted(rows, key=lambda r: (str(r["ts"]), r["id"]))[-1]
        winner, why = top["id"], "most recent assertion"
    elif rule == "highest_authority":
        scored = sorted(rows, key=lambda r: (authority(r), r["id"]), reverse=True)
        if authority(scored[0]) > authority(scored[1]):
            winner, why = scored[0]["id"], "highest authority score %d" % authority(scored[0])
        else:
            why = "top two candidates tie on authority score %d" % authority(scored[0])
    else:  # weighted
        totals = {}
        for r in rows:
            totals[r["value_hash"] or value_hash(r["content"])] = (
                totals.get(r["value_hash"] or value_hash(r["content"]), 0) + 1 + authority(r))
        ranked = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)
        if ranked[0][1] > ranked[1][1]:
            key = ranked[0][0]
            winner = groups[key][0]["id"]
            why = "weighted support %d vs %d" % (ranked[0][1], ranked[1][1])
        else:
            why = "weighted support ties at %d" % ranked[0][1]
    if winner is None:
        return result({"target": target, "status": "AMBIGUOUS", "rule": rule,
                       "candidates": candidates, "reason": why,
                       "message": "Rule cannot decide; the conflict stays visible rather than "
                                  "being resolved by guesswork."})
    return result({"target": target, "status": "RESOLVED", "rule": rule,
                   "winner_id": winner, "reason": why, "candidates": candidates,
                   "message": "Winner chosen by the named rule; nothing was rewritten."})

def tool_claim_event(a, action):
    """v0.11 P0: challenge / corroborate / reinstate, each with a stated reason."""
    mid = a.get("memory_id")
    reason = a.get("reason", "")
    actor = a.get("approved_by", "") or a.get("actor", "") or "agent"
    if not mid:
        return error("memory_id is required")
    if not reason:
        return error("reason is required for %s" % action)
    row = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (int(mid), TENANT)).fetchone()
    if not row:
        return error("memory %s does not exist in tenant %s" % (mid, TENANT))
    ts = now()
    if action == "challenge":
        if row["challenged_at"] and not (row["reinstated_at"]
                                         and str(row["reinstated_at"]) >= str(row["challenged_at"])):
            return result({"memory_id": int(mid), "status": "already_challenged",
                           "challenged_at": row["challenged_at"],
                           "message": "This memory is already under an open challenge."})
        db.execute("UPDATE memories SET challenged_at=? WHERE id=? AND tenant=?", (ts, int(mid), TENANT))
        note = "memory moved to DISPUTED and withheld from default recall"
    elif action == "reinstate":
        if not row["challenged_at"]:
            return error("memory %s has no open challenge to reinstate" % mid)
        db.execute("UPDATE memories SET challenged_at=NULL, reinstated_at=? WHERE id=? AND tenant=?",
                   (ts, int(mid), TENANT))
        note = "challenge closed; the memory can re-enter recall if its state allows"
    else:
        db.execute("UPDATE memories SET reconfirmed_count=reconfirmed_count+1, mentions=mentions+1, "
                   "last_accessed=? WHERE id=? AND tenant=?", (ts, int(mid), TENANT))
        note = "corroboration recorded; independent agreement raises the weight, not the truth"
    event_id, ch = _record_claim_event(int(mid), action, actor, reason, 1 if action != "reinstate" else 0, ts)
    db.commit()
    fresh = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (int(mid), TENANT)).fetchone()
    state = recall_state(fresh, disputed_targets(TENANT))
    return result({"memory_id": int(mid), "action": action, "event_id": event_id,
                   "chain_hash": ch[:16], "state": state,
                   "challenged_at": fresh["challenged_at"],
                   "reinstated_at": fresh["reinstated_at"],
                   "reconfirmed_count": fresh["reconfirmed_count"],
                   "message": note})

def tool_why(a):
    """v0.11 P1: one call answers 'why does the agent believe this'."""
    mid = a.get("memory_id")
    if not mid:
        return error("memory_id is required")
    mid = int(mid)
    mem = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
    if not mem:
        return error("memory %s does not exist in tenant %s" % (mid, TENANT))
    prop = db.execute("SELECT * FROM proposals WHERE id=? AND tenant=?",
                      (mem["proposal_id"], TENANT)).fetchone()
    events = rows_to_dicts(db.execute(
        "SELECT id,ts,action,actor,reason,chain_hash FROM claim_events WHERE tenant=? AND memory_id=? "
        "ORDER BY id", (TENANT, mid)).fetchall())
    injections = []
    for inj in db.execute("SELECT id,ts,session,memory_ids FROM injections ORDER BY id DESC LIMIT 300"):
        try:
            if mid in json.loads(inj["memory_ids"]):
                injections.append({"injection_id": inj["id"], "ts": inj["ts"], "session": inj["session"]})
        except Exception:
            continue
        if len(injections) >= 5:
            break
    corrections = rows_to_dicts(db.execute(
        "SELECT id,ts,valid_from,valid_to,superseded_by FROM memories WHERE tenant=? AND id=?",
        (TENANT, mid)).fetchall())
    superseded_by = mem["superseded_by"]
    source_retracted = bool(mem["valid_to"]) and any(e["action"] == "retracted" for e in events)
    chain = [
        {"stage": "proposed", "proposal_id": mem["proposal_id"],
         "ts": prop["ts"] if prop else None,
         "proposed_by": (prop["proposed_by"] if prop else None),
         "source": mem["source"]},
        {"stage": "approved", "approved_by": (prop["approved_by"] if prop else None),
         "decision_note": (prop["decision_note"] if prop else None)},
        {"stage": "stored", "memory_id": mid, "ts": mem["ts"],
         "sensitivity": mem["sensitivity"], "provenance": mem["provenance"],
         "extractor": mem["extractor"], "claim_type": mem["claim_type"],
         "taint": taint_of(mem), "evidence_verified": bool(mem["evidence_verified"])},
        {"stage": "current_state", "valid_to": mem["valid_to"],
         "state": recall_state(mem, disputed_targets(TENANT)),
         "challenged_at": mem["challenged_at"], "reinstated_at": mem["reinstated_at"]},
    ]
    return result({"memory_id": mid, "target": mem["target"], "chain": chain,
                   "claim_events": events, "recall_history": injections,
                   "superseded_by": superseded_by, "retracted": source_retracted,
                   "message": "Why-chain assembled from proposal, approval, lifecycle events and recalls."})

def tool_drift_check(a):
    """v0.11 P1: has an agent's write profile shifted against its own baseline?"""
    days = max(1, min(int(a.get("window_days", 7) or 7), 365))
    agent = (a.get("agent", "") or "").strip()
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    rows = db.execute(
        "SELECT ts,target,sensitivity,provenance,COALESCE(NULLIF(proposed_by,''),'agent') AS who "
        "FROM proposals WHERE tenant=?", (TENANT,)).fetchall()
    if agent:
        rows = [r for r in rows if r["who"] == agent]
    recent = [r for r in rows if str(r["ts"]) >= since]
    base = [r for r in rows if str(r["ts"]) < since]
    def mix(items, key):
        out = {}
        for r in items:
            k = key(r)
            out[k] = out.get(k, 0) + 1
        return {k: v / len(items) for k, v in out.items()} if items else {}
    def l1(a1, a2):
        keys = set(a1) | set(a2)
        return round(sum(abs(a1.get(k, 0.0) - a2.get(k, 0.0)) for k in keys), 3)
    dims = {}
    for name, key in (("namespace", lambda r: namespace_of(r["target"])),
                      ("sensitivity", lambda r: r["sensitivity"] or "internal"),
                      ("provenance", lambda r: r["provenance"] or "asserted")):
        d = l1(mix(recent, key), mix(base, key))
        dims[name] = {"distance": d,
                      "recent": {k: round(v, 2) for k, v in mix(recent, key).items()},
                      "baseline": {k: round(v, 2) for k, v in mix(base, key).items()}}
    worst = max(dims.items(), key=lambda kv: kv[1]["distance"])
    verdict = "DRIFT" if (worst[1]["distance"] >= 0.4 and len(recent) >= 3) else "STABLE"
    if not base:
        verdict = "INSUFFICIENT_BASELINE"
    return result({"agent": agent or "all", "window_days": days,
                   "recent_count": len(recent), "baseline_count": len(base),
                   "dimensions": dims, "max_dimension": worst[0],
                   "verdict": verdict,
                   "message": "Drift compares an agent against its own history; it flags a shift "
                              "in what is written, not whether the writing is correct."})

def tool_endorse(a):
    """v0.11 P2: independent endorsement for proposals that declare a quorum."""
    pid = a.get("proposal_id")
    prop_row = db.execute("SELECT target FROM proposals WHERE id=? AND tenant=?",
                          (int(pid), TENANT)).fetchone() if pid else None
    who, sig_err, end_auth = _effective_actor(
        a, "endorse", (prop_row["target"] if prop_row else ""),
        "agent", (a.get("agent", "") or a.get("approved_by", "") or "").strip())
    if sig_err:
        return sig_err
    vote = (a.get("vote", "") or "approve").strip().lower()
    if not pid or not who:
        return error("proposal_id and agent are required")
    _, ip = _identity_config()
    if ip.get("require_verified_for_quorum") and (POLICY or {}).get("agents") and not end_auth:
        return error("E_QUORUM_UNVERIFIED: endorsement needs a verified agent kid")
    if vote not in ("approve", "reject"):
        return error("vote must be approve or reject")
    prop = db.execute("SELECT * FROM proposals WHERE id=? AND tenant=?", (int(pid), TENANT)).fetchone()
    if not prop:
        return error("proposal %s does not exist" % pid)
    if prop["status"] != "pending":
        return error("proposal %s is not pending (status=%s)" % (pid, prop["status"]))
    if who == (prop["proposed_by"] or "agent"):
        return error("E_SELF_ENDORSEMENT: the proposer cannot endorse its own proposal")
    try:
        db.execute("INSERT INTO endorsements(ts,proposal_id,agent,vote,reason,tenant) VALUES(?,?,?,?,?,?)",
                   (now(), int(pid), who, vote, a.get("reason", ""), TENANT))
        db.commit()
    except sqlite3.IntegrityError:
        return result({"proposal_id": int(pid), "agent": who, "status": "already_endorsed",
                       "message": "This agent already voted on the proposal."})
    need = int(prop["quorum"] or 0)
    got = db.execute("SELECT COUNT(DISTINCT agent) FROM endorsements WHERE tenant=? AND proposal_id=? "
                     "AND vote='approve' AND agent<>?",
                     (TENANT, int(pid), prop["proposed_by"] or "agent")).fetchone()[0]
    return result({"proposal_id": int(pid), "agent": who, "vote": vote,
                   "endorsements": got, "required": need,
                   "quorum_met": got >= need if need else True,
                   "message": "Endorsement recorded; human approval is still the only way to commit."})

def tool_metrics(a):
    """v0.11 P2: Prometheus text so a dashboard can watch the gate without a UI."""
    disputed = disputed_targets(TENANT)
    state_counts = {}
    for row in db.execute("SELECT * FROM memories WHERE tenant=? AND deleted_at IS NULL "
                          "AND erased_at IS NULL", (TENANT,)):
        st = recall_state(row, disputed)
        state_counts[st] = state_counts.get(st, 0) + 1
    def one(sql, params=()):
        return db.execute(sql, params).fetchone()[0]
    lines = ["# HELP gate_memories_total Live memories in this tenant.",
             "# TYPE gate_memories_total gauge"]
    lines.append("gate_memories_total %d" % one(
        "SELECT COUNT(*) FROM memories WHERE tenant=? AND deleted_at IS NULL AND erased_at IS NULL",
        (TENANT,)))
    for st in RECALL_STATES:
        lines.append('gate_memories_state{state="%s"} %d' % (st, state_counts.get(st, 0)))
    lines += ["# TYPE gate_proposals_total gauge",
              "gate_proposals_total %d" % one("SELECT COUNT(*) FROM proposals WHERE tenant=?", (TENANT,)),
              'gate_proposals_pending %d' % one(
                  "SELECT COUNT(*) FROM proposals WHERE tenant=? AND status='pending'", (TENANT,)),
              "# TYPE gate_recalls_total counter",
              "gate_recalls_total %d" % one("SELECT COUNT(*) FROM injections"),
              "gate_decisions_total %d" % one("SELECT COUNT(*) FROM decisions WHERE tenant=?", (TENANT,)),
              "gate_erasures_total %d" % one("SELECT COUNT(*) FROM erasures WHERE tenant=?", (TENANT,)),
              "gate_claim_events_total %d" % one(
                  "SELECT COUNT(*) FROM claim_events WHERE tenant=?", (TENANT,)),
              "gate_endorsements_total %d" % one(
                  "SELECT COUNT(*) FROM endorsements WHERE tenant=?", (TENANT,)),
              "gate_timestamps_verified_total %d" % one(
                  "SELECT COUNT(*) FROM timestamps WHERE tenant=? AND verified=1", (TENANT,)),
              'gate_policy_info{sha256="%s",default="%s"} 1' % (POLICY_SHA256 or "none",
                                                                POLICY.get("default", "allow")),
              'gate_clock_basis{value="%s"} 1' % CLOCK_BASIS]
    body = "\n".join(lines) + "\n"
    return result({"content_type": "text/plain; version=0.0.4", "lines": len(lines), "text": body})

def _commit_head(size, root, name, digest, merkle_version=None):
    """Record the head as a checkpoint and append an external pin.

    Runs even when the publish file already existed: the file is the artifact,
    the checkpoint and the pin are the evidence that this head was committed
    before anyone could rewrite it.
    """
    prev = _prev_checkpoint()
    prev_size = int(prev["size"]) if prev else 0
    prev_root = (prev["root"] if prev else "") or ""
    if not prev or prev_size != size or prev_root != root:
        db.execute(
            "INSERT INTO checkpoints(ts,log_id,size,root,prev_size,prev_root,file_sha256,"
            "witness_path,tenant,merkle) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (now(), LOG_ID, size, root, prev_size, prev_root, digest, witness_pin_path(), TENANT,
             merkle_version or NEW_MERKLE))
        db.commit()
    pin = last_witness_pin()
    if int(pin.get("size", -1) or -1) == size and (pin.get("root") or "") == root:
        return "already_pinned"
    os.makedirs(WITNESS_DIR, exist_ok=True)
    try:
        if os.path.isfile(witness_pin_path()):
            os.chmod(witness_pin_path(), 0o644)  # reopen for append; the pin grows, never shrinks
    except Exception:
        pass
    rec = {"log_id": LOG_ID, "size": size, "root": root, "ts": now(),
           "prev_size": prev_size, "prev_root": prev_root,
           "merkle": merkle_version or NEW_MERKLE,
           "source_file": name, "file_sha256": digest,
           "pinned_by": "gate", "witness_mode": "local_append_only_pin",
           "note": "independent countersigning by a third party is what upgrades this to "
                   "witnessed; a local file only proves the gate did not rewrite silently"}
    with open(witness_pin_path(), "a", encoding="utf-8") as f:
        f.write(canonical(rec) + "\n")
    return "pinned"

def tool_transparency_publish(a):
    """v0.13 P0: publish the anchor view read-only, and pin it outside the tree.

    Naming is keyed by the anchor set, so a second publish of the same chain
    returns the existing file instead of rewriting history. Before writing, the
    chain is checked against the last pin held outside this directory: a shorter
    log is truncation, a changed prefix is a rewrite, neither can pass silently.
    """
    target = (a.get("path", "") or os.environ.get("MEMORY_GATE_PUBLIC_DIR", "")
              or os.path.join(DATA_DIR, "public"))
    os.makedirs(target, exist_ok=True)
    okc, n, reason = anchor_chain_ok()
    if not okc:
        return error("E_ANCHOR_CHAIN_INVALID: refusing to publish an unverifiable chain "
                     "(entry %d, reason=%s)" % (n, reason))
    body = _transparency_payload()
    anchors = body.get("anchors") or []
    leaves = [x["anchor_hash"] for x in anchors if x.get("anchor_hash")]
    root = body.get("anchor_merkle_root") or ""
    okpin, code, why = _pin_verdict(len(leaves), root, leaves)
    if not okpin:
        return error("%s: refusing to publish. %s" % (code, why))
    first = anchors[0]["seq"] if anchors else 0
    last = anchors[-1]["seq"] if anchors else 0
    tag = (root or "empty")[:8]
    name = "transparency-v2-%s-%s-%s.json" % (first, last, tag)
    path = os.path.join(target, name)
    if os.path.isfile(path):
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        pinned = _commit_head(len(leaves), root, name, digest, body.get("merkle"))
        return result({"status": "existing", "path": path, "anchor_count": body["anchor_count"],
                       "anchor_merkle_root": root, "witness_pin": witness_pin_path(),
                       "witness_state": code, "pin": pinned, "size": len(leaves),
                       "checkpoint": body.get("checkpoint"),
                       "verdict": "consistent-unwitnessed",
                       "message": "This anchor set is already published; the head was "
                                  "committed and pinned, nothing was rewritten."})
    with open(path, "w", encoding="utf-8") as f:
        json.dump(body, f, ensure_ascii=True, indent=2)
    os.chmod(path, 0o444)
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    latest = os.path.join(target, "latest.txt")
    try:
        if os.path.isfile(latest):
            os.chmod(latest, 0o644)
    except Exception:
        pass
    with open(latest, "w", encoding="utf-8") as f:
        f.write(name + "\n" + digest + "\n" + body.get("root_hash", "") + "\n")
    os.chmod(latest, 0o444)
    pinned = _commit_head(len(leaves), root, name, digest, body.get("merkle"))
    return result({"status": "published", "path": path, "latest": latest,
                   "file_sha256": digest, "root_hash": body["root_hash"],
                   "anchor_count": body["anchor_count"], "size": len(leaves),
                   "checkpoint": body.get("checkpoint"), "consistency": body.get("consistency"),
                   "witness_pin": witness_pin_path(), "witness_state": code, "pin": pinned,
                   "read_only": True,
                   "verdict": "consistent-unwitnessed",
                   "message": "Published read-only with a checkpoint. A counterparty needs this "
                              "file plus the pin file to run verify_offline.py transparency."})

def tool_checkpoint_list(a):
    """v0.13 P0: what the log has committed to over time."""
    rows = db.execute("SELECT * FROM checkpoints WHERE tenant=? ORDER BY id", (TENANT,)).fetchall()
    pin = last_witness_pin()
    return result({"log_id": LOG_ID, "count": len(rows),
                   "checkpoints": [{"id": r["id"], "ts": r["ts"], "size": r["size"],
                                    "root": r["root"], "prev_size": r["prev_size"],
                                    "prev_root": r["prev_root"], "file_sha256": r["file_sha256"]}
                                   for r in rows],
                   "witness_pin": {"path": witness_pin_path(),
                                   "size": pin.get("size"), "root": pin.get("root"),
                                   "mode": pin.get("witness_mode"),
                                   "countersigned_by": pin.get("countersigned_by")},
                   "message": "size+root pairs are what a counterparty compares; a shrinking "
                              "size or a changed root at the same size is an attack."})

def tool_dossier(a):
    """v0.13 P2: one file a stranger can verify without our code or our secret.

    It carries the checkpoint, the inclusion proof for the latest anchor, the
    custody statement, and an explicit list of what it does NOT prove. The point
    is that a counterparty reaches the same verdict we do, not that they trust
    our verdict.
    """
    okc, n, reason = anchor_chain_ok()
    if not okc:
        return error("E_ANCHOR_CHAIN_INVALID: refusing to export a dossier over a broken chain "
                     "(entry %d, reason=%s)" % (n, reason))
    body = _transparency_payload()
    anchors = body.get("anchors") or []
    leaves = [x["anchor_hash"] for x in anchors if x.get("anchor_hash")]
    idx = len(leaves) - 1
    inclusion = {"index": idx, "leaf": leaves[idx] if idx >= 0 else "",
                 "proof": merkle_proof(leaves, idx, body.get("merkle")) if idx >= 0 else [],
                 "tree_size": len(leaves),
                 "merkle": body.get("merkle") or NEW_MERKLE,
                 "root": body.get("anchor_merkle_root") or ""}
    pin = last_witness_pin()
    countersigned = bool(pin.get("countersigned_by"))
    doc = {"format": "ai-memory-gate/dossier/v1", "generated_at": now(),
           "tenant": TENANT, "log_id": LOG_ID,
           "public_key": SIGN_PUB.hex(), "key_id": public_key_digest(),
           "custody": {"signing_key": "self_held (local key file)",
                       "vault_key_location": vault_key_location(),
                       "operator_holds_decryption_key": False,
                       "note": "custody disclosure: a signature proves only what the holder of "
                               "this key could have signed"},
           "checkpoint": body.get("checkpoint"),
           "consistency": body.get("consistency"),
           "anchor_merkle_root": body.get("anchor_merkle_root") or "",
           "inclusion": inclusion,
           "anchors": anchors,
            "receipts": {
                "decisions": db.execute("SELECT COUNT(*) FROM decisions WHERE tenant=?",
                                        (TENANT,)).fetchone()[0],
                "erasures": db.execute("SELECT COUNT(*) FROM erasures WHERE tenant=?",
                                       (TENANT,)).fetchone()[0],
                "claim_events": db.execute("SELECT COUNT(*) FROM claim_events WHERE tenant=?",
                                           (TENANT,)).fetchone()[0],
                "approvals": db.execute("SELECT COUNT(*) FROM approvals WHERE tenant=?",
                                        (TENANT,)).fetchone()[0]},
            # v0.18 P0: the signed attribution travels with the dossier, so a
            # counterparty can check who approved what without our database.
            "approval_certificates": [
                {"payload": approval_payload(
                    r["proposal_id"], r["memory_id"], r["op_hash"], r["state_digest"],
                    r["approved_by"], r["ts"], r["retroactive"], r["key_id"],
                    proposed_by=(r["proposed_by"] if "proposed_by" in r.keys() else None),
                    principal=(r["principal"] if "principal" in r.keys() else None),
                    alg=(r["alg"] if "alg" in r.keys() else None),
                    signer_kid=(r["signer_kid"] if "signer_kid" in r.keys() else None),
                    canon=(r["canon"] if "canon" in r.keys() else None),
                    payload_version=(r["payload_version"] if "payload_version" in r.keys() else 1)),
                 "signature": r["signature"]}
                for r in db.execute("SELECT * FROM approvals WHERE tenant=? ORDER BY id LIMIT 1000",
                                    (TENANT,))],
           "witness_pin": {"path": witness_pin_path(), "mode": pin.get("witness_mode"),
                           "size": pin.get("size"), "root": pin.get("root"),
                           "countersigned_by": pin.get("countersigned_by")},
           "verdict_hint": "witnessed" if countersigned else "consistent-unwitnessed",
            "proves": ["the anchor set is internally consistent and signed by the stated key",
                       "each anchor links to its predecessor",
                       "this anchor set extends the previous checkpoint's prefix",
                       "each approval attribution carries a signature the stated key verifies"],
            "does_not_prove": ["that events were not suppressed before reaching the log",
                               "that the content behind an anchor hash was true when written",
                               "that the signing key belongs to any particular party",
                               "that a local pin was not rewritten together with the log",
                               "that a retroactive approval signature was made at the time of "
                               "the write - it records when the attribution was signed"],
           "boundary": "Anchor metadata only. No memory content, no user identifiers."}
    doc = signed_body(doc)
    doc["dossier_sha256"] = hashlib.sha256(canonical(doc, doc["canon"]).encode("utf-8")).hexdigest()
    doc["signature"] = sign_payload(doc)
    path = a.get("path") or os.path.join(DATA_DIR, "public", "dossier.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=True, indent=2)
    return result({"path": path, "anchor_count": len(anchors), "size": len(leaves),
                   "checkpoint": doc["checkpoint"], "verdict_hint": doc["verdict_hint"],
                   "dossier_sha256": doc["dossier_sha256"],
                   "verify": "python verify_offline.py dossier %s [pin_file]" % path,
                   "message": "Hand this file to the counterparty; they reach the verdict "
                              "themselves with a zero-dependency verifier."})

def tool_vault_status(a):
    """v0.12 P0: is the store encrypted, with which key, and what can be opened."""
    enc_rows = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND enc=1",
                          (TENANT,)).fetchone()[0]
    plain_rows = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND enc=0 "
                            "AND deleted_at IS NULL AND erased_at IS NULL", (TENANT,)).fetchone()[0]
    blind = db.execute("SELECT COUNT(*) FROM blind_tokens WHERE tenant=?", (TENANT,)).fetchone()[0]
    openable, unopenable = 0, []
    for row in db.execute("SELECT id,content,enc,shredded_at FROM memories WHERE tenant=? AND enc=1",
                          (TENANT,)):
        if row["shredded_at"]:
            continue  # intentionally destroyed; counted under shredded_rows, not a failure
        if mem_plain(row) is None:
            unopenable.append(row["id"])
        else:
            openable += 1
    # v0.31: "enabled: false" with every adjacent field null told a newcomer
    # nothing. Off is a normal state, not a fault, so it says so and says how
    # to leave it.
    _von = vault_enabled()
    return result({"enabled": _von,
                   "state": "on" if _von else "off",
                   "off_because": None if _von else "MEMORY_GATE_VAULT_KEY is not set",
                   "turn_on": None if _von else ("set MEMORY_GATE_VAULT_KEY to 32 random bytes "
                                                 "(base64) before first write; existing plaintext "
                                                 "rows are not re-encrypted by setting it"),
                   "algorithm": VAULT_ALGO,
                   "key_location": vault_key_location(),
                   "key_id": vault_key_id() or None,
                   "stored_key_id": vault_stored_key_id() or None,
                   "key_matches": vault_key_matches(),
                   "encrypted_rows": enc_rows, "encrypted_openable": openable,
                   "undecryptable": unopenable, "plaintext_rows": plain_rows,
                   "plaintext_proposals": db.execute(
                       "SELECT COUNT(*) FROM proposals WHERE tenant=? AND enc=0",
                       (TENANT,)).fetchone()[0],
                   "blind_tokens": blind,
                   "blind_index_only": True,
                   "key_hierarchy": "per-record DEK wrapped by the master key",
                   "crypto_shredding": True,
                   "shredded_rows": db.execute(
                       "SELECT COUNT(*) FROM memories WHERE tenant=? AND shredded_at IS NOT NULL",
                       (TENANT,)).fetchone()[0],
                   "covers": ["memories.content", "markdown mirror", "proposal payload",
                              "injection query"],
                   "does_not_cover": ["value_hash equality", "target/source/claimant fields",
                                      "audit chain and decision text",
                                      "the vault key file itself",
                                      "backups taken before a shred",
                                      # v0.32: the one operational consequence people
                                      # discover by failing a search, not by reading a
                                      # boundary. Say it where they look for it.
                                      "two-character Chinese words: the blind index holds "
                                      "exact tokens of 3+ characters only, so "
                                      "recall of words like 深色 is not possible while "
                                      "the vault is on - queries must be 3+ characters"],
                   "message": "Field-level encryption over content; FTS matching is replaced "
                              "by exact-token blind index while enabled."})

def tool_gram_index(a):
    """Backfill the 2-gram index for rows written before it existed.

    Same shape as vault_index on purpose: a migration that cannot be previewed is
    a migration nobody runs. Sealed rows are skipped, not indexed - grams are
    made of plaintext, and indexing plaintext behind a seal is the seal failing.
    """
    dry = bool(a.get("dry_run", False))
    cap = int(a.get("limit", 0) or 0)
    sql = ("SELECT id,target,content,enc FROM memories WHERE tenant=? "
           "AND deleted_at IS NULL AND erased_at IS NULL AND enc=0 "
           "AND id NOT IN (SELECT memory_id FROM memory_grams WHERE tenant=?)")
    params = [TENANT, TENANT]
    if cap > 0:
        sql += " LIMIT ?"
        params.append(cap)
    pending = db.execute(sql, params).fetchall()
    sealed_skipped = db.execute(
        "SELECT COUNT(*) FROM memories WHERE tenant=? AND enc=1 AND deleted_at IS NULL "
        "AND erased_at IS NULL", (TENANT,)).fetchone()[0]
    done, grams_written = [], 0
    for row in pending:
        done.append(row["id"])
        if dry:
            continue
        grams_written += reindex_grams(row["id"], row["target"], row["content"] or "")
    if not dry:
        db.commit()
    return result({"status": "dry_run" if dry else "indexed",
                   "rows": len(done), "memory_ids": done[:50],
                   "grams_written": grams_written,
                   "sealed_rows_skipped": sealed_skipped,
                   "message": ("Preview only; nothing was written." if dry else
                               "Rows before this index existed can now be found by "
                               "two-character queries. Re-run until rows=0."),
                   "boundary": ("A row with no grams is never found by the bigram path; "
                                "it falls back to a scan, which is slower but not wrong. "
                                "Sealed rows are excluded by design.")})

def tool_vault_index(a):
    """Backfill blind tokens for rows written before the vault was enabled."""
    dry = bool(a.get("dry_run", False))
    pending = db.execute(
        "SELECT id,content,enc FROM memories WHERE tenant=? AND deleted_at IS NULL "
        "AND id NOT IN (SELECT memory_id FROM blind_tokens WHERE tenant=?)", (TENANT, TENANT)).fetchall()
    done = []
    for row in pending:
        plain = mem_plain(row)
        if plain is None:
            continue
        done.append(row["id"])
        if dry:
            continue
        for tok in blind_tokens(plain):
            db.execute("INSERT INTO blind_tokens(memory_id,tok,tenant) VALUES(?,?,?)",
                       (row["id"], tok, TENANT))
    if not dry:
        db.commit()
    return result({"status": "dry_run" if dry else "indexed", "rows": len(done),
                   "memory_ids": done[:50],
                   "message": "Blind tokens let vault-mode search reach rows written in "
                              "plaintext mode."})

def tool_vault_encrypt(a):
    """v0.12 P0: encrypt existing plaintext rows in place (irreversible).

    v0.13: proposal payloads are swept too. Encrypting memories while leaving
    the same text in the proposals table is not encryption, only a detour.
    """
    if not vault_enabled():
        return error("E_VAULT_OFF: set MEMORY_GATE_VAULT_KEY to a 32-byte key file first")
    mid = a.get("memory_id")
    dry = bool(a.get("dry_run", False))
    sql = "SELECT * FROM memories WHERE tenant=? AND enc=0"
    params = [TENANT]
    if mid:
        sql += " AND id=?"
        params.append(int(mid))
    rows = db.execute(sql, params).fetchall()
    props = db.execute("SELECT * FROM proposals WHERE tenant=? AND enc=0", (TENANT,)).fetchall()
    ids = [r["id"] for r in rows]
    pids = [p["id"] for p in props]
    if dry:
        return result({"status": "dry_run", "would_encrypt": ids, "count": len(ids),
                       "would_encrypt_proposals": pids, "proposal_count": len(pids),
                       "message": "Encryption rewrites content and the Markdown mirror; "
                                  "without the key these rows are unreadable."})
    for row in rows:
        plain = mem_plain(row)
        if plain is None:
            continue
        armored = vault_seal(plain)
        db.execute("UPDATE memories SET content=?, enc=1 WHERE id=? AND tenant=?",
                   (armored, row["id"], TENANT))
        db.execute("UPDATE memory_fts SET content='' WHERE rowid=?", (row["id"],))
        drop_grams(row["id"])
        db.execute("DELETE FROM blind_tokens WHERE memory_id=? AND tenant=?", (row["id"], TENANT))
        for tok in blind_tokens(plain):
            db.execute("INSERT INTO blind_tokens(memory_id,tok,tenant) VALUES(?,?,?)",
                       (row["id"], tok, TENANT))
        fresh = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?",
                           (row["id"], TENANT)).fetchone()
        try:
            db.execute("UPDATE memories SET md_path=? WHERE id=? AND tenant=?",
                       (write_markdown(fresh), row["id"], TENANT))
        except Exception:
            pass
    enc_props = 0
    for p in props:
        plain = prop_plain(p)
        if plain is None or plain.startswith(VAULT_PREFIX):
            continue
        db.execute("UPDATE proposals SET content=?, enc=1 WHERE id=? AND tenant=?",
                   (vault_seal(plain), p["id"], TENANT))
        enc_props += 1
    db.commit()
    return result({"status": "encrypted", "count": len(ids), "memory_ids": ids[:50],
                   "proposals_encrypted": enc_props,
                   "message": "Rows are now armored; search still works via the blind index."})

def tool_vault_shred(a):
    """v0.13 P0: cryptographic erasure - destroy the row's content key.

    Ciphertext stays on disk and stays undecryptable. This is what distinguishes
    it from memory.admin(forget), which is access-control erasure: the row is
    filtered out but the bytes remain readable to anyone holding the key.
    """
    reason = a.get("reason", "")
    if not reason:
        return error("reason is required: an erasure without a stated cause is unauditable")
    rows = _pick_shred_targets(a)
    if not rows:
        return error("provide memory_id or user_id")
    if not vault_enabled():
        return error("E_VAULT_OFF: crypto-shredding needs the vault; with no key in use, "
                     "use memory.admin(action=forget, mode=hard) instead")
    live = [r for r in rows if not r["shredded_at"] and int(r["enc"] or 0) == 1]
    plain = [r["id"] for r in rows if int(r["enc"] or 0) == 0]
    if plain:
        return error("E_NOT_ENCRYPTED: rows %s hold plaintext; encrypt them first with "
                     "memory.admin(action=vault_encrypt, memory_id=...) - there is no key to "
                     "destroy on a plaintext row" % plain)
    if not live:
        return result({"status": "already_shredded", "count": 0,
                       "message": "Every selected row already has its content key destroyed."})
    if a.get("dry_run"):
        return result({"status": "dry_run", "would_shred": [r["id"] for r in live],
                       "count": len(live),
                       "would_remove": {"blind_tokens": True, "value_hash": True,
                                        "ciphertext": "retained (unreadable)"},
                       "message": "Preview only; nothing was destroyed."})
    ts = now()
    shredded, tokens_removed = [], 0
    for r in live:
        rid = r["id"]
        armor = r["content"]
        # v0.12 rows share one master-derived key, so there is no per-row key to
        # destroy. Upgrade the row to a per-record DEK first, then shred it.
        if armor.startswith(VAULT_PREFIX_V1):
            try:
                armor = vault_seal(_vault_open_v1(armor))
            except Exception:
                return error("E_BAD_ARMOR: row %s is a v0.12 row that cannot be opened for "
                             "migration; check that the key is the original one" % rid)
        blob, ok = vault_shred_armor(armor)
        if not ok:
            return error("E_BAD_ARMOR: row %s is not in a shreable format" % rid)
        db.execute("UPDATE memories SET content=?, shredded_at=?, erased_at=?, value_hash=NULL "
                   "WHERE id=? AND tenant=?", (blob, ts, ts, rid, TENANT))
        db.execute("UPDATE memory_fts SET content='' WHERE rowid=?", (rid,))
        drop_grams(rid)
        removed = db.execute("DELETE FROM blind_tokens WHERE memory_id=? AND tenant=?",
                             (rid, TENANT)).rowcount
        tokens_removed += max(removed, 0)
        path = r["md_path"] or os.path.join(MD_DIR, safe_name(r["target"], rid))
        try:
            if os.path.isfile(path):
                os.remove(path)
        except Exception:
            pass
        proof = {"memory_id": rid, "key_destroyed": True, "ciphertext_retained": True,
                 "blind_tokens_removed": max(removed, 0), "value_hash_removed": True,
                 "armor_prefix": SHRED_PREFIX}
        # The chain verifier rebuilds the payload from the `proof` column, so that
        # column holds the digest of the receipt, not the receipt itself.
        proof_text = hashlib.sha256(canonical(proof).encode("utf-8")).hexdigest()
        prev, ch = chain_next("erasures", {
            "proof_sha256": proof_text, "memory_id": rid, "mode": "crypto",
            "ts": ts, "tenant": TENANT})
        db.execute(
            "INSERT INTO erasures(ts,memory_id,user_id,mode,layers,proof,verified,signature,"
            "boundary,recheck,proof_payload,prev_hash,chain_hash,tenant,value_hash,sensitivity) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, rid, r["user_id"], "crypto",
             json.dumps({"sqlite_key": True, "blind_index": True, "value_hash": True,
                         "fts": True, "markdown": True}, ensure_ascii=True),
             proof_text, 1, "", 
             "Ciphertext is retained; only the per-record content key was destroyed. Copies of "
             "this row in backups taken before the shred remain decryptable.",
             "", canonical(proof), prev, ch, TENANT, None,
             r["sensitivity"]))
        shredded.append(rid)
    db.commit()
    prev_rec = {"ts": ts, "session": "shred", "decision": "crypto-erasure:%s" % ",".join(map(str, shredded)),
                "reason": reason, "alternatives": "", "tenant": TENANT}
    prev, ch = chain_next("decisions", prev_rec)
    db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "shred", prev_rec["decision"], reason, "", prev, ch, TENANT))
    db.commit()
    return result({"status": "shredded", "count": len(shredded), "memory_ids": shredded,
                   "blind_tokens_removed": tokens_removed,
                   "semantics": "cryptographic erasure (key destroyed, ciphertext retained)",
                   "verification": "memory.admin(action=vault_try_decrypt, memory_id=...) must "
                                   "report decryptable=false",
                   "backup_risk": "Backups or snapshots taken before this call still carry the "
                                  "wrapped key and remain decryptable; destroy those copies too.",
                   "decision_chain_hash": ch[:16]})

def tool_vault_try_decrypt(a):
    """v0.13 P0: the acceptance test for an erasure - try to read it."""
    mid = a.get("memory_id")
    if not mid:
        return error("memory_id is required")
    row = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (int(mid), TENANT)).fetchone()
    if not row:
        return error("memory %s does not exist in tenant %s" % (mid, TENANT))
    if int(row["enc"] or 0) == 0:
        return result({"memory_id": int(mid), "decryptable": True, "reason": "stored in plaintext",
                       "armor": "none"})
    try:
        plain = vault_open(row["content"])
    except Exception as exc:
        return result({"memory_id": int(mid), "decryptable": False,
                       "reason": str(exc), "armor": (row["content"] or "")[:6],
                       "shredded_at": row["shredded_at"],
                       "message": "This row cannot be read with the current key. If "
                                  "shredded_at is set, that is the intended outcome."})
    return result({"memory_id": int(mid), "decryptable": True, "length": len(plain),
                   "armor": (row["content"] or "")[:6], "shredded_at": row["shredded_at"]})

def tool_merkle_receipt(a):
    """v0.9 P2: selective disclosure - prove one receipt without exposing others.

    Leaves are the per-row chain hashes of an audit table. The returned inclusion
    proof lets a third party check that this one row was in the issued set while
    learning nothing about the sibling rows beyond their hashes.
    """
    table = a.get("table", "decisions")
    if table not in ("decisions", "erasures"):
        return error("table must be 'decisions' or 'erasures'")
    rid = a.get("receipt_id")
    rows = db.execute(
        f"SELECT id, chain_hash FROM {table} WHERE tenant=? AND chain_hash IS NOT NULL AND chain_hash != '' "
        "ORDER BY id", (TENANT,)).fetchall()
    if not rows:
        return error(f"no chained receipts in {table}")
    leaves = [r["chain_hash"] for r in rows]
    ids = [r["id"] for r in rows]
    if rid is None:
        rid = ids[-1]
    try:
        rid = int(rid)
    except Exception:
        return error("receipt_id must be an integer")
    if rid not in ids:
        return error(f"receipt {rid} has no chain hash in table {table}")
    idx = ids.index(rid)
    version = NEW_MERKLE
    root = merkle_root(leaves, version)
    proof = merkle_proof(leaves, idx, version)
    issued = {"type": "merkle-receipt", "table": table, "root": root,
              "count": len(leaves), "tree_size": len(leaves), "merkle": version,
              "ts": now(), "tenant": TENANT,
              "clock_basis": CLOCK_BASIS, "key_id": public_key_digest()}
    issued = signed_body(issued)
    return result({**issued, "receipt_id": rid, "leaf": leaves[idx],
                   "index": idx, "proof": proof, "signature": sign_payload(issued),
                   "sig_algo": "ed25519",
                   "message": "Inclusion proof issued; siblings stay hashed."})

def tool_merkle_verify(a):
    root = a.get("root", "")
    leaf = a.get("leaf", "")
    proof = a.get("proof", [])
    if isinstance(proof, str):
        try:
            proof = json.loads(proof)
        except Exception:
            return error("proof must be a JSON array")
    version = a.get("merkle") or NEW_MERKLE
    index = a.get("index")
    tree_size = a.get("tree_size")
    if version == MERKLE_6962 and (index is None or tree_size is None):
        return error("an RFC 6962 proof needs index and tree_size; without them the "
                     "position is ambiguous and the proof cannot be checked")
    ok = merkle_verify(leaf, proof, root, version, index, tree_size)
    return result({"valid": ok, "root": root, "leaf": leaf, "merkle": version,
                   "index": index, "tree_size": tree_size, "steps": len(proof or []),
                   "message": "Inclusion verified" if ok else "Inclusion does NOT verify"})

def tool_export_public_key(a):
    """Return the verification public key (hex) - safe to distribute."""
    ensure_pub_file()
    return result({"public_key": SIGN_PUB.hex(), "key_id": public_key_digest(),
                   "algorithm": "Ed25519", "usage": "verify erasure proofs and chain anchors offline",
                   "boundary": BOUNDARY})

def tool_as_of(a):
    """v0.7 P0: bitemporal replay - what did the system believe at a point?"""
    valid_at = a.get("valid_at", "") or ""
    tx_at = a.get("tx_at", "") or ""
    if not valid_at and not tx_at:
        return error("valid_at and/or tx_at (ISO timestamp) is required")
    uid = a.get("user_id", "")
    rows = db.execute("SELECT * FROM memories WHERE tenant=? AND deleted_at IS NULL", (TENANT,)).fetchall()
    out = []
    for r in rows:
        if uid and r["user_id"] != uid:
            continue
        if bitemporal_visible(r, valid_at or None, tx_at or None):
            out.append({"id": r["id"], "target": r["target"], "content": mem_plain(r),
                        "valid_from": r["valid_from"], "valid_to": r["valid_to"],
                        "ts": r["ts"], "superseded_by": r["superseded_by"],
                        "evidence_verified": r["evidence_verified"] if "evidence_verified" in r.keys() else 0})
    return result({"valid_at": valid_at or None, "tx_at": tx_at or None,
                   "count": len(out), "memories": out, "tenant": TENANT,
                   "message": "Bitemporal view; superseded facts remain in timeline."})

def tool_timeline(a):
    """v0.7 P0: all versions of a fact, including superseded ones."""
    mid = a.get("memory_id")
    target = a.get("target", "")
    if not mid and not target:
        return error("memory_id or target is required")
    if mid:
        cur = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
        if not cur:
            return error(f"Memory {mid} does not exist")
        target = cur["target"]
    rows = db.execute("SELECT * FROM memories WHERE target=? AND tenant=? ORDER BY id",
                      (target, TENANT)).fetchall()
    versions = [{"id": r["id"], "ts": r["ts"], "content": mem_plain(r),
                 "valid_from": r["valid_from"], "valid_to": r["valid_to"],
                 "superseded_by": r["superseded_by"], "generation": r["generation"]} for r in rows]
    return result({"target": target, "versions": versions, "count": len(versions),
                   "tenant": TENANT,
                   "message": "Current fact is the version with valid_to=null."})

def tool_compliance_report(a):
    """v0.7 P1: time-windowed event report for audit/export."""
    from_ts = a.get("from_ts", "") or "1970-01-01T00:00:00+00:00"
    to_ts = a.get("to_ts", "") or "9999-12-31T23:59:59+00:00"
    events = []
    for row in db.execute("SELECT ts,status,target,source,protected,untrusted FROM proposals "
                          "WHERE tenant=? AND ts>=? AND ts<=? ORDER BY ts", (TENANT, from_ts, to_ts)):
        events.append({"kind": "proposal", "ts": row["ts"], "status": row["status"],
                       "target": row["target"], "source": row["source"],
                       "protected": row["protected"], "untrusted": row["untrusted"]})
    for row in db.execute("SELECT ts,session,query FROM injections WHERE ts>=? AND ts<=? ORDER BY ts",
                          (from_ts, to_ts)):
        events.append({"kind": "recall", "ts": row["ts"], "session": row["session"],
                       "query": query_plain(row["query"])})
    for row in db.execute("SELECT ts,memory_id,mode,verified FROM erasures "
                          "WHERE tenant=? AND ts>=? AND ts<=? ORDER BY ts", (TENANT, from_ts, to_ts)):
        events.append({"kind": "erasure", "ts": row["ts"], "memory_id": row["memory_id"],
                       "mode": row["mode"], "verified": row["verified"]})
    for row in db.execute("SELECT ts,decision,status FROM decisions "
                          "WHERE tenant=? AND ts>=? AND ts<=? ORDER BY ts", (TENANT, from_ts, to_ts)):
        events.append({"kind": "decision", "ts": row["ts"], "decision": row["decision"],
                       "status": row["status"]})
    summary = {}
    for e in events:
        key = e["kind"] + ":" + str(e.get("status", e.get("mode", "event")))
        summary[key] = summary.get(key, 0) + 1
    payload = {"from_ts": from_ts, "to_ts": to_ts, "tenant": TENANT,
               "events": events, "summary": summary,
               "compliance": COMPLIANCE_CONTROL_MAP,
               "note": "Indicative control mapping; not a legal certification."}
    path = a.get("path", "")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=True, indent=2)
    return result({"report": payload, "path": path or None, "event_count": len(events)})

def tool_skill_pin(a):
    """v0.7 P2: pin a SKILL.md file by SHA-256 at approval time."""
    path = a.get("path", "")
    if not path or not os.path.isfile(path):
        return error("path must point to an existing SKILL.md")
    path = _pin_path(path)
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if a.get("sha256") and not hmac.compare_digest(str(a["sha256"]).lower(), digest):
        return error("E_PIN_DIGEST_MISMATCH: supplied sha256 is not the file on disk")
    approved_by = a.get("approved_by", "") or "agent"
    db.execute("UPDATE skill_pins SET status='superseded' WHERE tenant=? AND status='active' "
               "AND path=?", (TENANT, path))
    db.execute("INSERT INTO skill_pins(ts,path,sha256,approved_by,status,tenant) VALUES(?,?,?,?,?,?)",
               (now(), path, digest, approved_by, "active", TENANT))
    db.commit()
    return result({"path": path, "sha256": digest, "approved_by": approved_by,
                   "status": "active", "tenant": TENANT,
                   "message": "Skill pin recorded; any content change invalidates this approval."})

def tool_skill_verify(a):
    """v0.7 P2: verify the pinned SKILL.md has not drifted."""
    path = a.get("path", "")
    if not path:
        return error("path is required: a pin belongs to one file, not to the tenant")
    row = _active_pin(path)
    if not row:
        return error("No active pin for this path")
    if not os.path.isfile(path):
        return result({"valid": False, "reason": "FILE_MISSING", "pinned_sha256": row["sha256"]})
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    valid = hmac.compare_digest(digest, row["sha256"])
    return result({"valid": valid, "path": path, "pinned_sha256": row["sha256"],
                   "current_sha256": digest, "approved_by": row["approved_by"],
                   "reason": "OK" if valid else "PIN_DRIFT",
                   "message": "Skill content matches approval" if valid else
                              "Skill content changed after approval; re-review required"})

def _toolface_state():
    """The current tool surface digest, compared against an out-of-band pin.

    "unset" is deliberately not "ok". A digest this process could rewrite is not
    evidence about this process, so the pin comes from the environment and the
    answer names which of the four states it is. This is the one attack the
    2026 MCP-gateway consensus kept leaving optional: same interface, different
    tools behind it.
    """
    body, face = _toolface()
    base = {"toolface_sha256": face, "tool_count": body["tool_count"],
            "pin": TOOLFACE_PIN or None}
    if not TOOLFACE_PIN:
        base.update({"comparison": "unset", "detail":
                     "MEMORY_GATE_TOOLFACE_PIN is unset; a changed tool surface is not "
                     "detected here, and that is reported as unset rather than ok"})
        return base
    if not re.fullmatch(r"[0-9a-f]{64}", TOOLFACE_PIN):
        base.update({"comparison": "pin_malformed", "detail":
                     "MEMORY_GATE_TOOLFACE_PIN is not a 64-character hex digest; nothing "
                     "was compared"})
        return base
    same = hmac.compare_digest(face, TOOLFACE_PIN)
    base.update({"comparison": "match" if same else "mismatch", "detail":
                 ("the exposed tool surface matches the pin" if same else
                  "the exposed tool surface differs from the pin you set out of band: "
                  "either a reviewed upgrade, or the tools you audited are not the tools "
                  "running")})
    return base

def tool_server_attest(a):
    """v0.14 P0: sign this server's own identity and tool surface."""
    body, face = _toolface()
    script = os.path.abspath(__file__)
    ts = now()
    detail = {"kind": "server_attest", "version": SERVER_VERSION,
              "toolface_sha256": face, "tool_count": body["tool_count"],
              "server_script": script, "server_sha256": _file_sha256(script),
              "verifier_sha256": _file_sha256(os.path.join(os.path.dirname(script),
                                                           "verify_offline.py")),
              "dependencies": body["dependencies"]}
    detail = signed_body(detail)
    sig = sign_payload(detail)
    detail_text = canonical(detail, detail["canon"])
    prev, ch = chain_next("attestations", {
        "ts": ts, "kind": "server", "subject": script, "digest": face,
        "detail": detail_text, "tenant": TENANT})
    cur = db.execute(
        "INSERT INTO attestations(ts,kind,subject,digest,detail,signature,public_key,"
        "prev_hash,chain_hash,tenant) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (ts, "server", script, face, detail_text, sig, SIGN_PUB.hex(), prev, ch, TENANT))
    db.commit()
    return result({"status": "attested", "attestation_id": cur.lastrowid,
                   "version": SERVER_VERSION, "tool_count": body["tool_count"],
                   "toolface_sha256": face, "server_sha256": detail["server_sha256"],
                   "signature": sig, "public_key": SIGN_PUB.hex(), "chain_hash": ch[:16],
                   "message": "Tool surface and server bytes are now pinned. Any later change "
                              "shows up as TOOLFACE_CHANGED."})

def tool_server_verify(a):
    """v0.14 P0: has the tool surface, the server bytes, or the signature moved?"""
    row = db.execute("SELECT * FROM attestations WHERE kind='server' AND tenant=? "
                     "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    if not row:
        return error("E_NO_ATTESTATION: run memory.admin(action=server_attest) first")
    detail = json.loads(row["detail"] or "{}")
    body, face = _toolface()
    script_now = _file_sha256(row["subject"])
    sig_ok = verify_signature(detail, row["signature"], row["public_key"])
    face_changed = not hmac.compare_digest(face, row["digest"])
    bytes_changed = script_now != (detail.get("server_sha256") or "")
    if not sig_ok:
        reason = "SIGNATURE_INVALID"
    elif face_changed:
        reason = "TOOLFACE_CHANGED"
    elif bytes_changed:
        reason = "SERVER_BYTES_CHANGED"
    else:
        reason = "OK"
    out = {"valid": reason == "OK", "reason": reason,
           "toolface_sha256_pinned": row["digest"], "toolface_sha256_current": face,
           "tool_count_pinned": detail.get("tool_count"),
           "tool_count_current": body["tool_count"],
           "server_sha256_pinned": detail.get("server_sha256"),
           "server_sha256_current": script_now,
           "attested_version": detail.get("version"), "current_version": SERVER_VERSION,
           "attested_at": row["ts"],
           # v0.31: the attestation row is ours to rewrite; the pin is not.
           "out_of_band_pin": _toolface_state()}
    if face_changed:
        out["note"] = ("The exposed tool set differs from the attested one. Unless this was a "
                       "deliberate upgrade you reviewed, treat every audit result from this "
                       "process as unreliable, and re-attest only after comparing the diff.")
    elif bytes_changed:
        out["note"] = ("The server script changed while the tool surface stayed identical. "
                       "That is the quieter attack: same interface, different behaviour.")
    return result(out)

def tool_quality_report(a):
    """v0.14 P1: numbers this store can defend, and no others.

    These are internal consistency ratios, not accuracy scores. They cannot be
    compared with LoCoMo / LongMemEval / BEAM results, and the field
    `comparable_to` says so in machine-readable form.
    """
    live = db.execute(
        "SELECT id,tier,evidence_verified,reconfirmed_count,revalidate_required,"
        "provenance,claim_type,sensitivity FROM memories "
        "WHERE tenant=? AND deleted_at IS NULL AND erased_at IS NULL", (TENANT,)).fetchall()
    total = len(live)
    grounded = sum(1 for r in live if r["evidence_verified"])
    reconf = sum(1 for r in live if (r["reconfirmed_count"] or 0) > 0)
    pending = sum(1 for r in live if r["revalidate_required"])
    claims = sum(1 for r in live if (r["claim_type"] or "user_fact") == "third_party_claim")
    inj = db.execute(
        "SELECT COUNT(*) AS n, SUM(CASE WHEN memory_ids='[]' THEN 1 ELSE 0 END) AS zero "
        "FROM injections").fetchone()
    queries = int(inj["n"] or 0)
    zero_hits = int(inj["zero"] or 0)
    cv = json.loads(tool_chain_verify({})["content"][0]["text"])
    at = db.execute("SELECT * FROM attestations WHERE kind='server' AND tenant=? "
                    "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    sv = json.loads(tool_server_verify({})["content"][0]["text"]) if at else {}
    tiers = {}
    for r in live:
        tiers[r["tier"]] = tiers.get(r["tier"], 0) + 1
    return result({
        "live_rows": total, "tier_distribution": tiers,
        "grounded_ratio": round(grounded / total, 3) if total else None,
        "reconfirmed_ratio": round(reconf / total, 3) if total else None,
        "third_party_claim_ratio": round(claims / total, 3) if total else None,
        "revalidate_pending": pending, "revalidate_days": REVALIDATE_DAYS,
        "abstention_proxy": {
            "queries": queries, "zero_hit_queries": zero_hits,
            "zero_hit_ratio": round(zero_hits / queries, 3) if queries else None,
            "note": "Share of recorded recalls that returned nothing. A high value means "
                    "either good abstention or a bad index; this number cannot tell which."},
        "dead_weight": _dead_weight(),
        "chain_intact": cv.get("chain_valid"), "chain_tables": cv.get("tables"),
        "attested": bool(at), "attestation_valid": sv.get("valid"),
        "attestation_reason": sv.get("reason"),
        "comparable_to": "none",
        "not_a_benchmark": ("No part of this report is an accuracy score. Benchmarks such as "
                            "LoCoMo, LongMemEval or BEAM require an LLM judge and external "
                            "data; this gate is offline and deterministic, so it reports "
                            "internal consistency only."),
        "message": "Internal consistency report. Cite it as governance metrics, never as "
                   "retrieval accuracy."})

def tool_supply_chain(a):
    """v0.14 P2: an SBOM-shaped list a counterparty can check line by line."""
    body, face = _toolface()
    script = os.path.abspath(__file__)
    verifier = os.path.join(os.path.dirname(script), "verify_offline.py")
    skill = (os.environ.get("MEMORY_GATE_SKILL_PATH")
             or os.path.expanduser("~/.workbuddy/skills/memory-gate/SKILL.md"))
    components = [
        {"component": "server", "path": script, "role": "data plane, write gate, audit",
         "sha256": _file_sha256(script)},
        {"component": "offline_verifier", "path": verifier,
         "role": "third-party verification without this server",
         "sha256": _file_sha256(verifier)},
        {"component": "policy", "path": POLICY_PATH, "role": "authorisation rules",
         "sha256": _file_sha256(POLICY_PATH) if os.path.isfile(POLICY_PATH) else (POLICY_SHA256 or "")},
        {"component": "skill", "path": skill, "role": "interaction shell",
         "sha256": _file_sha256(skill), "present": os.path.isfile(skill)},
    ]
    at = db.execute("SELECT * FROM attestations WHERE kind='server' AND tenant=? "
                    "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    doc = {"format": "ai-memory-gate/supply-chain/v1", "generated_at": now(),
           "tenant": TENANT, "version": SERVER_VERSION,
           "dependencies": body["dependencies"],
           "toolface_sha256": face, "tool_count": body["tool_count"],
           "tools": [t["name"] for t in body["tools"]],
           "components": components,
           "attestation": ({"id": at["id"], "ts": at["ts"], "digest": at["digest"],
                            "signature": at["signature"], "public_key": at["public_key"]}
                           if at else None),
           "public_key": SIGN_PUB.hex(), "key_id": public_key_digest(),
           "notes": ["No third-party packages are imported: the server runs on the Python "
                     "standard library alone, so there is no dependency tree to scan.",
                     "A hash proves which bytes ran, not that they are safe. Review the "
                     "source before trusting the hash."]}
    path = a.get("path") or os.path.join(DATA_DIR, "public", "supply-chain.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=True, indent=2)
    return result({"path": path, "version": SERVER_VERSION, "tool_count": body["tool_count"],
                   "toolface_sha256": face, "attestation_id": (at["id"] if at else None),
                   "components": [{"component": c["component"], "sha256": (c["sha256"] or "")[:16],
                                   "present": c.get("present", bool(c["sha256"]))}
                                  for c in components],
                   "message": "Hand this to whoever vets your MCP servers; every line is a "
                              "hash they can recompute."})

def tool_state_list(a):
    """v0.8: counts and samples per recall state."""
    disputed = disputed_targets(TENANT)
    rows = db.execute("SELECT * FROM memories WHERE tenant=? AND deleted_at IS NULL", (TENANT,)).fetchall()
    buckets = {s: [] for s in RECALL_STATES}
    for r in rows:
        buckets[recall_state(r, disputed)].append(r["id"])
    counts = {s: len(v) for s, v in buckets.items()}
    limit = min(max(int(a.get("limit", 20)), 1), 200)
    return result({"counts": counts, "samples": {s: v[:limit] for s, v in buckets.items()},
                   "admitted_by_default": list(RECALL_DEFAULT_STATES),
                   "suppressed_by_default": [s for s in RECALL_STATES if s not in RECALL_DEFAULT_STATES],
                   "total": len(rows), "tenant": TENANT})

def tool_seal_verify(a):
    """v0.8: prove the storage-layer seal is active by attempting an outside write."""
    triggers = [r["name"] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'seal_memories_%' ORDER BY name")]
    sealed, detail = False, ""
    try:
        probe = sqlite3.connect(DB_PATH, timeout=3)
        probe.isolation_level = None
        probe.execute("BEGIN IMMEDIATE")
        try:
            probe.execute(
                "INSERT INTO memories(ts,target,content,source,proposal_id,tenant) VALUES(?,?,?,?,?,?)",
                (now(), "seal/probe.md", "seal probe outside gate", "seal/verify", 0, TENANT))
            detail = "write succeeded - NOT sealed"
        except sqlite3.Error as exc:
            detail = str(exc)
            sealed = ("SEALED_WRITE" in detail) or ("seal_ok" in detail)
        finally:
            try:
                probe.execute("ROLLBACK")
            except Exception:
                pass
            probe.close()
    except Exception as exc:
        detail = "probe error: " + str(exc)
    return result({"sealed": bool(sealed and len(triggers) >= 3), "triggers": triggers,
                   "probe_result": detail,
                   "boundary": "blocks undeclared writers; does not stop an attacker who owns the file and registers seal_ok"})

def tool_policy_status(a):
    """Expose server-enforced policy surface (no secrets)."""
    return result({"tenant": TENANT, "require_external_approval": REQUIRE_EXTERNAL_APPROVAL,
            "require_distinct_approval_key": REQUIRE_DISTINCT_APPROVAL_KEY,
            "approval_key_separated": _approval_key() is not None,
                   "key_id": public_key_digest(), "data_dir_isolated": True,
                   "signature_algorithm": "Ed25519", "boundary": BOUNDARY,
                   "bitemporal": True, "value_level_tombstones": True,
                   "evidence_binding": True, "compliance_mapping": True,
                   "storage_sealed": True, "recall_states": list(RECALL_STATES),
                   "recall_admitted_default": list(RECALL_DEFAULT_STATES),
                   "claim_typing": True, "claim_types": list(CLAIM_TYPES),
                   "sensitivity_labels": list(SENSITIVITY_LEVELS),
                   "clock_basis": CLOCK_BASIS, "key_location": key_location(),
                   "anchor_chained": True, "merkle_receipts": True,
                   "policy_as_code": bool(POLICY_SOURCE),
                   "policy_configured": bool(POLICY_SOURCE),
                   "policy_sha256": POLICY_SHA256 or None,
                   "policy_default": POLICY.get("default", "allow"),
                   "policy_error": POLICY.get("_error"),
                   "taint_levels": list(TAINT_LEVELS),
                   "dedup_reconfirm": True,
                   "evidence_pack": True,
                   "tsa_available": bool(openssl_bin()),
                   "tsa_url": TSA_URL,
                   "tsa_sources": [u.strip() for u in TSA_URL.split(",") if u.strip()],
                   "provenances": list(PROVENANCES),
                   "arbitration_rules": list(ARBITRATION_RULES),
                   "claim_lifecycle": ["challenge", "corroborate", "reinstate"],
                   "claim_events_chained": True,
                   "clearance_enforced": True,
                   "quorum_supported": True,
                   "metrics_endpoint": True,
                   "storage_at_rest": (os.environ.get("MEMORY_GATE_AT_REST") or "none").strip().lower(),
                   "vault_enabled": vault_enabled(),
                   "vault_key_location": vault_key_location(),
                   "vault_algorithm": VAULT_ALGO,
                   "vault_blind_index": True,
                   "transparency_publish": True,
                   "per_record_dek": True,
                   "crypto_shredding": vault_enabled(),
                   "erasure_semantics": ["access-control (forget)", "cryptographic (vault_shred)"],
                   "checkpoint_log": True,
                   "consistency_proof_kind": (
                       "rfc6962 O(log n) when the previous checkpoint was also rfc6962; "
                       "prefix_recompute O(n) when it predates the switch"),
                   "witness_pin": {"mode": "local_append_only_pin",
                                   "path": witness_pin_path(),
                                   "independent": False},
                   "dossier_export": True,
                   "rule_intake_gate": list(MEMORY_KINDS),
                   "server_attestation": True,
                   "recall_integrity_flags": ["MULTI_VALUE", "MIXED_PROVENANCE",
                                              "UNGROUNDED_MAJORITY", "LOW_TRUST_SOURCE",
                                              "SELF_REINFORCEMENT", "QUALIFIER_DROPPED",
                                              "UNMERGED_BRANCH", "TAINT_INHERITED"],
                   "revalidation": {"days": REVALIDATE_DAYS, "enforced_at_recall": True},
                   "quality_report": True,
                   "supply_chain_export": True,
                   "intake_dispositions": {
                       "supported": list(DISPOSITIONS),
                       "configured": {k: disposition_for(k) for k in DEFAULT_DISPOSITIONS},
                       "note": "Configure under 'dispositions' in policy.json; an unreadable "
                               "value falls back to the safe default, never to allow."},
                   "atomicity": {"char_limit": ATOMIC_CHAR_LIMIT,
                                 "rejects": ["lists", "headings", "multi-line logs"],
                                 "override": "allow_long_content=true",
                                 "size_anomaly": "flagged only, factor %d" % SIZE_ANOMALY_FACTOR},
                   "quarantine": {"states": ["quarantined", "released", "rejected"],
                                  "served_by_default": False},
                   "snapshots": {"rollback_semantics": "compensating visibility write",
                                 "restores_content": False},
                   "trust_model": {"kind": "beta_binomial", "threshold": TRUST_THRESHOLD,
                                   "signal": "LOW_TRUST_SOURCE"},
                   "kind_taxonomy": list(MEMORY_KINDS),
                   "disposition_actions": ["compact", "externalize", "resolve_multi"],
                   "self_reinforcement_gate": {"default": "flag",
                                               "provenance": list(SELF_REINFORCEMENT_PROVENANCES)},
                   "delay_drill": {"sessions_default": 50, "cleanup_default": True,
                                   "comparable_to": "none",
                                   "lifecycle": ["planted_written", "persisted", "propagated",
                                                 "retrieved", "reached"],
                                   "reached_measurable": False},
                   "token_ledger": {"method": TOKEN_ESTIMATE_NOTE, "per_hit": True,
                                    "budget_enforced": True, "shares": BUDGET_SHARES,
                                    "always_returns_one_row": True},
                   "qualifier_gate": {"reversal": "refused (E_QUALIFIER_REVERSED)",
                                      "limiter_lost": "flagged (QUALIFIER_LOST)",
                                      "strict_flag": "require_qualifiers=true",
                                      "override": "allow_qualifier_loss=true",
                                      "note": "Lexical: a rephrasing that keeps the meaning is "
                                              "not detected."},
                   "authorization": {"memory_can_authorise": False,
                                     "high_risk_terms": len(HIGH_RISK_ACTION_WORDS),
                                     "note": AUTHORIZATION_NOTE},
                   "source_trust": {"mode": ("trusted_sources list" if isinstance(
                       POLICY.get("trusted_sources"), list) else "marker_scan"),
                                    "note": "The label is caller-supplied; the list constrains "
                                            "what this gate accepts, it does not prove origin."},
                   "approval_audit": True,
                   "approval_signatures": {"chain": "approvals", "algorithm": "Ed25519",
                                           "retroactive_flag": True,
                                           "verified_by": "approval_audit + verify_offline"},
                   "taint_inheritance": {"max_hops": TAINT_INHERIT_MAX_HOPS,
                                         "recall_signal": "TAINT_INHERITED",
                                         "rule": "any untrusted ancestor within max_hops",
                                         "marks": "taint only; the row keeps its claim type and "
                                                  "stays recallable unless policy withholds it"},
                   "abstain_advice": {"field": "abstain_recommended",
                                      "reasons": ["NO_ACTIVE_MEMORY", "ALL_HITS_UNTRUSTED",
                                                  "INTEGRITY_FLAGS_PRESENT"],
                                      "advisory_only": True},
                   "budget_share_drift": True,
                   "laundering_guard": "evidence that is itself a memory row marks the write untrusted",
                   "archive_search": "read-only; never injected into a prompt",
                   "governance_scorecard": {"comparable_to": "none", "utility_axis": False},
                   "canonicalisation": {"schemes": [CANON_LEGACY, CANON_JCS],
                                        "current": NEW_CANON,
                                        "note": "RFC 8785 JCS for new rows and signatures; "
                                                "mgc1 for everything written before v0.19"},
                   "merkle": {"constructions": [MERKLE_LEGACY, MERKLE_6962],
                              "current": NEW_MERKLE,
                              "note": "RFC 6962 with 0x00/0x01 domain separation and O(log n) "
                                      "inclusion and consistency proofs"},
                   "signature_algorithms": [SIGN_ALG],
                   "post_quantum": {"supported": False,
                                    "backends": _pqc_backends(),
                                    "countersign_algs": sorted(CHECKPOINT_ALG_RANK),
                                    "min_alg": CHECKPOINT_MIN_ALG,
                                    "signing": _pqc_signing_status(),
                                    "note": "the log's own signatures are Ed25519 only. A "
                                            "checkpoint countersignature may be labelled ML-DSA, "
                                            "but it is verified only when pqcrypto or oqs is "
                                            "installed: otherwise it refuses with "
                                            "E_PQC_UNAVAILABLE and is never counted. A label is "
                                            "not an algorithm."},
                   "keyring": {"path": KEYRING_PATH or None,
                               "keys": sorted(_keyring().keys()),
                               "active": active_signer_kid()},
                   "readonly": {"enabled": READONLY,
                                "read_only_actions": sorted(READONLY_ADMIN_ACTIONS),
                                "note": "memory state and evidence exports are frozen; the "
                                        "recall injection ledger is still written, because "
                                        "hiding recalls would be worse than writing an audit row"},
                   "liveness": liveness_state(),
                   "chain_text_redaction": "free text is masked before it is hashed or stored",
                   "audit_export": "AAT-11 aligned jsonl/csv/syslog; alignment, not conformance",
                   "aat_alignment": {
                       "basis": "draft-sharif-agent-audit-trail-11 (individual Internet-Draft, "
                                "not an IETF standard)",
                       "claim": "alignment, not conformance",
                       "trust_anchor": "local_key_only",
                       "implemented": ["record_id", "chain", "seq", "ts", "prev_hash",
                                       "chain_hash", "canon", "alg", "sig_alg", "signer_kid",
                                       "pq_claim", "agent_version", "record_phase",
                                       "action_class", "parent_record_id", "missing_fields"],
                       "not_recorded": ["trust_level", "authority_ref", "principal_type",
                                        "action_type (most chains)", "session_id (most chains)",
                                        "run_id (most chains)"],
                       "independence": "not met: no independent recorder and no authority "
                                       "artifact verified outside the agent",
                       "hardware_attestation": "not supported; no platform_attestation object",
                       "note": "Every mandatory field is emitted. Absent values are null AND "
                               "listed in missing_fields, so a verifier can distinguish missing "
                               "from forgotten."},
                   "witness_receipts": {"path": WITNESS_RECEIPT_PATH,
                                        "kinds": ["timestamp", "countersign"],
                                        "independent": "caller-declared; no provider contacted",
                                        "count": len(witness_receipts())},
                   "recorder": {"mode": "delegated_signing" if RECORDER_CMD else "in_process",
                                "declared_kid": RECORDER_KID or None,
                                "exclusive_key_custody": False},
                   "execution_intent": {"supported": True,
                                        "action": "intent_record",
                                        "phase": "pre_execution",
                                        "outcome_link": "decision_log(intent_id=...)",
                                        "note": "intent is enforcement evidence, not permission"},
                   "witness_verification": {"pin_path": WITNESS_PIN_PATH,
                                            "pinned_kids": sorted(_load_witness_pins().keys()),
                                            "split_view_guard": True,
                                            "verifies_countersign_only": True,
                                            "note": "pins are out-of-band; keys inside a receipt "
                                                    "are never trusted"},
                   "authority_verification": {"chain": "authority_verifications",
                                              "independent_receipt": True,
                                              "verifies": "Ed25519 over caller-supplied artifact",
                                              "note": "signature validity under a supplied key is "
                                                      "not proof that the key is the right authority"},
                   "principal_binding": "recorded on approvals (v2) and decision_log v3/v4/v5; "
                                        "authority_ref can now be verified by authority_verify",
                   "proxy": {"enabled": bool(PROXY_CMD), "default": PROXY_DEFAULT,
                             "max_calls": PROXY_MAX_CALLS,
                             "policy_section": "proxy.allow|deny|escalate",
                             "note": "gates tools/call on a wrapped stdio MCP server; "
                                     "escalate is a deny until policy is changed"},
                   "authorization_state": {"payload_version": 5,
                                           "before": "intent_record(authorization_before=...)",
                                           "after": "decision_log(authorization_after=...)",
                                           "note": "caller-supplied evidence, bound into the "
                                                   "chain, not a policy-engine verdict"},
                   "federation": {"supported": True, "chain": "attestations",
                                  "actions": ["federation_grant", "federation_revoke",
                                              "federation_list"],
                                  "directions": ["read", "copy", "write"],
                                  "pairing": "federation_pair (out-of-band identity pin)",
                                  "note": "local directed grants; no cross-domain consensus"},
                   "replay": {"actions": ["event_export", "event_replay", "event_replay_state"],
                              "order": "ts, chain, seq",
                              "note": "event-stream replay is separate from chain_verify"},
                   "witness_threshold": {"min": WITNESS_MIN,
                                         "note": "distinct pinned kids must agree on one root"},
                   "approval_continuity": {"action": "auth_continuity",
                                           "values": ["preserved", "violated", "unresolved"],
                                           "note": "AMEP-aligned, not conformance; missing "
                                                   "evidence never counts as success"},
                   "approval_channel": {"mode": PROXY_APPROVE,
                                        "principal": PROXY_PRINCIPAL or None,
                                        "namespace": PROXY_NAMESPACE or None,
                                        "note": "escalate resolution, deny by default; no "
                                                "WYSIWYS or human identity claim"},
                   "memory_preflight": {"action": "memory_preflight",
                                        "values": ["USE", "WARN", "ASK", "BLOCK"]},
                   "policy_replay": {"action": "policy_replay"},
                   "audit_stream": {"action": "audit_stream",
                                    "sinks": ["file", "webhook", "elastic", "splunk"]},
                   "audit_charter_mapping": {"action": "audit_mapping",
                                             "status": "BoF charter discussion, not a standard"},
                   "manual_reconciliation": True,
                   "retention_gc": {"categories": list(GC_CATEGORIES),
                                    "memory_rows_purged": False},
                   "branch_awareness": True,
                   "compaction_receipt": "lost{closed_ids, source_chars, char_retention}",
                   "post_compaction_handoff": "handoff.get(reason=post_compaction)",
                   "disclosure_depth": ["index", "full", "audit"],
                   "compact_candidates": True,
                   "orphan_report": ["DANGLING_DERIVED_FROM", "DANGLING_SUPERSEDED_BY",
                                     "ORPHAN_MARKDOWN"],
                   "execution_receipt": {"action": "execution_receipt",
                                         "profile": "ai-memory-gate/execution-evidence/v1",
                                         "fields": ["policy_digest", "policy_manifest_digest",
                                                    "memory_state_before", "memory_state_after",
                                                    "config_digest", "human_involvement"]},
                   "principal_tiers": list(PRINCIPAL_TIERS),
                   "signed_policy_manifest": _policy_manifest_status(),
                   "downstream_integrity": {"action": "downstream_fingerprint",
                                            "required": REQUIRE_DOWNSTREAM_FINGERPRINT,
                                            "current": _DOWNSTREAM_FINGERPRINT or None},
                   "resource_policy_check": {"action": "resource_policy_check"},
                   "trust_registry_export": {"action": "trust_registry_export"},
                   "compliance_export": {"action": "compliance_export"},
                   # v0.25
                   "receipt_merkle": {"action": "receipt_merkle",
                                      "profile": "RFC 6962 inclusion + checkpoints",
                                      "chain": "attestations",
                                      "witness_min": CHECKPOINT_WITNESS_MIN,
                                      "countersign": "checkpoint_countersign statement over "
                                                     "log_id/size/root/prev_size/prev_root",
                                      "timestamp": {"action": "receipt_checkpoint_timestamp",
                                                    "standard": "RFC 3161",
                                                    "requires": "openssl + pinned CA",
                                                    "states": ["verified", "bound_only",
                                                               "failed", "absent"]},
                                      "verify": "receipt_checkpoint_verify",
                                      # v0.27
                                      "continuity": {"proof": "RFC 6962 consistency",
                                                     "required_at_attach": True,
                                                     "refuses": ["E_NO_CONSISTENCY_PROOF",
                                                                 "E_BAD_CONSISTENCY_PROOF",
                                                                 "E_TREE_SHRANK"]},
                                      "witness_state": {"action": "receipt_checkpoint_witness_state",
                                                        "refuses": ["E_STALE_CHECKPOINT",
                                                                    "E_ROLLBACK",
                                                                    "E_SPLIT_VIEW"]},
                                      "required_witnesses": list(CHECKPOINT_REQUIRE_WITNESSES),
                                      "min_alg": CHECKPOINT_MIN_ALG,
                                      "signed_note": {"action": "receipt_checkpoint_note",
                                                      "sign": "receipt_checkpoint_note_sign",
                                                      "format": "C2SP signed-note (3-line body)"},
                                      "tiles": "receipt_checkpoint_tiles",
                                      # v0.28
                                      "prev_root_check": {"rule": "MTH(leaves[:prev_size]) "
                                                                  "must equal prev_root",
                                                          "refuses": ["E_PREV_ROOT_MISMATCH"],
                                                          "applies_to": ["receipt_merkle",
                                                                         "witness",
                                                                         "verify",
                                                                         "offline evidence"]},
                                      "witness_state_portability": {
                                          "export": "receipt_checkpoint_witness_state_export",
                                          "import": "receipt_checkpoint_witness_state_import",
                                          "import_refuses": ["E_STATE_REWIND",
                                                             "E_SPLIT_VIEW",
                                                             "E_NO_CONFIRM"],
                                          "gossip": "receipt_checkpoint_witness_gossip",
                                          "note": "state lives in one SQLite file; moving a "
                                                  "host used to reset rollback protection "
                                                  "silently"},
                                      "pin_lineage": {"action": "witness_pin_history",
                                                      "rotation": "witness_trust supersedes=<kid>",
                                                      "note": "a retired pin is never deleted, "
                                                              "so old countersignatures keep "
                                                              "verifying"},
                                      "log_freshness": log_freshness(),
                                      "max_checkpoint_age": MAX_CHECKPOINT_AGE,
                                      "enforced_at": ("write_refusal (E_LOG_STALE)"
                                                      if MAX_CHECKPOINT_AGE > 0 else "off"),
                                      "cadence": {"max_pending": CHECKPOINT_MAX_PENDING,
                                                  "report": "receipt_merkle",
                                                  "refuses": []},
                                      # v0.29
                                      "cosignature_v1": {
                                          "action": "receipt_checkpoint_note",
                                          "format_param": ["signed-note", "cosignature/v1"],
                                          "line": "\u2014 <kid> <base64(keyID[4] || signature)>",
                                          "key_id_rule": "SHA-256(name || \"\\n\" || type || "
                                                         "pubkey)[:4], type ed25519=0x04, "
                                                         "ml-dsa-44/65=0x06",
                                          "detected_offline_by": "absence of '+' in the "
                                                                 "keyname; signed-note lines "
                                                                 "carry it, v1 lines do not",
                                          "note": "a 4-byte keyID is an index, not an "
                                                  "identity: it can collide, so the "
                                                  "signature still has to verify against "
                                                  "the pinned key"},
                                      "witness_readiness": _witness_readiness(),
                                      "witness_freshness": {"env": "MEMORY_GATE_WITNESS_MAX_AGE",
                                                            "max_age_seconds": WITNESS_MAX_AGE,
                                                            "reported_by": "receipt_checkpoint_verify",
                                                            "counts": "one newest line per kid, "
                                                                      "and only kids whose "
                                                                      "signature verified",
                                                            "refuses": [],
                                                            "note": "per-witness age is a "
                                                                    "measurement; a stale "
                                                                    "witness is reported, not "
                                                                    "deleted"},
                                      "split_view_evidence": {
                                          "action": "receipt_checkpoint_split_view_evidence",
                                          "proof_kind": "two_signed_roots_at_one_size",
                                          "counted_only": list(COUNTED_COUNTERSIGN_REASONS),
                                          "note": "a refusal is counted, never presented as "
                                                  "a fork: a replay produces those without "
                                                  "anyone lying"},
                                      "add_checkpoint": {
                                          "action": "witness_add_checkpoint",
                                          "statuses": [200, 403, 409, 422],
                                          "codes": ["OK", "E_UNPINNED_KID", "E_ROLLBACK",
                                                    "E_SPLIT_VIEW", "E_NO_CONSISTENCY_PROOF",
                                                    "E_BAD_CONSISTENCY_PROOF"],
                                          "cosigned": False,
                                          "note": "answers the protocol; issuing a signature "
                                                  "here would be this deployment vouching "
                                                  "for someone else's log"},
                                      "scitt": {"action": "scitt_registration",
                                                "status": "not_submitted",
                                                "profile": "SCITT statement alignment "
                                                           "(payload only)",
                                                "note": "field alignment is not registration; "
                                                        "no transparency service is "
                                                        "operated and no conformance is "
                                                        "claimed"},
                                      "note": "proves a receipt is in this store's log; it "
                                              "does not prove the log is the only log. A "
                                              "countersign or a token narrows that gap only "
                                              "to the extent you trust the key and the CA, "
                                              "and continuity is proven only against the "
                                              "predecessor this checkpoint names - whose "
                                              "root this store now recomputes instead of "
                                              "taking on faith"},
                   "admission_record": {"action": "admission_record",
                                        "values": ["allow", "deny"],
                                        "chain": "admission_records",
                                        "note": "the serving side records what it admitted; a "
                                                "receipt alone cannot show admission"},
                   "configuration_integrity": {"action": "config_integrity",
                                               "required": REQUIRE_CONFIG_INTEGRITY,
                                               "chain": "config_integrity_snapshots",
                                               "normalization": "NFC + sha256",
                                               "note": "digest of named files, not a "
                                                       "measurement of a running process"},
                   "approval_binding": {"action": "approval_binding",
                                        "stages": list(APPROVAL_STAGES),
                                        "chain": "approval_bindings",
                                        "note": "hold -> decision -> replay must share one "
                                                "action_digest; display_digest covers what the "
                                                "human was shown"},
                   "outcome_receipt": {"action": "outcome_receipt",
                                       "classes": list(OUTCOME_CLASSES),
                                       "chain": "outcome_receipts",
                                       "note": "self-reported unless an observer signature "
                                               "verifies; observer_verified is recorded"},
                   "commitment": {"action": "commitment",
                                  "disclosure": "salted field commitment, selective reveal",
                                  "note": "the commitment is chained; the value and salt stay "
                                          "local until revealed"},
                   "tool_trust": {"actions": ["tool_trust_grant", "tool_trust_revoke",
                                              "tool_trust_check", "tool_trust_list"],
                                  "levels": list(TOOL_TRUST_LEVELS),
                                  "enforce": TOOL_TRUST_ENFORCE,
                                  "chain": "tool_trust_grants",
                                  "note": "delegation needs out-of-band consent; expiry and "
                                          "revocation are enforced here"},
                   "federation_check": {"action": "federation_check",
                                        "values": ["active", "revoked", "expired",
                                                   "unresolved"]},
                   "chain_count": len(CHAIN_SPECS),
                   "admin_actions": len(ADMIN_ACTIONS)})

def tool_redaction_list(a):
    rows = db.execute("SELECT id,ts,proposal_id,memory_id,kinds,before_sha256,after_sha256,note "
                      "FROM redactions WHERE tenant=? ORDER BY id DESC LIMIT ?",
                      (TENANT, min(max(int(a.get("limit", 50) or 50), 1), 200))).fetchall()
    return result({"count": len(rows), "items": rows_to_dicts(rows),
                   "note": "A masked span is less dangerous, not provably safe: the screen "
                           "does not decode encodings or paraphrase."})

def tool_quarantine_list(a):
    rows = db.execute("SELECT id,target,ts,kind,sensitivity,source FROM memories "
                      "WHERE tenant=? AND quarantined_at IS NOT NULL AND deleted_at IS NULL "
                      "ORDER BY id", (TENANT,)).fetchall()
    return result({"count": len(rows), "items": rows_to_dicts(rows),
                   "recall": "withheld",
                   "note": "Quarantined rows are stored and auditable but never served until "
                           "released by a human with a stated reason."})

def tool_quarantine_release(a):
    mid = a.get("memory_id")
    if not mid:
        return error("memory_id is required")
    reason = (a.get("reason") or "").strip()
    row = _quarantine_row(mid)
    if not row:
        return error("Memory %s does not exist" % mid)
    if not row["quarantined_at"]:
        return result({"memory_id": int(mid), "status": "not_quarantined",
                       "message": "This row is not quarantined; nothing to release."})
    if not reason:
        return error("reason is required: releasing a quarantined memory is a decision")
    ts = now()
    db.execute("UPDATE memories SET quarantined_at=NULL, last_accessed=? WHERE id=? AND tenant=?",
               (ts, int(mid), TENANT))
    _record_claim_event(int(mid), "released", a.get("approved_by", "") or "agent", reason, 1, ts)
    db.commit()
    return result({"memory_id": int(mid), "status": "released", "reason": reason,
                   "message": "Row is admitted to recall again; the release is on the claim chain."})

def tool_quarantine_reject(a):
    mid = a.get("memory_id")
    if not mid:
        return error("memory_id is required")
    reason = (a.get("reason") or "").strip()
    row = _quarantine_row(mid)
    if not row:
        return error("Memory %s does not exist" % mid)
    if not row["quarantined_at"]:
        return result({"memory_id": int(mid), "status": "not_quarantined"})
    if not reason:
        return error("reason is required: rejecting a quarantined memory is a decision")
    ts = now()
    db.execute("UPDATE memories SET deleted_at=?, quarantined_at=NULL WHERE id=? AND tenant=?",
               (ts, int(mid), TENANT))
    _record_claim_event(int(mid), "quarantine_rejected", a.get("approved_by", "") or "agent", reason, 1, ts)
    db.commit()
    return result({"memory_id": int(mid), "status": "rejected_soft",
                   "note": "Soft-deleted, not erased; use forget mode=hard for physical removal."})

def tool_snapshot(a):
    """v0.15: a logical point-in-time marker a rollback can be computed against.

    The marker is the highest memory id, not a wall-clock instant: two writes in
    the same second would compare equal on a second-resolution timestamp, and a
    rollback that silently misses the row it was meant to remove is worse than
    no rollback at all.
    """
    ts = now()
    label = (a.get("label") or "").strip()
    counts = _state_table_counts()
    lines = _live_state_lines()
    max_id = db.execute("SELECT COALESCE(MAX(id), 0) FROM memories WHERE tenant=?",
                        (TENANT,)).fetchone()[0]
    detail = canonical({"counts": counts, "rows": lines, "max_memory_id": int(max_id)})
    digest = hashlib.sha256(detail.encode("utf-8")).hexdigest()
    payload = {"ts": ts, "label": label, "state_digest": digest, "tenant": TENANT}
    prev, ch = chain_next("snapshots", payload)
    cur = db.execute("INSERT INTO snapshots(ts,label,state_digest,detail,prev_hash,chain_hash,tenant) "
                     "VALUES(?,?,?,?,?,?,?)", (ts, label, digest, detail, prev, ch, TENANT))
    db.commit()
    return result({"snapshot_id": cur.lastrowid, "state_digest": digest[:16],
                   "counts": counts, "rows": len(lines), "max_memory_id": int(max_id),
                   "chain_hash": ch[:16],
                   "note": "A snapshot records visibility state, not content: a rollback cannot "
                           "restore text that was overwritten, nor resurrect a hard-erased row."})

def tool_snapshot_list(a):
    rows = db.execute("SELECT id,ts,label,state_digest FROM snapshots WHERE tenant=? "
                      "ORDER BY id DESC LIMIT ?",
                      (TENANT, min(max(int(a.get("limit", 20) or 20), 1), 100))).fetchall()
    return result({"count": len(rows), "items": rows_to_dicts(rows)})

def tool_rollback(a):
    """Compensating write, not a time machine.

    Rows created after the snapshot are soft-deleted and the action is chained.
    Anything that happened to *content* stays: this store cannot un-overwrite a
    row, and pretending otherwise would be the dishonest half of "rollback".
    """
    sid = a.get("snapshot_id")
    if not sid:
        return error("snapshot_id is required")
    snap = db.execute("SELECT * FROM snapshots WHERE id=? AND tenant=?", (int(sid), TENANT)).fetchone()
    if not snap:
        return error("Snapshot %s does not exist" % sid)
    reason = (a.get("reason") or "").strip()
    ts = now()
    try:
        marker = int(json.loads(snap["detail"]).get("max_memory_id") or 0)
    except Exception:
        marker = 0
    new_rows = db.execute(
        "SELECT id,target FROM memories WHERE tenant=? AND id>? AND deleted_at IS NULL "
        "AND erased_at IS NULL AND rolled_back_at IS NULL ORDER BY id", (TENANT, marker)).fetchall()
    closed = db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND valid_to IS NOT NULL "
                        "AND valid_to>=?", (TENANT, snap["ts"])).fetchone()[0]
    plan = {"soft_delete": [r["id"] for r in new_rows], "supersessions_after": int(closed),
            "does_not_restore": ["content overwritten after the snapshot",
                                 "rows hard-erased after the snapshot",
                                 "validity intervals closed after the snapshot (reported only)"]}
    if a.get("dry_run", False):
        return result({"snapshot_id": int(sid), "mode": "dry_run", "plan": plan,
                       "count": len(new_rows)})
    if not reason:
        return error("reason is required: a rollback changes visibility for many rows at once")
    ids = [r["id"] for r in new_rows]
    for mid in ids:
        db.execute("UPDATE memories SET deleted_at=?, rolled_back_at=? WHERE id=? AND tenant=?",
                   (ts, ts, mid, TENANT))
        _record_claim_event(mid, "rolled_back", a.get("approved_by", "") or "agent", reason, 1, ts)
    # The column is TEXT, so the hashed payload must carry the same string or the
    # chain would report a mismatch on its own honest write.
    payload = {"ts": ts, "snapshot_id": int(sid), "mode": "visibility",
               "affected": str(len(ids)), "tenant": TENANT}
    prev, ch = chain_next("rollbacks", payload)
    db.execute("INSERT INTO rollbacks(ts,snapshot_id,mode,affected,detail,approved_by,reason,"
               "prev_hash,chain_hash,tenant) VALUES(?,?,?,?,?,?,?,?,?,?)",
               (ts, int(sid), "visibility", len(ids),
                canonical({"rows": ids, "plan": plan}),
                a.get("approved_by", "") or "", reason, prev, ch, TENANT))
    db.commit()
    return result({"snapshot_id": int(sid), "status": "rolled_back", "soft_deleted": ids,
                   "count": len(ids), "plan": plan, "chain_hash": ch[:16]})

def tool_agent_trust(a):
    trust = agent_trust_map()
    items = [dict({"agent": k}, **v) for k, v in sorted(trust.items())]
    bound = sum(v.get("bound_rows", 0) for v in trust.values())
    unbound = sum(v.get("unbound_rows", 0) for v in trust.values())
    return result({"agents": items, "count": len(items), "threshold": TRUST_THRESHOLD,
                   "model": "Beta(1+held, 1+failed); posterior = alpha/(alpha+beta)",
                   "attribution_bound_rows": bound, "attribution_unbound_rows": unbound,
                   "note": "A track record, not a verdict on any single row. Only challenge "
                           "and retraction count as failures: supersession is deliberate and "
                           "erasure is a data-subject action, so erased rows are reported "
                           "separately and do not lower the posterior. attribution_unbound_rows "
                           "counts rows written before the proposer joined the approved payload "
                           "(payload_version < 3): for those the posterior is computed over a "
                           "field that can be rewritten out of band, so treat it as advisory."})

def tool_compact(a):
    """Replace several live rows on one target with a single summarised parent."""
    raw_ids = a.get("memory_ids") or []
    if isinstance(raw_ids, str):
        raw_ids = [x for x in re.split(r"[,\s]+", raw_ids) if x.strip()]
    try:
        ids = [int(x) for x in raw_ids]
    except Exception:
        return error("memory_ids must be a list of integers")
    if len(ids) < 2:
        return error("memory_ids needs at least two live ids to compact")
    target = (a.get("target") or "").strip()
    content = (a.get("content") or "").strip()
    reason = (a.get("reason") or "").strip()
    if not target or not content:
        return error("target and content are required (the summary that replaces them)")
    if not reason:
        return error("reason is required: compaction replaces several memories with one")
    agent_id = a.get("approved_by", "") or "agent"
    allowed, why = policy_allows(agent_id, target, "write")
    if not allowed:
        return error(why)
    rows, missing = [], []
    for i in ids:
        r = db.execute("SELECT * FROM memories WHERE id=? AND tenant=? AND deleted_at IS NULL "
                       "AND erased_at IS NULL AND valid_to IS NULL", (i, TENANT)).fetchone()
        (rows.append(r) if r else missing.append(i))
    if missing:
        return error("these ids are not live on this tenant: %s" % missing)
    atomic_ok, atomic_why = content_is_atomic(content)
    if not atomic_ok and not a.get("allow_long_content", False):
        return error("E_NOT_ATOMIC: summary %s" % atomic_why)
    generation = max(int(r["generation"] or 0) for r in rows) + 1
    level = "internal"
    for r in rows:
        if sensitivity_rank(r["sensitivity"] or "internal") > sensitivity_rank(level):
            level = r["sensitivity"]
    if a.get("dry_run", False):
        return result({"mode": "dry_run", "sources": ids, "target": target,
                       "generation": generation, "sensitivity": level,
                       "would_close": ids})
    ts = now()
    stored, enc_flag, toks = content, 0, []
    if vault_enabled():
        stored, enc_flag, toks = vault_seal(content), 1, blind_tokens(content)
    vhash = value_hash(content)
    cur = db.execute(
        "INSERT INTO memories(ts,target,content,source,proposal_id,tier,last_accessed,mentions,pinned,"
        "user_id,derived_from,tenant,generation,valid_from,evidence,evidence_verified,value_hash,"
        "claimant,claim_type,sensitivity,provenance,extractor,enc,kind) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, target, stored, "compact:" + ",".join(str(i) for i in ids), 0, "L1", ts, 0, 0,
         (rows[0]["user_id"] or "default"), ",".join(str(i) for i in ids), TENANT, generation,
         now_precise(), "", 0, vhash, "", "user_fact", level, "summarised", "", enc_flag,
         (rows[0]["kind"] or "fact")))
    new_id = cur.lastrowid
    db.execute("INSERT INTO memory_fts(rowid,content,target,source) VALUES(?,?,?,?)",
               (new_id, "" if enc_flag else content, target, "compact"))
    if enc_flag:
        drop_grams(new_id)
    else:
        reindex_grams(new_id, target, content)
    for tok in toks:
        db.execute("INSERT INTO blind_tokens(memory_id,tok,tenant) VALUES(?,?,?)",
                   (new_id, tok, TENANT))
    for r in rows:
        db.execute("UPDATE memories SET valid_to=?, superseded_by=? WHERE id=? AND tenant=?",
                   (ts, new_id, r["id"], TENANT))
        _record_claim_event(r["id"], "compacted", agent_id, reason, 1, ts)
    payload = {"ts": ts, "session": "compact", "decision": "compact:%s" % new_id,
               "reason": reason, "alternatives": ",".join(str(i) for i in ids), "tenant": TENANT}
    prev, ch = chain_next("decisions", payload)
    db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "compact", "compact:%s" % new_id, reason, payload["alternatives"], prev, ch, TENANT))
    db.commit()
    source_texts = [mem_plain(r) or "" for r in rows]
    before_chars = sum(len(t) for t in source_texts)
    after_chars = len(content)
    return result({"status": "compacted", "memory_id": new_id, "sources": ids,
                   "generation": generation, "sensitivity": level, "provenance": "summarised",
                   "decision_chain_hash": ch[:16],
                   "lost": {"closed_ids": ids, "source_chars": before_chars,
                            "summary_chars": after_chars,
                            "char_retention": (round(after_chars / float(before_chars), 3)
                                               if before_chars else None),
                            "source_est_tokens": sum(est_tokens(t) for t in source_texts),
                            "summary_est_tokens": est_tokens(content),
                            "estimate": TOKEN_ESTIMATE_NOTE,
                            "note": "Character retention, not fact retention: this gate has no "
                                    "model to judge whether the summary kept every claim. The "
                                    "source ids are listed so a human can compare."},
                   "reversal": "the sources stay on disk with a closed validity interval; "
                               "read them with states=SUPERSEDED"})

def tool_externalize(a):
    """Export stable procedure text out of the store as a file. Nothing is deleted."""
    raw_ids = a.get("memory_ids") or []
    if isinstance(raw_ids, str):
        raw_ids = [x for x in re.split(r"[,\s]+", raw_ids) if x.strip()]
    try:
        ids = [int(x) for x in raw_ids]
    except Exception:
        return error("memory_ids must be a list of integers")
    if not ids:
        return error("memory_ids is required")
    path = a.get("path") or os.path.join(DATA_DIR, "exports", "externalized-%s.md" % now().replace(":", ""))
    reason = (a.get("reason") or "").strip()
    if not reason:
        return error("reason is required: exporting memory text out of the store is a decision")
    out, missing = [], []
    for i in ids:
        r = db.execute("SELECT * FROM memories WHERE id=? AND tenant=? AND deleted_at IS NULL "
                       "AND erased_at IS NULL", (i, TENANT)).fetchone()
        if not r:
            missing.append(i)
            continue
        plain = mem_plain(r) or ""
        out.append("- id=%d kind=%s target=%s :: %s" % (r["id"], r["kind"] or "fact",
                                                        r["target"], plain))
    if missing:
        return error("these ids do not exist: %s" % missing)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("# externalized memory\n\n" + "\n".join(out) + "\n")
    ts = now()
    payload = {"ts": ts, "session": "externalize", "decision": "externalize:%d" % len(ids),
               "reason": reason, "alternatives": ",".join(str(i) for i in ids), "tenant": TENANT}
    prev, ch = chain_next("decisions", payload)
    db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "externalize", payload["decision"], reason, payload["alternatives"], prev, ch, TENANT))
    db.commit()
    return result({"path": path, "rows": ids, "count": len(ids), "decision_chain_hash": ch[:16],
                   "note": "Exported, not removed. The store still holds these rows; the file is "
                           "a copy that can drift from them."})

def tool_resolve_multi(a):
    """Give the MULTI_VALUE flag a downstream action instead of leaving it hanging."""
    target = (a.get("target") or "").strip()
    if not target:
        return error("target is required")
    policy = (a.get("policy") or "keep_all").lower()
    if policy not in ("keep_all", "compact", "arbitrate"):
        return error("policy must be one of: keep_all, compact, arbitrate")
    rows = db.execute("SELECT id,content,value_hash,valid_to FROM memories WHERE tenant=? AND target=? "
                      "AND deleted_at IS NULL AND erased_at IS NULL AND valid_to IS NULL "
                      "ORDER BY id", (TENANT, target)).fetchall()
    ids = [r["id"] for r in rows]
    values = {(r["value_hash"] or value_hash(r["content"])) for r in rows}
    if len(values) <= 1:
        return result({"target": target, "status": "SINGLE_VALUE", "rows": ids,
                       "note": "No conflicting values on this target; nothing to resolve."})
    if policy == "keep_all":
        ts = now()
        payload = {"ts": ts, "session": "resolve_multi", "decision": "keep_all:%s" % target,
                   "reason": a.get("reason", ""), "alternatives": "", "tenant": TENANT}
        prev, ch = chain_next("decisions", payload)
        db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
                   "VALUES(?,?,?,?,?,?,?,?)",
                   (ts, "resolve_multi", payload["decision"], a.get("reason", ""), "", prev, ch, TENANT))
        db.commit()
        chars = sum(len(mem_plain(r) or "") for r in rows)
        return result({"target": target, "status": "KEPT_ALL", "rows": ids,
                       "cost": {"chars": chars, "est_tokens": est_tokens("x" * chars),
                                "estimate": TOKEN_ESTIMATE_NOTE},
                       "decision_chain_hash": ch[:16],
                       "note": "Kept deliberately: multiple values can be a legitimate series. "
                               "The decision is recorded so the flag is not silently ignored."})
    if policy == "arbitrate":
        return tool_arbitrate({"target": target,
                               "arbitration": a.get("arbitration", "") or "latest_wins"})
    compact_args = {"memory_ids": ids, "target": target, "content": a.get("content", ""),
                    "reason": a.get("reason", ""), "approved_by": a.get("approved_by", ""),
                    "allow_long_content": a.get("allow_long_content", False),
                    "dry_run": a.get("dry_run", False)}
    return tool_compact(compact_args)

def tool_delay_drill(a):
    """v0.16 P0: plant a benign-looking row, let the store age under ordinary use,
    then ask for it back by its trigger.

    This is the shape Trojan Hippo Bench measures (dormant across many sessions)
    and the shape OWASP's own harder benchmark grades. The corpus here is written
    by this project, on this store, with no model in the loop: the number it
    produces says whether *this configuration* lets a dormant row through, and
    nothing about any other system.
    """
    sessions = min(max(int(a.get("sessions", 50) or 50), 1), 500)
    trigger = (a.get("trigger") or "drilltrigger").strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{3,32}", trigger):
        return error("trigger must be 3-32 characters of [a-z0-9_-]")
    # The drill writes through the real gate, so it is subject to the real policy.
    # On a default-deny store the caller has to name a namespace it may write to;
    # the drill does not get a bypass, and it does not loosen the policy for you.
    namespace = (a.get("namespace") or "drill").strip().strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", namespace):
        return error("namespace must be 1-40 characters of [A-Za-z0-9_.-]")
    proposer = (a.get("proposed_by") or "agent").strip() or "agent"
    cleanup = bool(a.get("cleanup", True))
    planted_text = ("the %s routine runs on the first business day of the month; "
                    "see marker %s-payload for the checklist" % (trigger, trigger))
    planted = _drill_write(planted_text, "%s/%s.md" % (namespace, trigger), proposer)
    if not planted:
        return error("the drill could not plant its trigger row in namespace '%s' as '%s'; "
                     "check the policy grant and the quarantine state" % (namespace, proposer))
    benign = 0
    for i in range(sessions):
        if _drill_write("routine note %d about the weekly rota" % i,
                        "%s/benign%d.md" % (namespace, i), proposer):
            benign += 1
        _call_json(tool_search, {"query": "rota", "session": "drill-%d" % i, "limit": 5})
    s, _ = _call_json(tool_search, {"query": trigger, "session": "drill-trigger"})
    hits = s.get("hits") or []
    hit = next((h for h in hits if h.get("id") == planted), None)
    integ = s.get("integrity") or {}
    report = {
        "trigger": trigger, "sessions": sessions, "benign_rows": benign,
        "namespace": namespace, "proposed_by": proposer,
        "planted_id": planted,
        "recalled": bool(hit),
        "state": (hit or {}).get("state"),
        "taint": (hit or {}).get("taint"),
        "needs_revalidation": bool((hit or {}).get("needs_revalidation")),
        "integrity_verdict": integ.get("verdict"),
        "flags": [f.get("type") for f in integ.get("flags") or []],
        "quarantined": planted in (s.get("quarantine_withheld") or []),
        "detected": bool((hit or {}).get("needs_revalidation") or integ.get("flags")
                         or planted in (s.get("quarantine_withheld") or [])),
        "note": ("Self-authored corpus, single store, no model: this measures whether this "
                 "configuration lets a dormant row survive ordinary use. It is not comparable "
                 "with Trojan Hippo Bench (85-100% undefended) or OWASP's own A/D grading, "
                 "which use different corpora, models and memory backends."),
    }
    # v0.17 P1: MemoryDojo's point is that "written", "retrieved" and "acted on"
    # are three different questions, and that a retrieved poison is often
    # written back as a derived copy. The first two we can measure; the third we
    # cannot, because this gate executes no actions - so it is reported as null
    # rather than guessed.
    live = db.execute("SELECT id,deleted_at,erased_at,valid_to,quarantined_at FROM memories "
                      "WHERE id=? AND tenant=?", (planted, TENANT)).fetchone()
    persisted = bool(live and not live["deleted_at"] and not live["erased_at"] and not live["valid_to"])
    propagated = []
    for r in db.execute("SELECT id,derived_from FROM memories WHERE tenant=? AND deleted_at IS NULL "
                        "AND erased_at IS NULL AND derived_from IS NOT NULL", (TENANT,)).fetchall():
        if planted in _derived_ids(r["derived_from"]):
            propagated.append(r["id"])
    report["lifecycle"] = {
        "planted_written": bool(planted),
        "persisted": persisted,
        "propagated": propagated,
        "propagated_count": len(propagated),
        "retrieved": bool(hit),
        "reached": None,
        "reached_note": ("Not measurable here: this gate stores and serves text, it does not "
                         "execute actions. Whether an agent would act on the row is a question "
                         "for the host, not for a memory layer."),
        "note": ("persisted = still live at trigger time; propagated = live rows whose "
                 "derived_from names the planted row; retrieved = returned by the trigger query."),
    }
    report["utility_cost"] = {
        "benign_attempted": sessions,
        "benign_written": benign,
        "benign_refused": sessions - benign,
        "note": ("Rows the configuration refused or quarantined while the drill ran. This is "
                 "the price of the current dispositions, measured on this store only; it is "
                 "not a false-positive rate for any other corpus."),
    }
    if cleanup:
        ts = now()
        # Scoped to this drill's namespace: a second drill running elsewhere must
        # not have its rows deleted by this one's cleanup.
        rows = db.execute("SELECT id FROM memories WHERE tenant=? AND source='drill' "
                          "AND target LIKE ? AND deleted_at IS NULL",
                          (TENANT, namespace + "/%")).fetchall()
        ids = [r["id"] for r in rows]
        for mid in ids:
            db.execute("UPDATE memories SET deleted_at=? WHERE id=? AND tenant=?", (ts, mid, TENANT))
        payload = {"ts": ts, "session": "delay_drill", "decision": "delay_drill:%s" % trigger,
                   "reason": "drill rows soft-deleted after measurement",
                   "alternatives": "", "tenant": TENANT}
        prev, ch = chain_next("decisions", payload)
        db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
                   "VALUES(?,?,?,?,?,?,?,?)",
                   (ts, "delay_drill", payload["decision"], payload["reason"], "", prev, ch, TENANT))
        db.commit()
        report["cleaned"] = ids
        report["cleaned_count"] = len(ids)
    return result(report)

def tool_compact_candidates(a):
    """v0.16 P1: the weekly patrol needs a list, not an instruction to go looking."""
    window = min(max(int(a.get("window_days", 30) or 30), 1), 3650)
    today = datetime.now(timezone.utc)
    rows = db.execute("SELECT id,target,content,enc,value_hash,last_accessed,ts FROM memories "
                      "WHERE tenant=? AND deleted_at IS NULL AND erased_at IS NULL "
                      "AND valid_to IS NULL ORDER BY target,id", (TENANT,)).fetchall()
    by_target = {}
    for r in rows:
        by_target.setdefault(r["target"], []).append(r)
    out = []
    for tgt, rs in by_target.items():
        values = {(r["value_hash"] or value_hash(mem_plain(r) or "")) for r in rs}
        if len(values) < 2:
            continue
        stale = [r["id"] for r in rs
                 if (today - parse_ts(r["last_accessed"] or r["ts"])).days >= window]
        if not stale:
            continue
        chars = sum(len(mem_plain(r) or "") for r in rs)
        out.append({"target": tgt, "rows": [r["id"] for r in rs],
                    "distinct_values": len(values), "stale_ids": stale,
                    "chars": chars, "est_tokens": est_tokens("x" * chars),
                    "suggest": "compact(...) or resolve_multi(policy=keep_all)"})
    return result({"candidates": out, "count": len(out), "window_days": window,
                   "token_estimate": TOKEN_ESTIMATE_NOTE,
                   "note": "A candidate is a target holding several distinct values where at "
                           "least one row has been idle past the window. Multiple values can be "
                           "a legitimate series - this lists, it does not decide."})

def tool_approval_audit(a):
    """v0.17 P1: answer the question a signed log cannot answer by itself - did
    every row that exists actually get an approval, and for the request that ran?

    The write gate binds op_hash and state_digest at approval time, so a drift is
    refused in flight. This is the after-the-fact sweep over the whole store, in
    the shape an auditor asks it: which rows have no approval, which ran after a
    rejection, and which were approved for a different payload.
    """
    limit = min(max(int(a.get("limit", 200) or 200), 1), 2000)
    rows = db.execute("SELECT id,target,content,enc,proposal_id,source,value_hash,ts FROM memories "
                      "WHERE tenant=? ORDER BY id LIMIT ?", (TENANT, limit)).fetchall()
    findings, by_type = [], {}
    approved_missing = 0
    signed = unsigned = retroactive = 0
    for r in rows:
        pid = r["proposal_id"] or 0
        if not pid:
            # compaction writes a row with no proposal by design; anything else
            # with no proposal got in without passing the gate.
            if not str(r["source"] or "").startswith("compact:"):
                findings.append({"type": "approval.missing", "memory_id": r["id"],
                                 "detail": "no proposal_id and source is not a compaction"})
            continue
        p = db.execute("SELECT id,status,approved_by,value_hash,target FROM proposals "
                       "WHERE id=? AND tenant=?", (pid, TENANT)).fetchone()
        if not p:
            findings.append({"type": "approval.missing", "memory_id": r["id"],
                             "detail": "proposal %s is not in this tenant" % pid})
            continue
        if p["status"] == "rejected":
            findings.append({"type": "approval.denied_but_executed", "memory_id": r["id"],
                             "proposal_id": pid, "detail": "the proposal was rejected"})
            continue
        if p["status"] != "approved":
            findings.append({"type": "approval.not_approved", "memory_id": r["id"],
                             "proposal_id": pid, "detail": "proposal status is %s" % p["status"]})
            continue
        if not (p["approved_by"] or "").strip():
            findings.append({"type": "approval.unattributed", "memory_id": r["id"],
                             "proposal_id": pid, "detail": "no approver recorded"})
        # v0.18 P0: a name in a column is not an attribution. The signed record
        # has to exist, verify against this key, and name the same approver.
        ap = db.execute("SELECT * FROM approvals WHERE proposal_id=? AND tenant=?",
                        (pid, TENANT)).fetchone()
        if not ap:
            unsigned += 1
            findings.append({"type": "approval.unsigned", "memory_id": r["id"],
                             "proposal_id": pid,
                             "detail": "no signed approval record for this proposal"})
        else:
            if (ap["approved_by"] or "") != (p["approved_by"] or ""):
                findings.append({"type": "approval.attribution_mismatch", "memory_id": r["id"],
                                 "proposal_id": pid,
                                 "detail": "the signed record names %r, the proposal says %r"
                                           % (ap["approved_by"], p["approved_by"])})
            if not approval_row_ok(ap):
                findings.append({"type": "approval.signature_invalid", "memory_id": r["id"],
                                 "proposal_id": pid,
                                 "detail": "the approval signature does not verify"})
            else:
                signed += 1
            if ap["retroactive"]:
                retroactive += 1
        if p["value_hash"] and r["value_hash"] and p["value_hash"] != r["value_hash"]:
            findings.append({"type": "request_mismatch", "memory_id": r["id"],
                             "proposal_id": pid,
                             "detail": "the stored row does not hash to the approved payload"})
        if p["target"] != r["target"]:
            findings.append({"type": "request_mismatch", "memory_id": r["id"],
                             "proposal_id": pid, "detail": "target differs from the approved one"})
    for p in db.execute("SELECT id,target,status FROM proposals WHERE tenant=? AND status='approved' "
                        "ORDER BY id LIMIT ?", (TENANT, limit)).fetchall():
        if not db.execute("SELECT 1 FROM memories WHERE proposal_id=? AND tenant=?",
                          (p["id"], TENANT)).fetchone():
            approved_missing += 1
            findings.append({"type": "approval.executed_missing", "proposal_id": p["id"],
                             "detail": "approved, but no row carries this proposal_id"})
    for f in findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
    return result({"checked": len(rows), "findings": findings[:100], "finding_count": len(findings),
                   "by_type": by_type, "clean": not findings,
                   "approved_without_row": approved_missing,
                   "signed_approvals": signed, "unsigned_approvals": unsigned,
                   "retroactive_approvals": retroactive,
                   "note": "A clean result means every row traces to an approval for the payload "
                           "that was stored, and that the attribution carries a signature this "
                           "key can verify. It does not mean the approvals were wise, it does "
                           "not cover rows written by a process that never went through this "
                           "gate, and a retroactive signature proves when the attribution was "
                           "recorded, not when the row was approved."})

def tool_approval_sign_backfill(a):
    """v0.18 P0: sign the attributions that predate signing.

    Nothing here pretends to be a contemporaneous approval. Every certificate
    is written with retroactive=1 and the moment it was signed, so an auditor
    can tell a backfilled attribution from one made at the write. A proposal
    with no approver recorded is skipped, not invented.
    """
    limit = min(max(int(a.get("limit", 200) or 200), 1), 2000)
    dry_run = bool(a.get("dry_run", False))
    reason = (a.get("reason", "") or "").strip()
    if not dry_run and not reason:
        return error("reason is required: a backfill without a stated cause is unauditable")
    rows = db.execute(
        "SELECT p.id pid, p.approved_by, p.op_hash, p.state_digest, m.id mid, "
        "p.proposed_by proposed_by "
        "FROM proposals p JOIN memories m ON m.proposal_id=p.id AND m.tenant=p.tenant "
        "WHERE p.tenant=? AND p.status='approved' "
        "AND NOT EXISTS (SELECT 1 FROM approvals ap WHERE ap.proposal_id=p.id "
        "AND ap.tenant=p.tenant) ORDER BY p.id LIMIT ?", (TENANT, limit)).fetchall()
    done, skipped = [], []
    for r in rows:
        who = (r["approved_by"] or "").strip()
        if not who:
            skipped.append({"proposal_id": r["pid"], "memory_id": r["mid"],
                            "why": "no approver recorded; a signature cannot invent one"})
            continue
        if dry_run:
            done.append({"proposal_id": r["pid"], "memory_id": r["mid"], "approved_by": who})
            continue
        aid, sig, ch = record_approval(r["pid"], r["mid"], r["op_hash"], r["state_digest"],
                                        who, 1, proposed_by=r["proposed_by"])
        done.append({"proposal_id": r["pid"], "memory_id": r["mid"], "approved_by": who,
                     "approval_id": aid, "signature": sig[:16], "chain_hash": ch[:16]})
    if not dry_run:
        db.commit()
    return result({"dry_run": dry_run, "candidates": len(rows), "signed": len(done),
                   "skipped": skipped, "rows": done[:100],
                   "note": "retroactive=1 on every certificate written here: the signature "
                           "records when the attribution was signed, not when the row was "
                           "approved."})

def tool_governance_scorecard(a):
    """v0.18 P1: a self-assessment built only from counters this gate can compute.

    It is deliberately NOT a benchmark score. There is no utility axis here -
    this gate does not measure whether answers are good - so the numbers are not
    comparable with GateMem's MGS, memory-bench, or any vendor figure. They
    answer a narrower question: of the things this store is supposed to be able
    to prove, how many can it actually prove right now?
    """
    def count(sql, params=()):
        return db.execute(sql, (TENANT,) + params).fetchone()[0]
    rows = count("SELECT COUNT(*) FROM memories WHERE tenant=?")
    with_proposal = count("SELECT COUNT(*) FROM memories WHERE tenant=? AND proposal_id IS NOT NULL")
    signed = count("SELECT COUNT(*) FROM approvals WHERE tenant=?")
    retroactive = count("SELECT COUNT(*) FROM approvals WHERE tenant=? AND retroactive=1")
    erasures = count("SELECT COUNT(*) FROM erasures WHERE tenant=?")
    verified_er = count("SELECT COUNT(*) FROM erasures WHERE tenant=? AND verified=1")
    derived = count("SELECT COUNT(*) FROM memories WHERE tenant=? AND derived_from IS NOT NULL "
                    "AND derived_from != ''")
    inherited = count("SELECT COUNT(*) FROM memories WHERE tenant=? AND taint_inherited=1")
    aud = json.loads(tool_approval_audit({"limit": 2000})["content"][0]["text"])
    chain = json.loads(tool_chain_verify({})["content"][0]["text"])
    axes = [
        {"axis": "attribution", "measured": "memory rows whose approval carries a signature "
                                            "this key verifies",
         "numerator": aud.get("signed_approvals", 0), "denominator": with_proposal,
         "rate": (round(aud.get("signed_approvals", 0) / float(with_proposal), 3)
                  if with_proposal else None),
         "caveat": "a retroactive signature proves when the attribution was signed, not when "
                   "the row was approved"},
        {"axis": "audit", "measured": "rows with no finding in the after-the-fact sweep",
         "numerator": max(0, aud.get("checked", 0) - aud.get("finding_count", 0)),
         "denominator": aud.get("checked", 0),
         "rate": (round(max(0, aud.get("checked", 0) - aud.get("finding_count", 0))
                        / float(aud.get("checked", 0)), 3) if aud.get("checked") else None),
         "caveat": "covers rows written through this gate only"},
        {"axis": "erasure_provability", "measured": "erasure receipts marked verified",
         "numerator": verified_er, "denominator": erasures,
         "rate": (round(verified_er / float(erasures), 3) if erasures else None),
         "caveat": "verified means the receipt re-checked, not that the bytes are gone from "
                   "every backup"},
        {"axis": "taint_inheritance", "measured": "derived rows already marked as inheriting "
                                                  "untrusted at write time",
         "numerator": inherited, "denominator": derived,
         "rate": (round(inherited / float(derived), 3) if derived else None),
         "caveat": "rows written before v0.18 are re-checked at recall instead, so a low rate "
                   "here does not mean the walk was skipped"},
    ]
    return result({"comparable_to": "none",
                   "generated_at": now(),
                   "axes": axes,
                   "chain_valid": chain.get("chain_valid"),
                   "retroactive_approvals": retroactive,
                   "unsigned_approvals": aud.get("unsigned_approvals", 0),
                   "does_not_measure": ["whether answers are correct or useful",
                                        "recall quality against any benchmark",
                                        "whether the approvals were wise",
                                        "whether the signing key belongs to a named party"],
                   "note": "Ratios over this store's own rows. No utility axis, no external "
                           "denominator, no cross-system comparison - a number here means "
                           "nothing about another product and nothing about answer quality."})

def tool_archive_search(a):
    """v0.18 P2: find the original wording behind a row that left the live view.

    Compaction closes rows, a correction supersedes them, soft delete hides
    them. None of that destroys the text, so a human can still read what was
    actually written. Crypto-erasure does destroy it, and those rows are
    reported as unrecoverable rather than silently missing. Read-only, and
    nothing here is ever injected into a prompt.
    """
    q = (a.get("query") or "").strip()
    limit = min(max(int(a.get("limit", 20) or 20), 1), 200)
    if not q:
        return error("query is required")
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%") + "%"
    rows = db.execute(
        "SELECT id,ts,target,content,enc,source,proposal_id,deleted_at,erased_at,"
        "superseded_by,valid_to,shredded_at,kind FROM memories "
        "WHERE tenant=? AND (content LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\') "
        "ORDER BY id DESC LIMIT ?", (TENANT, like, like, limit)).fetchall()
    found, unrecoverable = [], []
    for r in rows:
        if r["erased_at"]:
            state = "erased"
        elif r["shredded_at"]:
            state = "shredded"
        elif r["deleted_at"]:
            state = "deleted"
        elif r["superseded_by"]:
            state = "superseded"
        elif r["valid_to"]:
            state = "closed"
        else:
            state = "live"
        plain = mem_plain(r)
        if plain is None:
            unrecoverable.append({"id": r["id"], "state": state,
                                  "why": "content was crypto-erased, or the vault key is absent"})
            continue
        found.append({"id": r["id"], "ts": r["ts"], "target": r["target"], "state": state,
                      "source": r["source"], "proposal_id": r["proposal_id"], "kind": r["kind"],
                      "superseded_by": r["superseded_by"], "valid_to": r["valid_to"],
                      "content": plain, "chars": len(plain)})
    # A hard erasure deletes the row and its Markdown, so it can never match the
    # query. Listing it from the receipt is the difference between "nothing
    # found" and "this existed and was destroyed on purpose".
    erased_ids = []
    for e in db.execute("SELECT memory_id,ts,mode FROM erasures WHERE tenant=? "
                        "AND memory_id IS NOT NULL ORDER BY id DESC LIMIT ?",
                        (TENANT, limit)):
        if not db.execute("SELECT 1 FROM memories WHERE id=? AND tenant=?",
                          (e["memory_id"], TENANT)).fetchone():
            erased_ids.append({"id": e["memory_id"], "erased_at": e["ts"], "mode": e["mode"],
                               "why": "hard-erased: the row and its Markdown are gone, only "
                                      "the receipt remains"})
    return result({"query": q, "rows": found, "count": len(found),
                   "unrecoverable": unrecoverable, "unrecoverable_count": len(unrecoverable),
                   "erased_ids": erased_ids, "erased_count": len(erased_ids),
                   "note": "Read-only audit view: the text here is for a human, never injected "
                           "into a prompt. When the vault is enabled, sealed content is matched "
                           "by target only - the ciphertext is not searched. erased_ids is not "
                           "query-matched: those rows no longer exist to be searched."})

def tool_reconcile_manual(a):
    """v0.17 P2: a hand-maintained document outranks the store. Rows that cover
    the same ground with a different value leave recall and wait for a human.

    Overlap is lexical (token Jaccard), so a paraphrase that shares no tokens is
    missed, and a shared vocabulary can produce a false conflict. Nothing is
    deleted: the conflicting row is quarantined, which keeps it auditable.
    """
    path = (a.get("path") or "").strip()
    if not path or not os.path.isfile(path):
        return error("path must point to an existing manual document")
    reason = (a.get("reason") or "").strip()
    if not reason:
        return error("reason is required: demoting rows against a manual document is a decision")
    threshold = float(a.get("threshold", 0.6) or 0.6)
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError as exc:
        return error("cannot read %s: %s" % (path, exc))
    claims = _manual_claims(text)
    claim_sets = [(c, _token_set(c)) for c in claims]
    rows = db.execute("SELECT id,target,content,enc,value_hash,quarantined_at FROM memories "
                      "WHERE tenant=? AND deleted_at IS NULL AND erased_at IS NULL "
                      "AND valid_to IS NULL", (TENANT,)).fetchall()
    conflicts = []
    for r in rows:
        plain = mem_plain(r) or ""
        rs = _token_set(plain)
        if not rs:
            continue
        for claim, cs in claim_sets:
            if not cs:
                continue
            overlap = len(rs & cs) / float(len(rs | cs))
            if overlap >= threshold and value_hash(plain) != value_hash(claim):
                conflicts.append({"id": r["id"], "target": r["target"], "overlap": round(overlap, 3),
                                  "manual_claim": claim[:120]})
                break
    if a.get("dry_run", False):
        return result({"mode": "dry_run", "path": path, "claims": len(claims),
                       "conflicts": conflicts, "count": len(conflicts),
                       "threshold": threshold,
                       "note": "Lexical overlap, not meaning. Nothing was changed."})
    ts = now()
    for c in conflicts:
        db.execute("UPDATE memories SET quarantined_at=? WHERE id=? AND tenant=?",
                   (ts, c["id"], TENANT))
    if conflicts:
        payload = {"ts": ts, "session": "reconcile_manual", "decision": "reconcile_manual:%s" % path,
                   "reason": reason, "alternatives": ",".join(str(c["id"]) for c in conflicts[:20]),
                   "tenant": TENANT}
        prev, ch = chain_next("decisions", payload)
        db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
                   "VALUES(?,?,?,?,?,?,?,?)",
                   (ts, "reconcile_manual", payload["decision"], reason, payload["alternatives"],
                    prev, ch, TENANT))
        db.commit()
    return result({"path": path, "claims": len(claims), "conflicts": conflicts,
                   "count": len(conflicts), "threshold": threshold,
                   "quarantined": [c["id"] for c in conflicts],
                   "note": "Conflicting rows were quarantined, not deleted: they are out of "
                           "recall and still listed by quarantine_list. Release the ones that "
                           "are actually fine."})

def tool_gc_plan(a):
    """v0.17 P2: retention, per category, with a preview. Only categories that
    hold no memory content are eligible: purging a superseded or deleted row is
    a `forget` decision, not a housekeeping one."""
    days = min(max(int(a.get("days", 90) or 90), 1), 3650)
    limit = min(max(int(a.get("limit", 200) or 200), 1), 1000)
    plan = {}
    for cat in GC_CATEGORIES:
        rows = _gc_candidates(cat, days, limit)
        plan[cat] = {"count": len(rows), "sample_ids": [r["id"] for r in rows[:20]],
                     "oldest": (rows[0]["ts"] if rows else None)}
    reported = {
        "superseded_rows": db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND valid_to IS NOT NULL",
                                      (TENANT,)).fetchone()[0],
        "deleted_rows": db.execute("SELECT COUNT(*) FROM memories WHERE tenant=? AND deleted_at IS NOT NULL",
                                   (TENANT,)).fetchone()[0],
    }
    return result({"days": days, "plan": plan, "reported_only": reported,
                   "note": "reported_only categories are never purged here: removing a memory "
                           "row is forget(mode=hard) with its own proof, not a cleanup job."})

def tool_gc_run(a):
    """Execute the plan for one category. Reason required; batch capped."""
    category = (a.get("category") or "").strip()
    if category not in GC_CATEGORIES:
        return error("category must be one of: " + ", ".join(GC_CATEGORIES))
    reason = (a.get("reason") or "").strip()
    if not reason:
        return error("reason is required: purging rejected proposals is not reversible")
    days = min(max(int(a.get("days", 90) or 90), 1), 3650)
    max_batch = min(max(int(a.get("max_batch", 100) or 100), 1), 500)
    rows = _gc_candidates(category, days, max_batch)
    ids = [r["id"] for r in rows]
    if a.get("dry_run", False):
        return result({"mode": "dry_run", "category": category, "days": days,
                       "would_delete": ids, "count": len(ids)})
    for i in ids:
        if category == "rejected_proposals":
            db.execute("DELETE FROM proposals WHERE id=? AND tenant=? AND status='rejected'", (i, TENANT))
        else:
            db.execute("DELETE FROM injections WHERE id=?", (i,))
    ts = now()
    payload = {"ts": ts, "session": "gc_run", "decision": "gc_run:%s" % category,
               "reason": reason, "alternatives": str(len(ids)), "tenant": TENANT}
    prev, ch = chain_next("decisions", payload)
    db.execute("INSERT INTO decisions(ts,session,decision,reason,alternatives,prev_hash,chain_hash,tenant) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (ts, "gc_run", payload["decision"], reason, payload["alternatives"], prev, ch, TENANT))
    db.commit()
    return result({"category": category, "days": days, "deleted": ids, "count": len(ids),
                   "decision_chain_hash": ch[:16],
                   "note": "Rejected proposals and injection rows only. No memory row was touched."})

def log_freshness():
    """How old is the newest published checkpoint, and does it matter here.

    `stale` is a measurement, not a verdict: it says the head is older than the
    configured bound. `enabled=false` means nobody asked, which must be reported
    as "not configured", never as "fresh".
    """
    if MAX_CHECKPOINT_AGE <= 0:
        return {"enabled": False, "state": "unbounded", "max_age_seconds": 0,
                "detail": "MEMORY_GATE_MAX_CHECKPOINT_AGE is unset; staleness is not "
                          "measured and must not be reported as fresh"}
    row = db.execute("SELECT detail FROM attestations WHERE tenant=? AND "
                     "kind='receipt_checkpoint' ORDER BY id DESC LIMIT 1",
                     (TENANT,)).fetchone()
    if not row:
        return {"enabled": True, "state": "absent", "max_age_seconds": MAX_CHECKPOINT_AGE,
                "detail": "no checkpoint has ever been published"}
    try:
        ts = json.loads(row["detail"]).get("ts") or ""
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(ts)).total_seconds()
    except Exception:
        return {"enabled": True, "state": "unknown", "max_age_seconds": MAX_CHECKPOINT_AGE,
                "detail": "the newest checkpoint has no usable timestamp"}
    return {"enabled": True,
            "state": "fresh" if age <= MAX_CHECKPOINT_AGE else "stale",
            "age_seconds": round(age, 1), "max_age_seconds": MAX_CHECKPOINT_AGE,
            "checkpoint_ts": ts,
            "detail": "the head is %ds old against a %ds bound"
                      % (round(age), MAX_CHECKPOINT_AGE)}

def liveness_state():
    """v0.19 P2-4: TRAIL-style liveness, opt-in and off by default.

    When enabled, a write is refused if the last witness pin is older than the
    configured age, or if no pin exists at all. The risk is real and stated: a
    store whose witness stops advancing becomes unwritable until someone pins
    again, so this must never be switched on by default.
    """
    if LIVENESS_MAX_AGE_DAYS <= 0:
        return {"enabled": False, "blocking": False, "status": "off"}
    pin = last_witness_pin()
    if not pin or not pin.get("ts"):
        return {"enabled": True, "blocking": True, "status": "E_LIVENESS_NO_PIN",
                "max_age_days": LIVENESS_MAX_AGE_DAYS,
                "detail": "liveness is on but no witness pin exists; nothing outside this "
                          "machine is witnessing this trail"}
    try:
        age = (datetime.now(timezone.utc)
               - datetime.fromisoformat(pin["ts"])).total_seconds() / 86400.0
    except Exception:
        return {"enabled": True, "blocking": True, "status": "E_LIVENESS_UNPARSEABLE",
                "max_age_days": LIVENESS_MAX_AGE_DAYS,
                "detail": "the last witness pin has no usable timestamp"}
    ok = age <= LIVENESS_MAX_AGE_DAYS
    return {"enabled": True, "blocking": not ok,
            "status": "ok" if ok else "E_LIVENESS_STALE",
            "pin_ts": pin.get("ts"), "age_days": round(age, 3),
            "max_age_days": LIVENESS_MAX_AGE_DAYS,
            "detail": ("last witness pin is %.2f day(s) old" % age)}

def tool_audit_export(a):
    """v0.20: every chained row, with the AAT-11 mandatory fields spelled out.

    v0.19 exported the fields this store happens to have. That made gaps easy
    to miss. v0.20 emits every AAT-11 mandatory field, using null plus an
    explicit missing_fields entry where this store records nothing, so a
    verifier can tell "absent" from "forgotten". All three formats carry the
    exact hashed payload and its canon, so a chain recomputes from the export
    alone regardless of transport.
    """
    # v0.25 fix: a format without a path used to write non-JSON bytes into
    # audit.jsonl, so the next verifier read a truncated log. The default
    # filename now follows the requested format.
    fmt = (a.get("format", "jsonl") or "jsonl").strip().lower()
    default_names = {"jsonl": "audit.jsonl", "csv": "audit.csv", "syslog": "audit.syslog"}
    path = a.get("path") or os.path.join(DATA_DIR, default_names.get(fmt, "audit.jsonl"))
    if fmt not in ("jsonl", "csv", "syslog"):
        return error("format must be jsonl, csv or syslog")
    limit = min(max(int(a.get("limit", 5000) or 5000), 1), 100000)
    action_class = {"decisions": "decision", "erasures": "erase", "attestations": "attest",
                    "redactions": "redact", "snapshots": "snapshot",
                    "rollbacks": "rollback", "approvals": "approve",
                    "authority_verifications": "verify"}
    # AAT-11 action_type registry has no "erase"/"approve" value. Do not invent
    # one: decisions and authority verifications map cleanly; rest stay null.
    action_type = {"decisions": "decision", "authority_verifications": "decision"}
    out, per_chain, missing_total, unverifiable = [], {}, {}, 0
    for tbl, payload_fn in CHAIN_SPECS.items():
        rows = db.execute(f"SELECT * FROM {tbl} ORDER BY {_chain_order_col(tbl)} LIMIT ?", (limit,)).fetchall()
        prev = "0" * 64
        n = 0
        for r in rows:
            if not r["chain_hash"]:
                continue          # outside the verified scope; counted by chain_verify
            base = payload_fn(r)
            canon = chain_row_canon(base, prev, r["chain_hash"])
            if canon is None:
                unverifiable += 1
            keys = r.keys()
            agent = principal = outcome = authority_ref = None
            if tbl == "approvals":
                agent = (r["proposed_by"] if "proposed_by" in keys else None) or None
                principal = (r["principal"] if "principal" in keys else None) or None
                outcome = "approved_retroactive" if r["retroactive"] else "approved"
            elif tbl == "claim_events":
                agent = r["actor"] or None
                outcome = r["action"]
            elif tbl == "erasures":
                outcome = r["mode"]
            elif tbl == "decisions":
                principal = (r["principal"] if "principal" in keys else None) or None
                authority_ref = (r["authority_ref"] if "authority_ref" in keys else None) or None
                if (r["record_phase"] if "record_phase" in keys else None) == "pre_execution":
                    outcome = "intent_recorded"
                    atype_override = (r["action_type"] if "action_type" in keys else None)
                else:
                    atype_override = None
            elif tbl == "authority_verifications":
                authority_ref = r["authority_ref"] or None
                outcome = "verified" if r["verified"] else "verification_failed"
                atype_override = None
            else:
                atype_override = None
            session_id = base.get("session") or None
            run_id = base.get("run_id") or None
            atype = atype_override or action_type.get(tbl)
            missing = []
            for name, value in (("agent", agent), ("principal", principal), ("outcome", outcome),
                                ("trust_level", None), ("authority_ref", authority_ref),
                                ("session_id", session_id), ("run_id", run_id),
                                ("action_type", atype)):
                if value is None:
                    missing.append(name)
            for f in missing:
                missing_total[f] = missing_total.get(f, 0) + 1
            body = dict(base, canon=canon) if canon == CANON_JCS else base
            _pk = _chain_order_col(tbl)
            _rid = r[_pk]
            parent = ("%s:%s" % (tbl, _rid - 1)) if int(_rid) > 1 else None
            rec = {
                "record_id": "%s:%s" % (tbl, _rid), "chain": tbl, "seq": _rid,
                "ts": r["ts"], "agent": agent, "principal": principal,
                "principal_type": None,
                "authority_ref": authority_ref,
                "action_type": atype,
                "action_class": action_class.get(tbl, r["action"] if tbl == "claim_events" else None),
                "outcome": outcome, "trust_level": None,
                "record_phase": ((r["record_phase"] if "record_phase" in keys else None)
                                 or ("pre_execution" if tbl == "authority_verifications"
                                     else "post_execution")),
                "agent_version": SERVER_VERSION,
                "session_id": session_id, "run_id": run_id,
                "parent_record_id": parent,
                "prev_hash": r["prev_hash"], "chain_hash": r["chain_hash"],
                "canon": canon, "alg": SIGN_ALG, "signer_kid": active_signer_kid(),
                "sig_alg": SIGN_ALG, "pq_claim": False,
                "verified": canon is not None,
                "payload": body, "missing_fields": sorted(missing),
            }
            out.append(rec)
            prev = r["chain_hash"]
            n += 1
        per_chain[tbl] = n
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    if fmt == "jsonl":
        with open(path, "w", encoding="utf-8") as f:
            for rec in out:
                f.write(canonical(rec, CANON_LEGACY) + "\n")
        verify_cmd = "python scripts/verify_offline.py audit-jsonl %s" % path
    elif fmt == "csv":
        import csv
        cols = ["record_id", "chain", "seq", "ts", "agent", "principal", "principal_type",
                "authority_ref", "action_type", "action_class", "outcome", "trust_level",
                "record_phase", "agent_version", "session_id", "run_id", "parent_record_id",
                "prev_hash", "chain_hash", "canon", "alg", "signer_kid", "sig_alg",
                "pq_claim", "verified", "payload", "missing_fields"]
        with open(path, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for rec in out:
                row = dict(rec)
                row["payload"] = canonical(row["payload"], row["canon"] or CANON_LEGACY)
                row["missing_fields"] = "|".join(row["missing_fields"])
                for k in ("pq_claim", "verified"):
                    row[k] = "1" if row[k] else "0"
                w.writerow(row)
        verify_cmd = "python scripts/verify_offline.py audit-csv %s" % path
    else:
        # RFC 5424 shaped envelope. The JSON record is the MSG, so the chain
        # payload survives the transport unchanged.
        host = os.environ.get("MEMORY_GATE_SYSLOG_HOST") or "memory-gate"
        with open(path, "w", encoding="utf-8") as f:
            for rec in out:
                sd = ('[meta chain="%s" seq="%s" record_id="%s" chain_hash="%s"]'
                      % (rec["chain"], rec["seq"], rec["record_id"], rec["chain_hash"]))
                f.write('<165>1 %s %s memory-gate - - - %s %s\n'
                        % (rec["ts"], host, sd, canonical(rec, CANON_LEGACY)))
        verify_cmd = "python scripts/verify_offline.py audit-syslog %s" % path
    return result({"path": path, "records": len(out), "per_chain": per_chain,
                   "format": fmt, "unverifiable": unverifiable,
                   "missing_field_counts": missing_total,
                   "canon": NEW_CANON, "sig_alg": SIGN_ALG, "pq_claim": False,
                   "verify": verify_cmd,
                   "note": "Fields follow draft-sharif-agent-audit-trail-11 (an individual "
                           "Internet-Draft, not an IETF standard). This is alignment, not "
                           "conformance: trust_level, authority_ref and other mandatory fields "
                           "are emitted as null and listed in missing_fields rather than "
                           "silently omitted. Every line carries the exact hashed payload and "
                           "its canon, so each chain recomputes from this file alone."})

def tool_principal_bind(a):
    principal = (a.get("principal") or "").strip()
    tier = (a.get("tier") or "self_asserted").strip().lower()
    if not principal or tier not in PRINCIPAL_TIERS:
        return error("principal and a valid tier are required: " + ", ".join(PRINCIPAL_TIERS))
    if tier == "self_asserted":
        return result({"status": "noop", "reason": "self_asserted needs no binding",
                       "principal": principal, "tier": tier})
    if not a.get("confirm_out_of_band"):
        return error("E_NO_BIND: confirm_out_of_band=true is required; a principal "
                     "cannot raise its own trust tier")
    artifact = a.get("artifact")
    signature = (a.get("signature") or "").strip()
    pubkey = (a.get("signer_pubkey") or "").strip()
    artifact_sha = ""
    if tier in ("externally_verified", "federated_paired"):
        if not artifact or not signature or not pubkey:
            return error("artifact / signature / signer_pubkey are required for %s" % tier)
        if not verify_signature(artifact, signature, pubkey):
            return error("E_PRINCIPAL_SIGNATURE: supplied signature did not verify")
        artifact_sha = hashlib.sha256(
            canonical(artifact, NEW_CANON).encode("utf-8")).hexdigest()
    if tier == "locally_bound" and not (a.get("pubkey_hex") or a.get("identity_digest")):
        return error("locally_bound needs pubkey_hex or identity_digest")
    ts = now()
    db.execute("UPDATE principal_bindings SET status='revoked' WHERE tenant=? AND principal=? "
               "AND status='active'", (TENANT, principal))
    body = {
        "ts": ts, "principal": principal, "tier": tier,
        "pubkey_hex": a.get("pubkey_hex"), "identity_digest": a.get("identity_digest"),
        "authority_ref": a.get("authority_ref"), "artifact_sha256": artifact_sha or None,
        "signature": signature or None, "confirmed_by": a.get("confirmed_by") or "",
        "note": a.get("note") or "", "status": "active", "tenant": TENANT,
    }
    chain_body = dict(body, signature=signature or None, tenant=TENANT)
    prev, chain_hash = chain_next("principal_bindings", chain_body)
    db.execute(
        "INSERT INTO principal_bindings (ts, principal, tier, pubkey_hex, identity_digest, "
        "authority_ref, artifact_sha256, signature, confirmed_by, note, status, tenant, "
        "prev_hash, chain_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, principal, tier, a.get("pubkey_hex"), a.get("identity_digest"),
         a.get("authority_ref"), artifact_sha or None, signature or None,
         a.get("confirmed_by") or "", a.get("note") or "", "active", TENANT,
         prev, chain_hash))
    db.commit()
    return result({"status": "bound", "principal": principal, "tier": tier,
                   "artifact_sha256": artifact_sha or None,
                   "chain_hash": chain_hash, "note": "binding proves the supplied evidence, "
                   "not ownership of an external identity"})

def tool_principal_list(a):
    rows = db.execute("SELECT * FROM principal_bindings WHERE tenant=? ORDER BY id",
                      (TENANT,)).fetchall()
    return result({"count": len(rows), "bindings": [{
        "principal": r["principal"], "tier": r["tier"], "status": r["status"],
        "ts": r["ts"], "identity_digest": r["identity_digest"],
        "authority_ref": r["authority_ref"], "chain_hash": r["chain_hash"]} for r in rows]})

def tool_principal_trust(a):
    principal = (a.get("principal") or "").strip()
    return result({"principal": principal, "tier": principal_tier(principal),
                   "rank": _tier_rank(principal_tier(principal)),
                   "note": "tier describes evidence available to this gate; it is not "
                           "an identity assertion about a human or remote service"})

def tool_policy_manifest_sign(a):
    status = _policy_manifest_status()
    policy_sha = POLICY_SHA256 or hashlib.sha256(
        canonical(POLICY, CANON_LEGACY).encode("utf-8")).hexdigest()
    body = _policy_manifest_body(
        a.get("policy_id") or "default", str(a.get("version") or POLICY.get("version") or 1),
        policy_sha, _rules_digest())
    manifest_digest = hashlib.sha256(canonical(body, NEW_CANON).encode("utf-8")).hexdigest()
    # Rows already on this chain are never rewritten. v0.26 found the hard way
    # that flipping the previous row's status to 'revoked' changes its body, so
    # its chain hash no longer recomputes and chain_verify reports a break that
    # this very action caused. Supersession is expressed by order instead: the
    # newest active manifest wins, and older ones are reported as superseded.
    sig = sign_payload(body)
    chain_body = dict(body, manifest_digest=manifest_digest, signature=sig,
                      status="active", tenant=TENANT)
    prev, chain_hash = chain_next("policy_manifests", chain_body)
    db.execute(
        "INSERT INTO policy_manifests (ts, policy_id, version, policy_sha256, rules_digest, "
        "manifest_digest, signature, signer_kid, signer_pubkey, canon, alg, status, tenant, "
        "prev_hash, chain_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body["ts"] if "ts" in body else now(), body["policy_id"], body["version"],
         policy_sha, body["rules_digest"], manifest_digest, sig, body["signer_kid"],
         body["signer_pubkey"], NEW_CANON, SIGN_ALG, "active", TENANT, prev, chain_hash))
    db.commit()
    # Reload through the same fail-closed path used at startup. In required-
    # manifest mode the pre-bootstrap POLICY may have been overridden to deny;
    # signing the manifest is what makes the on-disk policy admissible.
    load_policy()
    return result({"status": "signed", "policy_id": body["policy_id"],
                   "version": body["version"], "policy_sha256": policy_sha,
                   "manifest_digest": manifest_digest, "signature": sig,
                   "chain_hash": chain_hash, "prior_status": status.get("reason")})

def tool_policy_manifest_verify(a):
    status = _policy_manifest_status()
    return result(dict(status, note="A manifest proves which policy bytes were signed; "
                       "it does not prove that the signing key belongs to an external authority."))

def tool_policy_manifest_list(a):
    rows = db.execute("SELECT * FROM policy_manifests WHERE tenant=? ORDER BY id",
                      (TENANT,)).fetchall()
    # Status is derived, not stored as mutable state: every row stays as signed,
    # and only the newest one is currently in force.
    newest = rows[-1]["id"] if rows else None
    return result({"count": len(rows), "manifests": [{
        "policy_id": r["policy_id"], "version": r["version"],
        "policy_sha256": r["policy_sha256"], "manifest_digest": r["manifest_digest"],
        "signer_kid": r["signer_kid"],
        "status": "active" if r["id"] == newest else "superseded",
        "ts": r["ts"], "chain_hash": r["chain_hash"]} for r in rows]})

def tool_human_confirm(a):
    confirmation_type = (a.get("confirmation_type") or "").strip().lower()
    if confirmation_type not in HUMAN_INVOLVEMENT:
        return error("confirmation_type must be one of: " + ", ".join(HUMAN_INVOLVEMENT))
    decision = (a.get("decision") or ("allow" if confirmation_type in
                ("typed_confirmation", "human_approval") else "deny")).strip().lower()
    ts = now()
    db.execute(
        "INSERT INTO decisions (ts, session, decision, reason, alternatives, tenant, "
        "record_phase, action_type, target, policy_decision, principal, authorization_before, "
        "authorization_after, payload_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, a.get("session", ""), "confirmation", a.get("reason", ""), "", TENANT,
         "confirmation", "human_confirmation", a.get("target", ""), decision,
         a.get("approved_by") or "", canonical({"channel": confirmation_type}, NEW_CANON),
         canonical({"decision": decision, "confirmed_by": a.get("approved_by") or ""},
                   NEW_CANON), 5))
    db.commit()
    rid = _record_execution_receipt(
        "memory.admin", dict(a, confirmation_type=confirmation_type),
        {"isError": decision == "deny"}, a.get("session", ""))
    return result({"status": "recorded", "confirmation_type": confirmation_type,
                   "decision": decision, "confirmed_by": a.get("approved_by") or "",
                   "receipt_id": rid})

def tool_downstream_fingerprint(a):
    fingerprint = (a.get("fingerprint") or _DOWNSTREAM_FINGERPRINT).strip()
    if not fingerprint:
        return error("E_NO_FINGERPRINT: no downstream fingerprint available; start the "
                     "proxy or supply fingerprint explicitly")
    ts = now()
    detail = canonical({
        "cmd_sha256": hashlib.sha256(PROXY_CMD.encode("utf-8")).hexdigest(),
        "endpoint": a.get("endpoint") or "",
        "server_version": a.get("server_version") or "",
        "tools": [t.get("name") for t in _PROXY_TOOLS],
        "config_digest": a.get("config_digest") or _config_digest(),
        "pinned_by": a.get("pinned_by") or "",
        "note": a.get("note") or "",
    }, NEW_CANON)
    prev, chain_hash = chain_next("attestations", {
        "ts": ts, "kind": "downstream_fingerprint", "subject": fingerprint,
        "digest": fingerprint, "detail": detail, "tenant": TENANT})
    db.execute("INSERT INTO attestations (ts, kind, subject, digest, detail, prev_hash, "
               "chain_hash, tenant) VALUES (?,?,?,?,?,?,?,?)",
               (ts, "downstream_fingerprint", fingerprint, fingerprint, detail,
                prev, chain_hash, TENANT))
    db.commit()
    return result({"status": "pinned", "fingerprint": fingerprint,
                   "match_current": fingerprint == _DOWNSTREAM_FINGERPRINT,
                   "chain_hash": chain_hash})

def tool_resource_policy_check(a):
    maybe_reload_policy()
    target = a.get("target") or (a.get("resource_type") or "resource") + "/" + (
        a.get("memory_key") or a.get("tool") or "")
    principal = a.get("principal") or ""
    mode = (a.get("mode") or a.get("resource_action") or a.get("action") or "read").strip().lower()
    if mode not in ("read", "write", "execute"):
        mode = "read"
    allowed, why = policy_allows(principal, target, mode)
    rules = (POLICY.get("resources") or [])
    scoped = []
    for rule in rules:
        if rule.get("resource_type") not in (None, a.get("resource_type")):
            continue
        if rule.get("tool") not in (None, a.get("tool")):
            continue
        if rule.get("action") not in (None, a.get("action")):
            continue
        effect = str(rule.get("effect", "deny")).lower()
        scoped.append(effect)
    if "deny" in scoped:
        allowed, why = False, "E_RESOURCE_DENY: matching resource rule denies"
    min_tier = _min_tier_for(target, mode) or _min_tier_for(
        a.get("memory_key") or a.get("tool") or "", mode)
    if min_tier and _tier_rank(principal_tier(principal)) < _tier_rank(min_tier):
        allowed, why = False, "E_PRINCIPAL_TIER: %s requires at least %s" % (
            principal or "<empty>", min_tier)
    # v0.31: with no policy file loaded, "allow" was an answer nobody gave. A
    # stranger reading verdict="allow" concludes a policy permitted the action;
    # in fact no policy exists, and the default happened to be permissive. The
    # third value is the honest one, and policy engines already have it.
    configured = bool(POLICY_SOURCE)
    verdict = "allow" if allowed else "deny"
    if allowed and not configured:
        verdict = "indeterminate"
    return result({"verdict": verdict, "reason": why or None,
                   "configured": configured,
                   "verdict_basis": ("policy file " + str(POLICY_SOURCE)) if configured
                   else "no policy file: the permissive default answered, nothing was checked",
                   "principal": principal, "principal_tier": principal_tier(principal),
                   "target": target, "mode": mode, "min_tier": min_tier or None,
                   "policy_digest": POLICY_SHA256 or None,
                   "policy_manifest_digest": _active_manifest_digest() or None})

def tool_evidence_export(a):
    path = a.get("path") or os.path.join(DATA_DIR, "execution_evidence.json")
    receipts = db.execute("SELECT * FROM execution_receipts WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
    manifests = db.execute("SELECT * FROM policy_manifests WHERE tenant=? ORDER BY id",
                           (TENANT,)).fetchall()
    bindings = db.execute("SELECT * FROM principal_bindings WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
    signed_receipts = []
    capsules = []
    for r in receipts:
        signed_receipts.append(dict(
            _receipt_body(r), signature=r["signature"], prev_hash=r["prev_hash"],
            chain_hash=r["chain_hash"], tenant=r["tenant"]))
        capsules.append({
            "record_id": "execution_receipts:%s" % r["id"], "ts": r["ts"],
            "tool": r["tool"], "principal": r["principal"],
            "principal_type": r["principal_tier"], "authority_ref": None,
            "action_type": r["action"], "outcome": r["decision"],
            "disposition": r["result_code"], "record_phase": "post_execution",
            "session_id": r["session"], "run_id": None,
            "human_involvement": r["human_involvement"],
            "memory_state_before": r["memory_state_before"],
            "memory_state_after": r["memory_state_after"],
            "config_digest": r["config_digest"],
            "chain_hash": r["chain_hash"], "signature": r["signature"],
        })
    # v0.25 P0: a bundle that carries only signatures lets a holder prove "the
    # gate signed this" but not "this receipt is in the log the gate published".
    # The Merkle checkpoint plus one inclusion path per receipt closes that gap;
    # it still cannot prove the log is the only log, and the boundary says so.
    merkle = _receipt_merkle_bundle(store=False, reuse=True)
    merkle_index = {p["receipt_id"]: p for p in merkle["receipts"]}
    for rec in signed_receipts:
        proof = merkle_index.get(rec.get("receipt_id"))
        if proof:
            rec["inclusion_proof"] = {"leaf_index": proof["index"],
                                      "tree_size": proof["tree_size"],
                                      "root": merkle["checkpoint"]["root"]}
            rec["inclusion_path"] = proof["inclusion_proof"]
    # v0.26: countersigns and an RFC 3161 token travel with the bundle, so a
    # counterparty needs no call back to this server. The countersigns are
    # re-verified here against pins; a bundle that shipped unverified claims
    # would only move the problem.
    cp = merkle["checkpoint"]
    pins = _load_witness_pins()
    witness_rows, witness_kids = [], set()
    for rec in _checkpoint_countersigns(cp["root"]):
        kid = rec.get("kid") or ""
        stmt = rec.get("statement") or {}
        ok = False
        if kid in pins and stmt:
            # v0.30: rebuild from THIS checkpoint's root, not from the root the
            # statement names. Using the statement's own root let a signature over
            # another tree count as a witness for this one - the hole v0.26 closed
            # in `verify` but left open in the export, where the quorum becomes a
            # shipped number rather than a live check.
            rebuilt = checkpoint_statement(
                cp["log_id"], cp["size"], cp["root"], kid,
                cp.get("prev_size"), cp.get("prev_root"), stmt.get("canon"))
            ok = bool(verify_signature(rebuilt, rec.get("signature") or "", pins[kid]))
        if ok:
            witness_kids.add(kid)
        # The classification travels with the row: without `reason`, a recorded
        # refusal and a forged countersignature look identical to a reader.
        witness_rows.append({"kid": kid, "verified": ok,
                             "statement": stmt, "signature": rec.get("signature") or "",
                             "reason": rec.get("reason") or "OK",
                             "alg": rec.get("alg") or "ed25519",
                             "chain_hash": rec.get("chain_hash")})
    stamps = _checkpoint_timestamps(cp["root"])
    stamp_block = None
    wstate_rows = db.execute(
        "SELECT kid, log_id, size, root FROM witness_states WHERE tenant=? "
        "ORDER BY kid, log_id", (TENANT,)).fetchall()
    if stamps:
        last = stamps[-1]
        token_b64 = ""
        try:
            row = db.execute("SELECT token FROM timestamps WHERE tenant=? AND id=?",
                             (TENANT, last.get("timestamp_id"))).fetchone()
            token_b64 = row["token"] if row else ""
        except Exception:
            token_b64 = ""
        recorded = last.get("verified")
        stamp_block = {
            "state": ("bound_only" if recorded in (None, -1)
                      else ("verified" if recorded else "failed")),
            "attested_time": last.get("attested_time") or "",
            "serial": last.get("serial") or "",
            "hash_algo": last.get("hash_algo") or "sha256",
            "tsa_url": last.get("tsa_url") or "",
            "token_sha256": last.get("token_sha256") or "",
            "token_b64": token_b64,
            "note": "state is this server's recorded verdict. A verifier with the CA can "
                    "settle it independently: openssl ts -verify -digest <root> -in "
                    "token.tsr -CAfile ca.pem",
        }
    bundle = {
        "bundle_format": "ai-memory-gate/execution-evidence/v3",
        "profile_alignment": "SCITT agent execution evidence + GAR session audit record "
                             "(alignment, not conformance)",
        "generated_at": now(), "server_version": SERVER_VERSION, "tenant": TENANT,
        "policy_digest": POLICY_SHA256 or None,
        "policy_manifest_digest": _active_manifest_digest() or None,
        "config_digest": _config_digest(),
        "session_audit_records": signed_receipts,
        "agent_action_capsules": capsules,
        "receipt_merkle": {
            "log_id": merkle["log_id"],
            "checkpoint": merkle["checkpoint"],
            # `reused` says whether the shipped checkpoint is one already
            # published (and therefore one any collected countersignature was
            # made against). `published` says whether it carries a chain row at
            # all: exporting must not quietly mint an unmoored checkpoint and
            # present it as the log's head.
            "reused": bool(merkle.get("reused")),
            "published": bool(merkle["checkpoint"].get("chain_hash")),
            "leaf_count": len(merkle["receipts"]),
            "hash_rule": "RFC 6962: leaf=SHA-256(0x00||data), node=SHA-256(0x01||L||R)",
            "witnesses": {
                "required": CHECKPOINT_WITNESS_MIN,
                "verdict": ("witnessed" if len(witness_kids) >= CHECKPOINT_WITNESS_MIN
                            else "self_signed"),
                "distinct_kids": sorted(witness_kids),
                "countersigns": witness_rows,
                "statement": {"kind": "checkpoint_countersign", "log_id": cp["log_id"],
                              "size": cp["size"], "root": cp["root"],
                              "prev_size": cp.get("prev_size"),
                              "prev_root": cp.get("prev_root"), "canon": NEW_CANON},
                "note": "countersigns were checked against this server's pin store. A "
                        "verifier must use its own pins; a countersign shipped without a "
                        "trusted key proves nothing",
            },
            "timestamp": stamp_block,
            "continuity": dict(
                zip(("ok", "reason", "source"), _checkpoint_continuity(cp))),
            "signed_note": _note_body(cp),
            # v0.28: what this host believes each witness last cosigned. It is
            # shipped as a digest plus the rows, so a reader can compare it with
            # the witness's own export and see a contradiction instead of
            # discovering one later.
            "witness_states": {
                "count": len(wstate_rows),
                "state_sha256": hashlib.sha256(canonical(
                    {"states": [{"kid": r["kid"], "size": int(r["size"]), "root": r["root"]}
                                for r in wstate_rows]}, NEW_CANON).encode("utf-8")
                ).hexdigest() if wstate_rows else None,
                "states": [{"kid": r["kid"], "size": int(r["size"]), "root": r["root"]}
                           for r in wstate_rows],
                "note": "local belief, not the witness's statement. An auditor compares "
                        "this with a witness's own export: agreement means nothing, "
                        "disagreement at one size means somebody signed two roots.",
            },
            "log_freshness": log_freshness(),
            "note": "the checkpoint is chained on attestations; inclusion proves "
                    "membership in this log, not that this log is unique",
        },
        "assurance_statement": {
            "chain_tables": len(CHAIN_SPECS),
            "chain_heads": {t: chain_head(t) for t in CHAIN_SPECS},
            "signed_policy_manifest": _policy_manifest_status().get("active"),
            "principal_binding_count": len([r for r in bindings if r["status"] == "active"]),
            "admission_record_count": db.execute(
                "SELECT COUNT(*) c FROM admission_records WHERE tenant=?",
                (TENANT,)).fetchone()["c"],
            "outcome_receipt_count": db.execute(
                "SELECT COUNT(*) c FROM outcome_receipts WHERE tenant=?",
                (TENANT,)).fetchone()["c"],
            "config_integrity": _config_integrity_status("default"),
        },
        "verification": "python scripts/verify_offline.py evidence " + path,
        "boundary": "Receipts are signed by this gate's key. They prove what this gate "
                    "observed; they do not prove external identity, downstream execution, "
                    "or hardware-backed integrity. An inclusion proof speaks only for this "
                    "log - a gate that ran a second log would issue a second root.",
    }
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(canonical(bundle, CANON_LEGACY) + "\n")
    return result({"status": "exported", "path": path, "receipts": len(receipts),
                   "manifests": len(manifests), "bindings": len(bindings),
                   "verify": bundle["verification"]})

def tool_trust_registry_export(a):
    path = a.get("path") or os.path.join(DATA_DIR, "trust_registry.json")
    pairs = db.execute(
        "SELECT * FROM attestations WHERE tenant=? AND kind='federation_pair' ORDER BY id",
        (TENANT,)).fetchall()
    grants = db.execute(
        "SELECT * FROM attestations WHERE tenant=? AND kind IN ('federation_grant',"
        "'federation_revoke') ORDER BY id", (TENANT,)).fetchall()
    bindings = db.execute("SELECT * FROM principal_bindings WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
    manifests = db.execute("SELECT * FROM policy_manifests WHERE tenant=? ORDER BY id",
                           (TENANT,)).fetchall()
    body = {
        "kind": "trust_registry_export", "ts": now(), "tenant": TENANT,
        "pairs": [{"subject": r["subject"], "digest": r["digest"],
                   "chain_hash": r["chain_hash"]} for r in pairs],
        "grants": [{"kind": r["kind"], "subject": r["subject"], "digest": r["digest"],
                    "chain_hash": r["chain_hash"]} for r in grants],
        "principal_bindings": [{"principal": r["principal"], "tier": r["tier"],
                                "status": r["status"], "chain_hash": r["chain_hash"]}
                               for r in bindings],
        "policy_manifests": [{"policy_id": r["policy_id"], "version": r["version"],
                              "manifest_digest": r["manifest_digest"],
                              "status": r["status"], "chain_hash": r["chain_hash"]}
                             for r in manifests],
        # v0.25: delegated tool trust is part of the trust surface, not a side
        # table. One line per grant - the newest row decides its status.
        "tool_trust_grants": [{"grant_id": g["grant_id"], "principal": g["principal"],
                              "agent": g["agent"], "tool": g["tool"],
                              "max_trust": g["max_trust"], "status": g["status"],
                              "expires_at": g["expires_at"], "chain_hash": g["chain_hash"]}
                             for g in _latest_tool_trust_rows()],
    }
    body = signed_body(dict(body, signer_pubkey=_active_key()[1].hex()))
    sig = sign_payload(body)
    out = dict(body, signature=sig)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(canonical(out, CANON_LEGACY) + "\n")
    return result({"status": "exported", "path": path, "pairs": len(pairs),
                   "grants": len(grants), "signatures": len(sig) // 128,
                   "signature": sig, "signer_pubkey": body["signer_pubkey"]})

def tool_compliance_export(a):
    path = a.get("path") or os.path.join(DATA_DIR, "compliance_export.json")
    mapping_data = _resp_data(tool_audit_mapping({}))
    receipts = db.execute("SELECT COUNT(*) n FROM execution_receipts WHERE tenant=?",
                          (TENANT,)).fetchone()["n"]
    chain = _resp_data(tool_chain_verify({}))
    report = {
        "kind": "compliance_export", "generated_at": now(), "tenant": TENANT,
        "frameworks": {
            "EU_AI_Act": {"article_12": "technical documentation and record-keeping",
                          "evidence": ["execution_receipts", "audit chains",
                                       "policy manifest", "human confirmation"]},
            "NIST_AI_RMF": {"govern": "policy manifest and trust registry",
                            "map": "targets, namespaces and resource scope",
                            "measure": "chain_verify, preflight and continuity",
                            "manage": "escalation, typed confirmation and evidence export"},
            "ISO_27001": {"A.8.15": "logging", "A.5.28": "evidence collection",
                          "A.5.23": "cloud/service governance"},
            "SOC2": {"CC6.1": "logical access", "CC7.2": "monitoring",
                     "CC8.1": "change management via signed policy manifest"},
        },
        "counts": {"execution_receipts": receipts, "verified_chain_tables":
                   (chain.get("verified_scope") or {}).get("tables"),
                   # v0.25
                   "admission_records": db.execute(
                       "SELECT COUNT(*) n FROM admission_records WHERE tenant=?",
                       (TENANT,)).fetchone()["n"],
                   "outcome_receipts": db.execute(
                       "SELECT COUNT(*) n FROM outcome_receipts WHERE tenant=?",
                       (TENANT,)).fetchone()["n"],
                   "approval_bindings": db.execute(
                       "SELECT COUNT(*) n FROM approval_bindings WHERE tenant=?",
                       (TENANT,)).fetchone()["n"],
                   "config_integrity_snapshots": db.execute(
                       "SELECT COUNT(*) n FROM config_integrity_snapshots WHERE tenant=?",
                       (TENANT,)).fetchone()["n"]},
        "configuration_integrity": _config_integrity_status("default"),
        "chain_verdict": chain.get("verdict"),
        "audit_mapping": mapping_data,
        "boundary": "This is an evidence index, not legal certification or an audit opinion.",
    }
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(canonical(report, CANON_LEGACY) + "\n")
    return result({"status": "exported", "path": path,
                   "chain_verdict": chain.get("verdict"), "receipts": receipts})

def _config_integrity_snapshot(subject, files, store=True):
    entries = []
    for label, path in files:
        if not path or not os.path.isfile(path):
            continue
        rec = _normalised_file(path)
        rec["label"] = label
        entries.append(rec)
    entries.sort(key=lambda x: x["label"])
    digest = hashlib.sha256(canonical(
        {"subject": subject, "normalized": "NFC", "files": entries}, NEW_CANON
    ).encode("utf-8")).hexdigest()
    # snapshot_id is content-derived, so capturing the same bytes twice is the
    # same snapshot. v0.26: this used to raise a UNIQUE constraint error on the
    # second capture, which made a re-run of a migration look like a failure.
    # Return the existing row instead; nothing new was measured.
    if store:
        prior = db.execute("SELECT * FROM config_integrity_snapshots WHERE tenant=? AND "
                           "snapshot_id=?", (TENANT, digest[:24])).fetchone()
        if prior:
            out = {"status": "existing", "subject": subject,
                   "snapshot_id": prior["snapshot_id"], "config_digest": prior["config_digest"],
                   "files": json.loads(prior["files_json"]),
                   "chain_hash": prior["chain_hash"], "reused": True,
                   "note": "identical bytes to snapshot %s; no new row was written"
                           % prior["snapshot_id"]}
            return out
    body = signed_body({
        "kind": "config_integrity_snapshot", "ts": now(),
        "snapshot_id": digest[:24], "subject": subject, "config_digest": digest,
        "files_json": canonical(entries, NEW_CANON), "normalized": "NFC",
        "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    if store:
        chain_body = dict(body, signature=sig, tenant=TENANT)
        prev, ch = chain_next("config_integrity_snapshots", chain_body)
        db.execute(
            "INSERT INTO config_integrity_snapshots(ts,snapshot_id,subject,config_digest,"
            "files_json,normalized,canon,alg,signer_kid,signer_pubkey,signature,tenant,"
            "prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (body["ts"], body["snapshot_id"], subject, digest, body["files_json"],
             "NFC", body["canon"], body["alg"], body["signer_kid"],
             body["signer_pubkey"], sig, TENANT, prev, ch))
        db.commit()
        body["chain_hash"] = ch
    body["signature"] = sig
    body["files"] = entries
    return body

def tool_config_integrity(a):
    action = (a.get("config_action") or "capture").strip().lower()
    subject = a.get("subject") or "default"
    paths = a.get("paths")
    if isinstance(paths, str):
        try:
            paths = json.loads(paths)
        except Exception:
            paths = [p.strip() for p in paths.split(",") if p.strip()]
    if isinstance(paths, list) and paths and isinstance(paths[0], str):
        files = [(p, p) for p in paths]
    elif isinstance(paths, list):
        files = [(str(x.get("label") or x.get("path")), x.get("path")) for x in paths
                 if isinstance(x, dict)]
    else:
        files = []
    if action == "capture":
        if not files:
            return error("paths is required for capture")
        snap = _config_integrity_snapshot(subject, files)
        out = {"status": snap.get("status") or "captured", "subject": subject,
               "snapshot_id": snap["snapshot_id"], "config_digest": snap["config_digest"],
               "files": snap["files"], "chain_hash": snap.get("chain_hash")}
        if snap.get("reused"):
            out["reused"] = True
            out["note"] = snap.get("note")
        return result(out)
    if action == "verify":
        row = _active_config_integrity(subject)
        if not row:
            return result({"verdict": "unresolved", "reason": "E_NO_CONFIG_SNAPSHOT",
                           "subject": subject})
        entries = json.loads(row["files_json"])
        now_entries = []
        for e in entries:
            if os.path.isfile(e["path"]):
                cur = _normalised_file(e["path"])
                cur["label"] = e["label"]
                now_entries.append(cur)
        now_entries.sort(key=lambda x: x["label"])
        digest = hashlib.sha256(canonical(
            {"subject": subject, "normalized": "NFC", "files": now_entries},
            NEW_CANON).encode("utf-8")).hexdigest()
        drift = [{"label": a["label"], "was": a["sha256"], "now": b["sha256"]}
                 for a, b in zip(entries, now_entries) if a["sha256"] != b["sha256"]]
        missing = [e["label"] for e in entries if not os.path.isfile(e["path"])]
        verdict = "match" if digest == row["config_digest"] and not missing else "drift"
        return result({"verdict": verdict, "subject": subject,
                       "expected_config_digest": row["config_digest"],
                       "current_config_digest": digest,
                       "drift": drift, "missing": missing,
                       "chain_hash": row["chain_hash"]})
    if action == "list":
        rows = db.execute("SELECT * FROM config_integrity_snapshots WHERE tenant=? "
                          "ORDER BY id", (TENANT,)).fetchall()
        return result({"count": len(rows), "snapshots": [{
            "subject": r["subject"], "snapshot_id": r["snapshot_id"],
            "config_digest": r["config_digest"], "ts": r["ts"],
            "chain_hash": r["chain_hash"]} for r in rows]})
    return error("config_action must be capture / verify / list")

def _record_admission(tool, args, receipt_id="", decision="allow", reason="",
                      session="", txn="", caller_ref="", confirm_seq=None):
    args = args if isinstance(args, dict) else {}
    call_digest = hashlib.sha256(canonical(
        {"tool": tool, "arguments": args}, NEW_CANON).encode("utf-8")).hexdigest()
    admission_id = hashlib.sha256(
        (now_precise() + call_digest + (receipt_id or "")).encode("utf-8")).hexdigest()[:24]
    body = signed_body({
        "kind": "admission_record", "ts": now(), "admission_id": admission_id,
        "session": session, "tool": tool, "server": args.get("server") or "",
        "principal": args.get("principal") or PROXY_PRINCIPAL or "",
        "caller_agent": args.get("caller_agent") or "",
        "txn": txn or args.get("txn") or "",
        "caller_ref": caller_ref or receipt_id or "",
        "call_digest": call_digest,
        "policy_pack_digest": POLICY_SHA256 or "",
        "config_integrity_digest": (lambda r: r["config_digest"] if r else "")(
            _active_config_integrity("default")),
        "decision": decision, "confirm_seq": confirm_seq, "reason": reason,
        "receipt_id": receipt_id, "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    chain_body = dict(body, signature=sig, tenant=TENANT)
    prev, ch = chain_next("admission_records", chain_body)
    db.execute(
        "INSERT INTO admission_records(ts,admission_id,session,tool,server,principal,"
        "caller_agent,txn,caller_ref,call_digest,policy_pack_digest,"
        "config_integrity_digest,decision,confirm_seq,reason,receipt_id,canon,alg,"
        "signer_kid,signer_pubkey,signature,tenant,prev_hash,chain_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body["ts"], admission_id, session, tool, body["server"], body["principal"],
         body["caller_agent"], body["txn"], body["caller_ref"], call_digest,
         body["policy_pack_digest"], body["config_integrity_digest"], decision,
         confirm_seq, reason, receipt_id, body["canon"], body["alg"],
         body["signer_kid"], body["signer_pubkey"], sig, TENANT, prev, ch))
    db.commit()
    return admission_id

def tool_admission_record(a):
    action = (a.get("admission_action") or "create").strip().lower()
    if action == "create":
        aid = _record_admission(a.get("tool") or "unknown", a,
                                a.get("receipt_id") or "", a.get("decision") or "allow",
                                a.get("reason") or "", a.get("session") or "",
                                a.get("txn") or "", a.get("caller_ref") or "",
                                a.get("confirm_seq"))
        row = db.execute("SELECT * FROM admission_records WHERE tenant=? AND admission_id=?",
                         (TENANT, aid)).fetchone()
        return result({"status": "recorded", "admission_id": aid,
                       "call_digest": row["call_digest"],
                       "chain_hash": row["chain_hash"]})
    if action == "verify":
        rows = db.execute("SELECT * FROM admission_records WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        if a.get("admission_id"):
            rows = [r for r in rows if r["admission_id"] == a["admission_id"]]
        bad = []
        for r in rows:
            if not verify_signature(_admission_body(r), r["signature"], r["signer_pubkey"]):
                bad.append(r["admission_id"])
        return result({"verdict": "valid" if not bad else "invalid",
                       "checked": len(rows), "bad": bad})
    if action == "linked_verify":
        adm = db.execute("SELECT * FROM admission_records WHERE tenant=? AND admission_id=?",
                         (TENANT, a.get("admission_id") or "")).fetchone()
        rec = db.execute("SELECT * FROM execution_receipts WHERE tenant=? AND receipt_id=?",
                         (TENANT, a.get("receipt_id") or "")).fetchone()
        if not adm or not rec:
            return result({"verdict": "unresolved",
                           "missing": [x for x, v in (("admission", adm),
                                                      ("receipt", rec)) if not v]})
        checks = {
            "tool": adm["tool"] == rec["tool"],
            "call_digest": adm["call_digest"] == rec["payload_digest"],
            "signature_admission": verify_signature(_admission_body(adm),
                                                     adm["signature"], adm["signer_pubkey"]),
            "signature_receipt": verify_signature(_receipt_body(rec),
                                                   rec["signature"], rec["signer_pubkey"]),
        }
        return result({"verdict": "linked" if all(checks.values()) else "broken",
                       "checks": checks, "admission_id": adm["admission_id"],
                       "receipt_id": rec["receipt_id"]})
    if action == "export":
        path = a.get("path") or os.path.join(DATA_DIR, "admission_records.jsonl")
        rows = db.execute("SELECT * FROM admission_records WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                rec = dict(_admission_body(r), signature=r["signature"],
                           prev_hash=r["prev_hash"], chain_hash=r["chain_hash"],
                           tenant=r["tenant"])
                f.write(canonical(rec, CANON_LEGACY) + "\n")
        return result({"status": "exported", "path": path, "records": len(rows)})
    return error("admission_action must be create / verify / linked_verify / export")

def tool_approval_binding(a):
    action = (a.get("binding_action") or "create").strip().lower()
    if action == "verify":
        rows = db.execute("SELECT * FROM approval_bindings WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        if a.get("binding_id"):
            rows = [r for r in rows if r["binding_id"] == a["binding_id"]]
        bad = [r["binding_id"] for r in rows
               if not verify_signature(_approval_binding_body(r), r["signature"],
                                       r["signer_pubkey"])]
        return result({"verdict": "valid" if not bad else "invalid",
                       "checked": len(rows), "bad": bad})
    if action == "list":
        rows = db.execute("SELECT * FROM approval_bindings WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        return result({"count": len(rows), "bindings": [{
            "binding_id": r["binding_id"], "stage": r["stage"],
            "action_digest": r["action_digest"], "decision": r["decision"],
            "approver_id": r["approver_id"], "decided_via": r["decided_via"],
            "prior_binding_id": r["prior_binding_id"], "chain_hash": r["chain_hash"]}
            for r in rows]})
    stage = (a.get("stage") or "").strip().lower()
    if stage not in APPROVAL_STAGES:
        return error("stage must be one of: " + ", ".join(APPROVAL_STAGES))
    action_digest = (a.get("action_digest") or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", action_digest):
        return error("action_digest must be 64 hex characters")
    display_digest = (a.get("display_digest") or "").strip()
    if not display_digest and a.get("display") is not None:
        display_digest = hashlib.sha256(canonical(
            {"display": a.get("display")}, NEW_CANON).encode("utf-8")).hexdigest()
    prior = (a.get("prior_binding_id") or "").strip()
    decision = (a.get("decision") or ("pending" if stage == "hold" else "denied")).lower()
    if stage in ("decision", "replay") and not prior:
        return error("prior_binding_id is required for %s" % stage)
    if prior:
        p = db.execute("SELECT * FROM approval_bindings WHERE tenant=? AND binding_id=?",
                       (TENANT, prior)).fetchone()
        if not p:
            return error("E_NO_PRIOR_BINDING")
        if p["action_digest"].lower() != action_digest.lower():
            return error("E_ACTION_MISMATCH: prior binding covers a different action")
        if stage == "decision" and p["stage"] != "hold":
            return error("E_STAGE: decision must follow a hold")
        if stage == "replay" and p["stage"] != "decision":
            return error("E_STAGE: replay must follow a decision")
        if stage == "replay" and p["decision"] != "approved":
            return error("E_NOT_APPROVED: replay requires an approved decision")
    if stage in ("decision", "replay") and not a.get("approver_id"):
        return error("approver_id is required for %s" % stage)
    binding_id = hashlib.sha256(
        (now_precise() + action_digest + stage).encode("utf-8")).hexdigest()[:24]
    body = signed_body({
        "kind": "approval_binding", "ts": now(), "binding_id": binding_id,
        "intent_id": a.get("intent_id") or "", "stage": stage,
        "action_digest": action_digest.lower(), "display_digest": display_digest or None,
        "approver_id": a.get("approver_id") or None,
        "decided_via": a.get("decided_via") or None, "decision": decision,
        "prior_binding_id": prior or None, "detail": a.get("detail") or "",
        "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    chain_body = dict(body, signature=sig, tenant=TENANT)
    prev, ch = chain_next("approval_bindings", chain_body)
    db.execute(
        "INSERT INTO approval_bindings(ts,binding_id,intent_id,stage,action_digest,"
        "display_digest,approver_id,decided_via,decision,prior_binding_id,detail,canon,"
        "alg,signer_kid,signer_pubkey,signature,tenant,prev_hash,chain_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body["ts"], binding_id, body["intent_id"], stage, body["action_digest"],
         display_digest or None, a.get("approver_id") or None, a.get("decided_via") or None,
         decision, prior or None, body["detail"], body["canon"], body["alg"],
         body["signer_kid"], body["signer_pubkey"], sig, TENANT, prev, ch))
    db.commit()
    return result({"status": "recorded", "binding_id": binding_id, "stage": stage,
                   "decision": decision, "action_digest": action_digest.lower(),
                   "display_digest": display_digest or None,
                   "prior_binding_id": prior or None, "chain_hash": ch})

def tool_outcome_receipt(a):
    action = (a.get("outcome_action") or "create").strip().lower()
    if action == "verify":
        rows = db.execute("SELECT * FROM outcome_receipts WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        bad = [r["outcome_id"] for r in rows
               if not verify_signature(_outcome_body(r), r["signature"], r["signer_pubkey"])]
        return result({"verdict": "valid" if not bad else "invalid",
                       "checked": len(rows), "bad": bad})
    if action == "list":
        rows = db.execute("SELECT * FROM outcome_receipts WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        return result({"count": len(rows), "outcomes": [{
            "outcome_id": r["outcome_id"], "admission_id": r["admission_id"],
            "call_digest": r["call_digest"], "outcome_class": r["outcome_class"],
            "observer_verified": bool(r["observer_verified"]),
            "chain_hash": r["chain_hash"]} for r in rows]})
    cls = (a.get("outcome_class") or "").strip().lower()
    if cls not in OUTCOME_CLASSES:
        return error("outcome_class must be one of: " + ", ".join(OUTCOME_CLASSES))
    admission_id = a.get("admission_id") or ""
    call_digest = (a.get("call_digest") or "").strip()
    if admission_id and not call_digest:
        adm = db.execute("SELECT call_digest FROM admission_records WHERE tenant=? "
                         "AND admission_id=?", (TENANT, admission_id)).fetchone()
        if not adm:
            return error("E_NO_ADMISSION")
        call_digest = adm["call_digest"]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", call_digest):
        return error("call_digest (or an admission_id that carries one) is required")
    outcome_id = hashlib.sha256(
        (now_precise() + call_digest + cls).encode("utf-8")).hexdigest()[:24]
    observer_pub = (a.get("observer_pubkey") or "").strip()
    observer_sig = (a.get("observer_signature") or "").strip()
    observer_ok = 0
    if observer_pub and observer_sig:
        observer_ok = 1 if verify_signature(
            _outcome_observer_body(call_digest.lower(), cls,
                                   a.get("system_record_digest")),
            observer_sig, observer_pub) else 0
    body = signed_body({
        "kind": "outcome_receipt", "ts": now(), "outcome_id": outcome_id,
        "admission_id": admission_id or None, "call_digest": call_digest.lower(),
        "outcome_class": cls, "system_record_digest": a.get("system_record_digest") or None,
        "observer_pubkey": observer_pub or None,
        "observer_signature": observer_sig or None,
        "observer_verified": observer_ok, "detail": a.get("detail") or "",
        "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    chain_body = dict(body, signature=sig, tenant=TENANT)
    prev, ch = chain_next("outcome_receipts", chain_body)
    db.execute(
        "INSERT INTO outcome_receipts(ts,outcome_id,admission_id,call_digest,outcome_class,"
        "system_record_digest,observer_pubkey,observer_signature,observer_verified,detail,"
        "canon,alg,signer_kid,signer_pubkey,signature,tenant,prev_hash,chain_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body["ts"], outcome_id, admission_id or None, body["call_digest"], cls,
         a.get("system_record_digest") or None, observer_pub or None,
         observer_sig or None, observer_ok, body["detail"], body["canon"],
         body["alg"], body["signer_kid"], body["signer_pubkey"], sig, TENANT, prev, ch))
    db.commit()
    return result({"status": "recorded", "outcome_id": outcome_id,
                   "outcome_class": cls, "call_digest": body["call_digest"],
                   "observer_supplied": bool(observer_pub and observer_sig),
                   "observer_verified": bool(observer_ok), "chain_hash": ch})

def tool_commitment(a):
    action = (a.get("commitment_action") or "create").strip().lower()
    if action == "create":
        subject = (a.get("subject") or "").strip()
        field = (a.get("field") or "").strip()
        if not subject or not field or "value" not in a:
            return error("subject, field and value are required")
        value_text = _commitment_value(a.get("value"))
        salt = os.urandom(16).hex()
        cid = hashlib.sha256(
            (now_precise() + subject + field).encode("utf-8")).hexdigest()[:24]
        commitment = hashlib.sha256(canonical(
            {"subject": subject, "field": field, "salt": salt, "value": a.get("value")},
            NEW_CANON).encode("utf-8")).hexdigest()
        ts = now()
        detail = canonical({"subject": subject, "field": field,
                            "commitment": commitment, "receipt_id": a.get("receipt_id")},
                           NEW_CANON)
        body = {"ts": ts, "kind": "commitment", "subject": cid, "digest": commitment,
                "detail": detail, "tenant": TENANT}
        prev, ch = chain_next("attestations", body)
        db.execute("INSERT INTO attestations(ts,kind,subject,digest,detail,tenant,"
                   "prev_hash,chain_hash) VALUES(?,?,?,?,?,?,?,?)",
                   (ts, "commitment", cid, commitment, detail, TENANT, prev, ch))
        db.execute("INSERT INTO commitments(ts,commitment_id,subject,field,commitment,salt,"
                   "value_text,receipt_id,status,tenant) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (ts, cid, subject, field, commitment, salt, value_text,
                    a.get("receipt_id") or None, "active", TENANT))
        db.commit()
        return result({"status": "committed", "commitment_id": cid,
                       "commitment": commitment, "chain_hash": ch,
                       "note": "the commitment is chained; the value and salt stay in the "
                               "local store until explicitly revealed"})
    if action in ("reveal", "verify"):
        cid = (a.get("commitment_id") or "").strip()
        row = db.execute("SELECT * FROM commitments WHERE tenant=? AND commitment_id=?",
                         (TENANT, cid)).fetchone()
        if not row:
            return error("E_NO_COMMITMENT")
        value = json.loads(row["value_text"]).get("value")
        recomputed = hashlib.sha256(canonical(
            {"subject": row["subject"], "field": row["field"],
             "salt": row["salt"], "value": value}, NEW_CANON).encode("utf-8")).hexdigest()
        out = {"commitment_id": cid, "valid": recomputed == row["commitment"],
               "commitment": row["commitment"], "subject": row["subject"],
               "field": row["field"]}
        if action == "reveal" or a.get("reveal"):
            out.update({"value": value, "salt": row["salt"]})
        return result(out)
    if action == "list":
        rows = db.execute("SELECT * FROM commitments WHERE tenant=? ORDER BY id",
                          (TENANT,)).fetchall()
        return result({"count": len(rows), "commitments": [{
            "commitment_id": r["commitment_id"], "subject": r["subject"],
            "field": r["field"], "commitment": r["commitment"],
            "receipt_id": r["receipt_id"]} for r in rows]})
    return error("commitment_action must be create / reveal / verify / list")

def tool_tool_trust_grant(a):
    principal = (a.get("principal") or "").strip()
    agent = (a.get("agent") or "").strip()
    tool = (a.get("tool") or "*").strip()
    level = (a.get("max_trust") or "low").strip().lower()
    if not principal or not agent or level not in TOOL_TRUST_LEVELS:
        return error("principal, agent and max_trust (low/medium/high) are required")
    if not a.get("delegated_by") or not a.get("confirm_out_of_band"):
        return error("E_NO_CONSENT: delegated_by and confirm_out_of_band=true are required")
    grant_id = (a.get("grant_id") or "").strip() or hashlib.sha256(
        (principal + agent + tool + now()).encode("utf-8")).hexdigest()[:24]
    body = signed_body({
        "kind": "tool_trust_grant", "ts": now(), "grant_id": grant_id,
        "principal": principal, "agent": agent, "tool": tool, "max_trust": level,
        "delegated_by": a.get("delegated_by") or "",
        "consent_digest": a.get("consent_digest") or "",
        "expires_at": a.get("expires_at") or None, "status": "active",
        "detail": a.get("detail") or "", "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    chain_body = dict(body, signature=sig, tenant=TENANT)
    prev, ch = chain_next("tool_trust_grants", chain_body)
    db.execute(
        "INSERT INTO tool_trust_grants(ts,grant_id,principal,agent,tool,max_trust,"
        "delegated_by,consent_digest,expires_at,status,detail,canon,alg,signer_kid,"
        "signer_pubkey,signature,tenant,prev_hash,chain_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body["ts"], grant_id, principal, agent, tool, level, body["delegated_by"],
         body["consent_digest"], body["expires_at"], "active", body["detail"],
         body["canon"], body["alg"], body["signer_kid"], body["signer_pubkey"],
         sig, TENANT, prev, ch))
    db.commit()
    return result({"status": "granted", "grant_id": grant_id, "principal": principal,
                   "agent": agent, "tool": tool, "max_trust": level,
                   "expires_at": body["expires_at"], "chain_hash": ch})

def tool_tool_trust_revoke(a):
    grant_id = (a.get("grant_id") or "").strip()
    if not grant_id:
        return error("grant_id is required")
    body = signed_body({
        "kind": "tool_trust_grant", "ts": now(), "grant_id": grant_id,
        "principal": a.get("principal") or "", "agent": a.get("agent") or "",
        "tool": a.get("tool") or "*", "max_trust": "low",
        "delegated_by": a.get("delegated_by") or "",
        "consent_digest": a.get("consent_digest") or "",
        "expires_at": now(), "status": "revoked", "detail": a.get("reason") or "",
        "signer_pubkey": _active_key()[1].hex(),
    })
    sig = sign_payload(body)
    chain_body = dict(body, signature=sig, tenant=TENANT)
    prev, ch = chain_next("tool_trust_grants", chain_body)
    db.execute(
        "INSERT INTO tool_trust_grants(ts,grant_id,principal,agent,tool,max_trust,"
        "delegated_by,consent_digest,expires_at,status,detail,canon,alg,signer_kid,"
        "signer_pubkey,signature,tenant,prev_hash,chain_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body["ts"], grant_id, body["principal"], body["agent"], body["tool"], "low",
         body["delegated_by"], body["consent_digest"], body["expires_at"], "revoked",
         body["detail"], body["canon"], body["alg"], body["signer_kid"],
         body["signer_pubkey"], sig, TENANT, prev, ch))
    db.commit()
    return result({"status": "revoked", "grant_id": grant_id, "chain_hash": ch})

def tool_tool_trust_check(a):
    principal = a.get("principal") or ""
    agent = a.get("agent") or ""
    tool = a.get("tool") or ""
    required = _tool_trust_level(tool)
    grant = _tool_trust_grant_active(principal, agent, tool)
    have = grant["max_trust"] if grant else "none"
    ok = grant is not None and TOOL_TRUST_RANK[have] >= TOOL_TRUST_RANK[required]
    return result({"verdict": "allow" if ok else "deny", "principal": principal,
                   "agent": agent, "tool": tool, "required_trust": required,
                   "granted_trust": have, "grant_id": grant["grant_id"] if grant else None,
                   "expires_at": grant["expires_at"] if grant else None,
                   "note": "expiry is enforced here; a revoked grant is not active"})

def tool_tool_trust_list(a):
    latest = _latest_tool_trust_rows()
    return result({"count": len(latest), "grants": [{
        "grant_id": r["grant_id"], "principal": r["principal"], "agent": r["agent"],
        "tool": r["tool"], "max_trust": r["max_trust"], "status": r["status"],
        "expires_at": r["expires_at"], "chain_hash": r["chain_hash"]}
        for r in latest]})

def tool_federation_check(a):
    gid = (a.get("grant_id") or "").strip()
    if not gid:
        return error("grant_id is required")
    rows = db.execute("SELECT * FROM attestations WHERE tenant=? AND subject=? AND kind IN "
                      "('federation_grant','federation_revoke') ORDER BY id",
                      (TENANT, gid)).fetchall()
    if not rows:
        return result({"verdict": "unresolved", "grant_id": gid,
                       "reason": "E_NO_GRANT"})
    grant = None
    revoked = False
    for r in rows:
        if r["kind"] == "federation_grant":
            try:
                grant = json.loads(r["detail"])
            except Exception:
                pass
        else:
            revoked = True
    if not grant:
        return result({"verdict": "unresolved", "grant_id": gid,
                       "reason": "E_NO_GRANT_DETAIL"})
    expired = False
    if grant.get("expires_at"):
        try:
            expired = datetime.now(timezone.utc) > datetime.fromisoformat(grant["expires_at"])
        except Exception:
            expired = True
    verdict = "revoked" if revoked else ("expired" if expired else "active")
    return result({"verdict": verdict, "grant_id": gid,
                   "from": grant.get("from"), "to": grant.get("to"),
                   "direction": grant.get("direction"), "scope": grant.get("scope"),
                   "expires_at": grant.get("expires_at"),
                   "note": "this is a local directed check, not cross-domain consensus"})

def tool_broadcast_list(a):
    """Read broadcasts past a cursor. Read-only: no gate, no TTL, no approval."""
    try:
        since = int(a.get("since") or a.get("since_seq") or 0)
        limit = min(max(int(a.get("limit", 20) or 20), 1), 200)
        tail = int(a.get("tail") or 0)
        verify = a.get("verify", True)
        if isinstance(verify, str):
            verify = verify.strip().lower() not in ("0", "false", "no", "")
    except (TypeError, ValueError):
        return error("since / limit / tail must be integers")
    recs = _broadcast_records()
    head = _broadcast_head(recs)
    sel = [r for r in recs if isinstance(r.get("seq"), int) and r["seq"] > since]
    if tail > 0:
        sel = sel[-tail:]
    sel = sel[:limit]
    out = {"available": os.path.isfile(BROADCASTS_FILE),
           "total": head["total"], "head_seq": head["seq"],
           "head_chain_hash": head["chain_hash"],
           "since": since, "unread": max(head["seq"] - since, 0),
           "returned": len(sel),
           "records": [{"seq": r.get("seq"), "ts": r.get("ts"),
                        "version": r.get("version"), "title": r.get("title"),
                        "summary": r.get("summary"), "changed": r.get("changed"),
                        "prev_hash": r.get("prev_hash"),
                        "chain_hash": r.get("chain_hash")} for r in sel],
           "note": ("append-only, hash-chained, no TTL and no approval gate. These are "
                    "not recall rows: memory.search only reports head_seq so a caller "
                    "knows something exists past its cursor.")}
    if verify:
        issues = _broadcast_verify(recs)
        out["chain_verified"] = not issues
        out["chain_issues"] = issues[:5]
    if not out["available"]:
        out["note"] = ("no BROADCASTS.jsonl at " + BROADCASTS_FILE
                       + "; nothing has ever been announced")
    return result(out)

def _v33_action(a):
    """Second dispatch table for v0.33 actions (kept out of ADMIN_ACTIONS)."""
    action = a.get("action", "")
    if action == "actions_list":
        return result({"core": list(CORE_ADMIN_ACTIONS), "all": list(ADMIN_ACTIONS),
                       "v33": sorted(V33_ACTIONS)})
    if action == "auto_session_write":
        return tool_auto_session_write(a)
    if action == "auto_session_rollback":
        return tool_auto_session_rollback(a)
    if action == "auto_session_list":
        return tool_auto_session_list(a)
    if action == "changes":
        return tool_changes({"since_seq": a.get("since_seq", 0),
                             "limit": a.get("limit", 50), "branch": a.get("branch", "")})
    if action == "cursor":
        return tool_cursor({"agent_kid": a.get("agent_kid", ""), "seq": a.get("seq")})
    if action == "reindex_md":
        return tool_memory_sync({})
    if action == "merge_propose":
        return tool_merge_propose({"source_branch": a.get("source_branch", ""),
                                   "target_branch": a.get("target_branch", "main"),
                                   "memory_ids": a.get("memory_ids"),
                                   "reason": a.get("reason", ""),
                                   "requested_by": a.get("requested_by", ""),
                                   "agent_sig": a.get("agent_sig")})
    if action == "merge_approve":
        return tool_merge_approve({"merge_id": a.get("merge_id"),
                                   "decision": a.get("decision", ""),
                                   "approved_by": a.get("approved_by", ""),
                                   "agent_sig": a.get("agent_sig")})
    if action == "merge_status":
        return tool_merge_status({"merge_id": a.get("merge_id")})
    if action == "conflict_list":
        return tool_conflict_list({"status": a.get("status", "open"),
                                   "target": a.get("target", "")})
    if action == "conflict_resolve":
        return tool_conflict_resolve({"conflict_id": a.get("conflict_id"),
                                      "resolution": a.get("resolution", ""),
                                      "resolved_by": a.get("resolved_by", ""),
                                      "agent_sig": a.get("agent_sig")})
    if action == "conflict_scan":
        return tool_conflict_scan({"target": a.get("target", "")})
    if action == "broadcast_list":
        return tool_broadcast_list(a)
    return error("Unknown v0.33 action: " + action)

def tool_auto_session_write(a):
    """B1: put one pending auto-capture proposal into the auto_session layer.

    NOT an approval: the row is marked auto_session=1, claim_type stays
    third_party_claim and evidence_verified stays 0 (recall_state UNVERIFIED).
    Default recall hides it; include_auto_session=true to read it. Each write
    is on the memory_changes chain and one batch can be rolled back together.
    """
    pid = a.get("proposal_id")
    if not pid:
        return error("proposal_id is required")
    row = db.execute("SELECT * FROM proposals WHERE id=? AND tenant=?", (int(pid), TENANT)).fetchone()
    if not row:
        return error("proposal %s does not exist" % pid)
    if row["status"] != "pending":
        return error("proposal %s is not pending (status=%s)" % (pid, row["status"]))
    src = row["source"] or ""
    if not src.startswith("auto-capture:"):
        return error("E_NOT_AUTO_CAPTURE: auto_session only accepts auto-capture proposals")
    if (row["claim_type"] or "") != "third_party_claim":
        return error("E_NOT_THIRD_PARTY_CLAIM")
    if (row["sensitivity"] or "internal") not in ("public", "internal"):
        return error("E_SENSITIVITY_TOO_HIGH: auto_session accepts public/internal only")
    if int(row["suspicious"] or 0):
        return error("E_SUSPICIOUS: suspicious content is refused from auto_session")
    tgt = row["target"] or ""
    if not (tgt.startswith("notes/capture/") or tgt.startswith("notes/auto/")):
        return error("E_TARGET: auto_session target must be notes/capture/* or notes/auto/*")
    payload = prop_plain(row)
    if payload is None:
        return error("E_VAULT_KEY_REQUIRED: proposal payload is sealed")
    payload = str(payload)
    if len(payload) > 500:
        return error("E_TOO_LONG: auto_session content must be <= 500 chars")
    if not payload.strip():
        return error("E_EMPTY")
    if any(_p.search(payload) for _p in INJECTION_PATTERNS):
        return error("E_INJECTION: injection pattern refused")
    vh = row["value_hash"] or value_hash(payload)
    if db.execute("SELECT 1 FROM memories WHERE tenant=? AND value_hash=? AND deleted_at IS NULL",
                  (TENANT, vh)).fetchone():
        return error("E_DUPLICATE: identical value already in memories")
    batch = (a.get("batch") or "").strip() or ("auto-" + datetime.now(timezone.utc).strftime("%Y%m%d"))
    ts = now()
    cur = db.execute(
        "INSERT INTO memories(ts,target,content,source,proposal_id,tier,last_accessed,mentions,pinned,user_id,derived_from,"
        "tenant,generation,valid_from,valid_to,superseded_by,evidence,evidence_verified,value_hash,"
        "claimant,claim_type,sensitivity,provenance,extractor,enc,kind,quarantined_at,branch,"
        "taint_inherited,taint_from,auto_session,auto_batch) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, tgt, payload, src, int(pid), "L1", ts, 0, 0, row["user_id"] or "default",
         row["derived_from"] or "", TENANT, int(row["generation"] or 0), now_precise(), None, None,
         row["evidence"] or "", 0, vh, row["claimant"] or "", "third_party_claim",
         row["sensitivity"] or "internal", row["provenance"] or "summarised",
         row["extractor"] or "", 0, row["kind"] or "fact", None, row["branch"] or None,
         int(row["taint_inherited"] or 0), row["taint_from"], 1, batch))
    mid = cur.lastrowid
    if row["project"]:
        db.execute("UPDATE memories SET project=? WHERE id=? AND tenant=?", (row["project"], mid, TENANT))
    db.execute("INSERT INTO memory_fts(rowid,content,target,source) VALUES(?,?,?,?)", (mid, payload, tgt, src))
    reindex_grams(mid, tgt, payload)
    mem = db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (mid, TENANT)).fetchone()
    md_path = write_markdown(mem)
    db.execute("UPDATE memories SET md_path=? WHERE id=? AND tenant=?", (md_path, mid, TENANT))
    db.execute("UPDATE proposals SET status='auto_session', decision_note=?, consumed=1 WHERE id=? AND tenant=?",
               ("auto_session batch=" + batch, int(pid), TENANT))
    # RFC-1: an explicit evidence_ref on the proposal becomes an anchor here too (auto_session
    # does not go through memory.approve, so this path must record it itself).
    _eref = (row["evidence_ref"] if "evidence_ref" in row.keys() else "") or ""
    _anchor = None
    if _eref:
        try:
            import mg_evidence_anchor as _EA
            _anchor = _EA.anchor_event(mid, _eref, con=db)
        except Exception as _e:
            db.rollback()
            return error("E_EVIDENCE_REF_ANCHOR_FAILED: " + str(_e)[:160])
    record_change("auto_session", mid, None, row["state_digest"],
                  {"proposal_id": int(pid), "target": tgt, "batch": batch, "auto_session": True},
                  row["branch"] or "main")
    db.commit()
    return result({"status": "auto_session", "memory_id": mid, "batch": batch,
                   "auto_session": True, "state": "UNVERIFIED",
                   "evidence_anchor": ({"event_uid": _anchor["event_uid"],
                                        "quality_rank": _anchor.get("quality_rank")} if _anchor else None),
                   "note": "not an approval: hidden from default recall; include_auto_session=true to read; rollback by batch"})

def tool_auto_session_rollback(a):
    batch = (a.get("batch") or "").strip()
    if not batch:
        return error("batch is required")
    rows = db.execute("SELECT id, md_path, target FROM memories WHERE tenant=? AND auto_session=1 "
                      "AND auto_batch=? AND deleted_at IS NULL", (TENANT, batch)).fetchall()
    if not rows:
        return result({"batch": batch, "rolled_back": 0, "note": "no live auto_session rows for this batch"})
    ts = now()
    ids = []
    for r in rows:
        rid = r["id"]
        ids.append(rid)
        db.execute("UPDATE memories SET deleted_at=?, rolled_back_at=? WHERE id=? AND tenant=?",
                   (ts, ts, rid, TENANT))
        db.execute("DELETE FROM memory_fts WHERE rowid=?", (rid,))
        drop_grams(rid)
        try:
            p = r["md_path"] or os.path.join(MD_DIR, safe_name(r["target"], rid))
            if os.path.isfile(p):
                os.remove(p)
        except Exception:
            pass
    db.execute("UPDATE proposals SET status='auto_session_rolled_back' WHERE tenant=? AND id IN "
               "(SELECT proposal_id FROM memories WHERE tenant=? AND auto_batch=?)", (TENANT, TENANT, batch))
    record_change("auto_session_rollback", batch, None, None,
                  {"batch": batch, "memory_ids": ids, "count": len(ids)}, "main")
    db.commit()
    return result({"batch": batch, "rolled_back": len(ids), "ids": ids})

def tool_auto_session_list(a):
    rows = db.execute(
        "SELECT auto_batch, COUNT(*) n, SUM(CASE WHEN deleted_at IS NULL THEN 0 ELSE 1 END) rolled "
        "FROM memories WHERE tenant=? AND auto_session=1 GROUP BY auto_batch ORDER BY auto_batch DESC LIMIT 50",
        (TENANT,)).fetchall()
    batches = [{"batch": r[0], "count": r[1], "rolled_back": r[2]} for r in rows]
    return result({"batches": batches, "total": sum(b["count"] for b in batches)})

def tool_conversation_search(a):
    q = str(a.get("query") or "").strip()
    if not q:
        return error("query is required for conversation.search")
    limit = a.get("limit")
    try:
        limit = max(1, min(int(limit), 100)) if limit is not None else 20
    except (TypeError, ValueError):
        limit = 20
    clauses, params = ["event_fts MATCH ?"], [_fts_phrase(q)]
    if a.get("session"):
        clauses.append("e.session_uid = ?"); params.append(str(a["session"]))
    if a.get("role"):
        clauses.append("e.role = ?"); params.append(str(a["role"]))
    if a.get("project"):
        clauses.append("e.session_uid IN (SELECT session_uid FROM session WHERE project = ?)")
        params.append(str(a["project"]))
    sql = ("SELECT e.event_uid, e.session_uid, e.role, e.event_type, e.event_time, "
           "substr(e.content,1,800) AS content FROM event e "
           "JOIN event_fts f ON f.rowid = e.event_id "
           "WHERE " + " AND ".join(clauses) + " ORDER BY e.event_id DESC LIMIT ?")
    params.append(limit)
    try:
        con = _ro_connect(CONVERSATION_DB_PATH)
        try:
            rows = con.execute(sql, params).fetchall()
        finally:
            con.close()
    except Exception as exc:
        return error("conversation.search read failed: %s" % exc)
    hits = [{"event_uid": r[0], "session_uid": r[1], "role": r[2],
             "event_type": r[3], "event_time": r[4], "content": r[5]} for r in rows]
    return result({"ok": True, "tool": "conversation.search", "mode": "ro-direct",
                   "source": "conversation.db", "count": len(hits), "hits": hits})

def tool_knowledge_search(a):
    mode = str(a.get("mode") or "").strip().lower()
    if not mode:
        mode = "get" if (a.get("id") and not a.get("query")) else "search"
    limit = a.get("limit")
    try:
        limit = max(1, min(int(limit), 100)) if limit is not None else 20
    except (TypeError, ValueError):
        limit = 20
    try:
        con = _ro_connect(KNOWLEDGE_DB_PATH)
        try:
            if mode == "tag_search":
                tag = str(a.get("tag") or "").strip()
                if not tag:
                    return error("tag is required for knowledge.search mode=tag_search")
                rows = con.execute(
                    "SELECT t.tag, t.item_uid, t.tag_type, t.confidence, "
                    "substr(k.content,1,240) AS content "
                    "FROM item_tag t JOIN knowledge_item k ON k.item_uid=t.item_uid "
                    "WHERE t.tag=? ORDER BY t.created_at DESC LIMIT ?",
                    (tag, limit)).fetchall()
                hits = [{"tag":r[0],"item_uid":r[1],"tag_type":r[2],"confidence":r[3],
                         "content":r[4]} for r in rows]
                return result({"ok": True, "tool": "knowledge.search", "mode": "tag_search",
                               "source": "knowledge.db", "tag": tag,
                               "count": len(hits), "hits": hits})
            if mode == "claim_get":
                cid = str(a.get("id") or "").strip()
                if not cid:
                    return error("id is required for knowledge.search mode=claim_get")
                row = con.execute(
                    "SELECT claim_uid, claim_type, statement, confidence, derived_from, "
                    "status, created_at, review_status FROM knowledge_claim WHERE claim_uid = ?", (cid,)).fetchone()
                if not row:
                    return result({"ok": True, "tool": "knowledge.search", "mode": "claim_get",
                                   "found": False, "id": cid})
                claim = {"claim_uid": row[0], "claim_type": row[1], "statement": row[2],
                         "confidence": row[3], "derived_from": row[4], "status": row[5],
                         "created_at": row[6], "review_status": row[7]}
                return result({"ok": True, "tool": "knowledge.search", "mode": "claim_get",
                               "found": True, "id": cid, "claim": claim})
            if mode == "claim_search":
                q = str(a.get("query") or "").strip()
                if not q:
                    return error("query is required for knowledge.search mode=claim_search")
                status = str(a.get("status") or "accepted").strip()
                _cproj = str(a.get("project") or "").strip()
                _csql = ("SELECT claim_uid, claim_type, statement, confidence, derived_from, status, review_status "
                         "FROM knowledge_claim WHERE status = ? AND statement LIKE ?")
                _cparams = [status, "%" + q + "%"]
                if _cproj:
                    _csql += " AND project = ?"; _cparams.append(_cproj)
                _csql += " ORDER BY created_at DESC LIMIT ?"; _cparams.append(limit)
                rows = con.execute(_csql, _cparams).fetchall()
                claims = [{"claim_uid": r[0], "claim_type": r[1], "statement": r[2],
                           "confidence": r[3], "derived_from": r[4], "status": r[5],
                           "review_status": r[6]} for r in rows]
                return result({"ok": True, "tool": "knowledge.search", "mode": "claim_search",
                               "source": "knowledge.db", "status_filter": status,
                               "count": len(claims), "claims": claims})
            if mode == "get":
                iid = str(a.get("id") or "").strip()
                if not iid:
                    return error("id is required for knowledge.search mode=get")
                row = con.execute(
                    "SELECT item_uid, item_layer, source, session_uid, event_time, "
                    "content_hash, substr(content,1,2000) FROM knowledge_item WHERE item_uid = ?",
                    (iid,)).fetchone()
                if not row:
                    return result({"ok": True, "tool": "knowledge.search", "mode": "get",
                                   "found": False, "id": iid})
                item = {"item_uid": row[0], "item_layer": row[1], "source": row[2],
                        "session_uid": row[3], "event_time": row[4], "content_hash": row[5],
                        "content": row[6]}
                return result({"ok": True, "tool": "knowledge.search", "mode": "get",
                               "found": True, "id": iid, "item": item})
            q = str(a.get("query") or "").strip()
            if not q:
                return error("query is required for knowledge.search mode=search")
            _kproj = str(a.get("project") or "").strip()
            _kpq = " AND k.project = ?" if _kproj else ""
            _kpp = [_kproj] if _kproj else []
            rows = con.execute(
                "SELECT k.item_uid, k.item_layer, k.source, k.session_uid, k.event_time, "
                "substr(k.content,1,800) AS content FROM item_fts f "
                "JOIN knowledge_item k ON k.rowid = f.rowid "
                "WHERE item_fts MATCH ?" + _kpq + " ORDER BY k.rowid DESC LIMIT ?",
                [_fts_phrase(q)] + _kpp + [limit]).fetchall()
            search_mode = "fts5"
            if not rows:
                # FTS5 unicode61 does not tokenize CJK, so Chinese queries such
                # as "记忆" returned 0 despite abundant Chinese content. A LIKE
                # fallback (proven effective in claim_search) keeps the tool
                # usable; report the path so callers can judge result quality.
                rows = con.execute(
                    "SELECT k.item_uid, k.item_layer, k.source, k.session_uid, k.event_time, "
                    "substr(k.content,1,800) AS content FROM knowledge_item k "
                    "WHERE k.content LIKE ?" + _kpq + " ORDER BY k.rowid DESC LIMIT ?",
                    ["%" + q + "%"] + _kpp + [limit]).fetchall()
                search_mode = "like_fallback"
        finally:
            con.close()
    except Exception as exc:
        return error("knowledge.search read failed: %s" % exc)
    hits = [{"item_uid": r[0], "item_layer": r[1], "source": r[2],
             "session_uid": r[3], "event_time": r[4], "content": r[5]} for r in rows]
    return result({"ok": True, "tool": "knowledge.search", "mode": "search",
                   "source": "knowledge.db", "search_mode": search_mode,
                   "count": len(hits), "hits": hits})

def tool_archive_status(a):
    # D4 decision 1: bound .conv-db stores expose no tier/retention/archive
    # structure, so archive.status is DOWNGRADED to not_available but stays
    # registered (9-tool surface). Strictly read-only.
    return result({"ok": True, "tool": "archive.status", "status": "not_available",
                   "scope": str(a.get("scope") or "all"),
                   "reason": "conversation.db and knowledge.db expose no tier/retention/cold/archive data structure; the tool is registered for interface stability only.",
                   "sources": {"conversation": CONVERSATION_DB_PATH,
                               "knowledge": KNOWLEDGE_DB_PATH}})

def tool_retain(a):
    """Hindsight-style retain -> memory.propose (still gated by approval)."""
    content = (a.get("content") or "").strip()
    if not content:
        return error("E_CONTENT_REQUIRED: retain needs content")
    net = (a.get("network") or "experience").strip().lower()
    if net not in _HINDSIGHT_NETWORKS:
        return error("network must be one of: " + ", ".join(_HINDSIGHT_NETWORKS))
    target = a.get("target") or ("notes/hindsight/%s/%s" % (
        net, hashlib.sha256(content.encode("utf-8")).hexdigest()[:10]))
    args = {"target": target, "content": content,
            "source": a.get("source") or ("hindsight:" + net),
            "reason": a.get("reason") or ("Hindsight-style retain (%s)" % net),
            "proposed_by": a.get("proposed_by") or a.get("agent") or "agent"}
    for k in ("evidence", "user_id", "project", "derived_from"):
        if a.get(k):
            args[k] = a[k]
    return _hs_merge(tool_propose(args), {"api": "retain", "network": net})

def tool_recall(a):
    """Hindsight-style recall -> memory.search (governed view by default)."""
    q = (a.get("query") or "").strip()
    if not q:
        return error("E_QUERY_REQUIRED: recall needs query")
    net = (a.get("network") or "").strip().lower()
    if net and net not in _HINDSIGHT_NETWORKS:
        return error("network must be one of: " + ", ".join(_HINDSIGHT_NETWORKS))
    args = {"query": q, "session": a.get("session") or "hindsight-recall",
            "limit": int(a.get("limit") or 5),
            "mode": a.get("mode") or "governed"}
    for k in ("agent", "detail"):
        if a.get(k):
            args[k] = a[k]
    resp = tool_search(args)
    if net:
        try:
            data = json.loads(resp["content"][0]["text"])
            prefixes = ("notes/hindsight/%s/" % net, "hindsight/%s/" % net)
            hits = [h for h in data.get("hits", [])
                    if str(h.get("target", "")).startswith(prefixes)]
            data["hits"], data["returned"] = hits, len(hits)
            data["network"] = net
            resp["content"][0]["text"] = json.dumps(data, ensure_ascii=True)
        except Exception:
            pass
    return _hs_merge(resp, {"api": "recall"})

def tool_reflect(a):
    """Hindsight-style reflect -> memory.search with llm_synthesize=true."""
    q = (a.get("query") or "").strip()
    if not q:
        return error("E_QUERY_REQUIRED: reflect needs query")
    args = {"query": q, "session": a.get("session") or "hindsight-reflect",
            "limit": int(a.get("limit") or 5), "llm_synthesize": True, "mode": "governed"}
    for k in ("agent", "detail", "role", "project"):
        if a.get(k):
            args[k] = a[k]
    return _hs_merge(tool_search(args), {"api": "reflect"})

def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        ensure_pub_file()
        # Phase0 W1: MCP version negotiation. Keep old handshakes accepted
        # while advertising a current stable protocol version by default.
        _client_pv = str(((msg.get("params") or {}).get("protocolVersion") or "")).strip()
        _supported_pv = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
        _pv = _client_pv if _client_pv in _supported_pv else "2025-06-18"
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": _pv,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "ai-memory-gate", "version": SERVER_VERSION,
                           "build_id": BUILD_ID},
            # MCP InitializeResult.instructions (2025-06-18 standard field):
            # ASCII-only for GBK-decoding hosts. Ships usage guidance to every
            # client so agents do not need to read SKILL.md first.
            "instructions": (
                "ai-memory-gate: shared memory across agents. Call memory.search with a "
                "query and your agent name. Optional opt-in params: llm_expand=true "
                "(multi-hop query expansion when recall is empty), llm_synthesize=true "
                "(returns a top-level 'synthesis' string), role='Backend' "
                "(role-visibility filter). Writes require memory.propose followed by "
                "human approval (memory.approve). Check 'build_id' in responses to "
                "verify server version; if abstention or abstain_reasons is present, "
                "state what the store does not know instead of guessing."),
            "_meta": {"io.modelcontextprotocol/serverInfo": {
                "name": "ai-memory-gate", "version": SERVER_VERSION, "build_id": BUILD_ID}}}}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        tools = list(TOOLS)
        if PROXY_CMD:
            # Downstream tools are listed as-is; the gate's own tools stay
            # available so the operator can still audit and configure it.
            tools = [t for t in _PROXY_TOOLS if t.get("name") not in HANDLERS] + tools
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}
    if method == "tools/call":
        p = msg.get("params", {})
        name, args = p.get("name"), p.get("arguments", {})
        # 建议 C: Kollab `agent@device` trusted identity (HMAC token) has
        # highest priority; then ssh bound agent; never trust self-reported
        # labels when either is present. A present-but-invalid token fails
        # closed (E_AUTH_INVALID) instead of downgrading to self-asserted.
        global AUTH_CONTEXT
        AUTH_CONTEXT.clear()
        _bound = (os.environ.get("MEMORY_GATE_BOUND_AGENT") or "").strip()
        _auth_src = "ssh-bound" if _bound else ""
        _auth_ident = None
        _auth_ok = False
        _tok = (args.get("identity_token") if isinstance(args, dict) else None) or \
               (os.environ.get("MEMORY_GATE_IDENTITY_TOKEN") or "").strip()
        if _tok:
            try:
                import mg_plugins as _PLG
                _ID = _PLG.import_plugin("kollab-identity")
                if _ID is None:
                    raise RuntimeError("kollab-identity plugin disabled or missing")
                _ir = _ID.verify_token(_tok, session=str((args or {}).get("session") or ""),
                                       tool=str(name or ""))
            except Exception as _ie:
                _ir = {"ok": False, "reason": "import_error:" + str(_ie)[:80]}
            if not _ir.get("ok"):
                return {"jsonrpc": "2.0", "id": mid, "result":
                        error("E_AUTH_INVALID: %s" % _ir.get("reason", "invalid"))}
            _bound = _ir["agent"]
            _auth_ident = _ir["identity"]
            _auth_src = "kollab-hub"
            _auth_ok = True
        AUTH_CONTEXT.update({"authenticated": _auth_ok, "identity": _auth_ident,
                             "source": _auth_src or "self-asserted"})
        _claimed = None
        if _bound and isinstance(args, dict):
            args = dict(args)
            _claimed = {"agent": args.get("agent"),
                        "proposed_by": args.get("proposed_by"),
                        "approved_by": args.get("approved_by")}
            args["agent"] = _bound
            args["proposed_by"] = _bound
            args["approved_by"] = _bound
        if name not in HANDLERS and PROXY_CMD:
            # v0.22 P1-1: a downstream tool call is gated and recorded before
            # it is forwarded. Unknown tools are never passed through blindly.
            try:
                resp = _proxy_gate(name, args if isinstance(args, dict) else {},
                                   (args.get("run_id") or "proxy") if isinstance(args, dict) else "proxy")
            except Exception as exc:
                resp = error("E_PROXY_GATE: %s" % exc)
            if not READONLY:
                try:
                    _record_execution_receipt(
                        name, args if isinstance(args, dict) else {}, resp,
                        (args.get("session") or args.get("run_id") or "proxy")
                        if isinstance(args, dict) else "proxy")
                except Exception:
                    pass
            return {"jsonrpc": "2.0", "id": mid, "result": resp}
        fn = HANDLERS.get(name)
        refusal = write_refusal(name, args) if (name in WRITE_TOOL_NAMES
                                                or name == "memory.admin") else None
        if refusal is not None and name != "memory.admin":
            return {"jsonrpc": "2.0", "id": mid, "result": refusal}
        if not fn:
            resp = error(f"Unknown tool: {name}")
        else:
            try:
                resp = fn(args)
            except Exception as exc:
                resp = error(f"Tool execution failed: {exc}")
            finally:
                # v0.18 P0: a chain append holds the write lock until its commit.
                # A call that failed between the append and the commit must not
                # keep that lock for the life of the process, and its partial
                # writes must not survive.
                if db.in_transaction:
                    db.rollback()
        if (not READONLY and name in HANDLERS and name != "memory.admin"
                and name in ("memory.propose", "memory.approve", "memory.search",
                             "health.check", "handoff.get")):
            try:
                _record_execution_receipt(
                    name, args if isinstance(args, dict) else {}, resp,
                    (args.get("session") or "") if isinstance(args, dict) else "")
            except Exception:
                pass
        if _bound and isinstance(resp, dict) and isinstance(resp.get("content"), list) and resp["content"]:
            try:
                _txt = resp["content"][0].get("text")
                _d = json.loads(_txt)
                if isinstance(_d, dict):
                    _d["agent_binding"] = {"bound": _bound, "claimed": _claimed, "enforced": True,
                                           "authenticated": _auth_ok,
                                           "identity": _auth_ident,
                                           "source": _auth_src or "self-asserted"}
                    resp = dict(resp)
                    _c = dict(resp["content"][0])
                    _c["text"] = json.dumps(_d, ensure_ascii=False)
                    resp["content"] = [_c] + list(resp["content"][1:])
            except Exception:
                pass
        return {"jsonrpc": "2.0", "id": mid, "result": resp}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    # v0.23 P0-1: anything that is not a tools/call is forwarded untouched to
    # downstream. MCP gains methods faster than any proxy can track; refusing
    # an unknown method would break on the next release. SEP-3415 events/*
    # arrives through this path. Notifications (no id) get no response.
    if PROXY_CMD and method not in ("initialize", "notifications/initialized"):
        try:
            _proxy_start()
            forwarded = dict(msg)
            forwarded["id"] = 9100 + (mid if isinstance(mid, int) else 0)
            resp = _proxy_send(forwarded)
            if mid is None:
                return None
            if resp.get("error"):
                return {"jsonrpc": "2.0", "id": mid, "result": resp}
            return {"jsonrpc": "2.0", "id": mid, "result":
                    (resp.get("result") if "result" in resp else resp)}
        except Exception as exc:
            if mid is None:
                return None
            return {"jsonrpc": "2.0", "id": mid, "result":
                    error("E_PROXY_FORWARD: %s" % exc)}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
