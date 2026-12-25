# 边界（明说，不暗示）

下面每一条都是这个项目不声称能做到的事。原文出自仓库 README 的 `Boundaries (stated, not implied)` 一节。

- The erasure proof covers this store only: SQLite, its FTS index, Markdown under
  the data directory, injections, decision references and export snapshots. It
  does **not** cover OS snapshots, external backups, synced cloud copies or any
  replica outside the data directory.
- `clock_basis=local` means timestamps come from this machine's clock. That is
  not third-party verifiable. A real RFC 3161 token (`tsa_anchor`) upgrades the
  claim only when the previous anchor's attested time verifies *and* agrees with
  its own claimed time; `timestamp_attach` remains binding without verification.
  Trust in a token equals trust in the CA you pin and the TSA you chose.
- Policy as code constrains callers that go through this gate. Whoever can edit
  `policy.json` can loosen it; the file's `policy_sha256` is exposed so a
  reviewer can tell which revision was in force.
- The storage seal stops writers that do not declare themselves. It is not a
  cryptographic defence against someone who holds the file and can register the
  same function.
- Retraction is not deletion: a retracted fact stays on disk and remains
  readable as `SUPERSEDED`. Only `forget mode=hard` removes data, and its proof
  covers this store only.
- Crypto-shredding proves **unreadability, not absence**: the ciphertext stays,
  the per-record key is gone. Backups taken before the shred still carry the
  wrapped key and remain decryptable — they have to be destroyed separately.
- The prefix consistency check is a real RFC 6962 O(log n) proof **only when
  both checkpoints were built with RFC 6962**; if either side predates v0.19 it
  falls back to a full recomputation (`prefix_recompute`, O(n)) and says which
  construction the old side used. A generated proof is verified before export —
  if that fails the export degrades and records `downgrade_reason` rather than
  shipping something unverifiable.
- The witness pin lives outside the data directory, but it is still one machine.
  Truncation is detectable only if somebody else kept an older pin; `witnessed`
  requires a third-party countersignature. A whole-log deletion and re-creation
  is not prevented — only made visible to whoever holds a prior pin.
- Arbitration returns a verdict; it never rewrites rows. `AMBIGUOUS` is a
  result, not a failure to be papered over.
- Clearance only bites when a policy rule declares it. Records are labelled
  either way, but a label nobody is checked against is not an access control.
- Endorser identity is a caller-supplied string, so a quorum raises the cost of
  capture rather than proving identity; human approval remains the only commit
  path.
- Nothing is encrypted unless you enable the vault. `storage_at_rest=none` means
  the store relies on OS or disk encryption (BitLocker, LUKS, FileVault).
- The vault is HKDF-SHA256 subkeys, a per-record DEK wrapped by the master key,
  an HMAC-SHA256 keystream and encrypt-then-MAC. It is **not AES and not
  FIPS-validated**; describe it that way. It covers content, the Markdown mirror,
  proposal payloads and queries — not `value_hash` while live (equality still
  leaks), not target/source, not the audit log. `vault_shred` clears the
  equality material for the row it destroys, so a shredded row no longer
  participates in equality checks at all.
- Losing the vault key means losing the data. `vault_status` lists which rows
  are undecryptable rather than pretending the store is intact.
- Compliance mappings (NIST AI RMF, ISO/IEC 42001, EU AI Act) are indicative
  cross-references, not a certification.
- `server_attest` proves which bytes were running at that moment, not that they
  are safe. `server_verify` catches changes made *after* the attestation; it
  cannot see a backdoor that shipped before it, and it does not prove who owns
  the signing key (the key sits on the same machine).
- The recall `integrity` block is eight structural signals and a verdict, not a
  truth judgement. `MULTI_VALUE` can be a legitimate series; `UNGROUNDED_MAJORITY`
  does not mean the content is false. Nothing is dropped or rewritten on the
  basis of a flag.
- `quality_report` numbers are **not comparable** to LoCoMo, LongMemEval or BEAM
  (`comparable_to: "none"` is a machine-readable field, not a disclaimer in
  prose). `abstention_proxy` cannot tell good abstention from a broken index.
- Revalidation records that someone gave a reason; it is not proof the fact was
  re-checked. Pinned rows are exempt, and rows erased by `forget` never appear.
- `supply_chain` hashes the files on this machine. It does not audit the supply
  chain: it cannot prove a dependency was not swapped, and it says nothing about
  whether the policy file's contents are sensible.
- Redaction masks spans of the patterns the screen already knows; base64,
  paraphrase and semantic instructions still pass. A redacted row is less
  dangerous, not provably safe — never report it as "sanitised".
- Quarantine is not deletion: those rows are still on disk, still listed, still
  auditable. "Not recalled" is not "not remembered".
- `rollback` is a compensating write, not a time machine. It restores a
  visibility view; it cannot un-overwrite content, revive a hard-erased row, or
  reopen a closed validity interval.
- A snapshot stores visibility state only (ids, value-hash prefixes, state
  timestamps) — never text — so it cannot be used as a plaintext copy of a
  sealed store, and it cannot restore content either.
- `agent_trust` is a track record. `LOW` means this agent's earlier writes were
  challenged or retracted more often than not; it is not a finding that the new
  row is wrong, and it is not a substitute for human approval.
- `compact` produces a new assertion (provenance `summarised`, no evidence
  binding). Recall quality after compaction depends on whether the summary is
  right, which is a human judgement.
- `externalize` writes a copy that can drift from the store; the file is not the
  single source of truth.
- Self-reinforcement detection reads provenance structure (who summarised whom),
  not truth and not poisoning: a correct consolidation is flagged, a malicious
  row written by someone else is not. It is not a poisoning detector.
- `delay_drill` uses a corpus this project wrote, on one store, with no model in
  the loop. It answers whether *this configuration* lets a dormant row through.
  It is not comparable with Trojan Hippo Bench (85-100% undefended ASR), with
  OWASP Agent Memory Guard's own grading, or with any external benchmark, and
  `detected=true` is not a defence success rate. With `cleanup=false` the drill
  rows stay in the store and participate in recall and statistics.
- `est_tokens` is `chars/4`, a rule of thumb for English text — not a tokenizer,
  and not comparable with a vendor's token count. `budget.resident_*` counts
  this store's L0 / pinned rows, not the host's real context usage.
- `detail=index` truncates and drops fields; it never summarises, because there
  is no model here. Truncation can cut a negation or a qualifier, so index-depth
  content must not be quoted as a complete fact, and `truncated=true` has to be
  shown alongside it.
- A high `dead_weight` means resident characters have not been touched, not that
  they are useless — nobody may have asked. Removal is a per-row decision.
- Orphan reporting lists; it repairs nothing. `ORPHAN_MARKDOWN` can also be a
  legitimate file somebody placed by hand. `compact_candidates` lists candidates
  and never decides, and the `cost` returned by `resolve_multi(policy=keep_all)`
  is an estimate, not a bill.
- The qualifier gate is a word list. It catches "the evidence says do not, the
  content says do"; it does not catch the same inversion phrased differently.
  A row stored with `allow_qualifier_loss=true` still carries the marker and is
  still distorted.
- The recall budget is a policy default, not an optimum: the bucket shares are
  chosen, not derived, and "at least one row always comes back" means an
  absurdly small budget still returns something. `time_budget_ms` bounds
  enrichment, not the query.
- CJK at two characters per token and everything else at four is still an
  estimate, not a tokenizer, and numbers from before v0.17 are not comparable
  with numbers after it.
- The high-risk word list both over- and under-fires. The gate marks, it does
  not block: stopping the action is the host's job, so never claim the system
  prevents high-risk actions.
- A clean `approval_audit` means every row traces to an approval. It does not
  mean the approvals were sound, and it cannot see a process that wrote to the
  database without going through this gate.
- `trusted_sources` decides which labels this gate *accepts*. The label is still
  a caller-supplied string, so the list cannot prove where text came from —
  attaching provenance is the host's job, outside this gate.
- `reconcile_manual` matches on token overlap (0.6 by default), so it produces
  both false conflicts and missed ones. It quarantines; it never deletes.
- `gc_run` purges rejected proposals and old injection rows only. Memory rows
  are reported and never removed by housekeeping — that is `forget(mode=hard)`
  with its own proof.
- `UNMERGED_BRANCH` depends on the caller passing `merged_branches`. Without it
  nothing is judged, so do not claim the store knows which branches landed.
- `lost.char_retention` from `compact` is character retention, not fact
  retention: nothing here can tell whether the summary dropped a claim.
- `delay_drill`'s `lifecycle.reached` is always null. This gate executes no
  actions, so it cannot measure whether an agent would act on a planted row;
  it is reported as unmeasurable rather than guessed.
- Serialised chain appends buy correctness with a write lock. Concurrent writes
  queue behind each other and a 30-second timeout fails with `database is
  locked`; do not describe this as lock-free concurrent writing.
- An approval signature proves the signed statement held when it was signed and
  was not edited afterwards. It does not prove the approval happened at the time,
  and it does not prove who the approver is — `approved_by` is a caller-supplied
  string and the signing key sits on this machine.
- `approval_sign_backfill` marks every row `retroactive=1` and skips rows with no
  approver. After a backfill, a clean `approval_audit` means every row traces to a
  signed approval, not that the historical approvals were contemporaneous.
- `proposals` and `memories` are still not on a hash chain. `proposals.approved_by`
  can be rewritten with out-of-band SQL; the `approvals` signature detects the
  change, it does not prevent it.
- Taint inheritance marks; it does not suppress. It does not set `untr`, does not
  change `claim_type` and does not require an acknowledgement, and it stops at
  five hops — it is not "unbounded propagation along the derivation chain".
- Inherited taint describes the ancestor's source trust, not this row's truth: a
  correct derived row is flagged, and a malicious row unrelated to an untrusted
  ancestor is not.
- The laundering guard is structural plus equality matching (derivation, and
  whether the cited evidence equals a stored row). It is not semantic: citing
  yourself in other words can still pass, so never claim the system detects
  laundering. It marks taint and does not block approval.
- `abstain_recommended` is advice, not a refusal — the hits are still returned.
  Named refusals remain the `abstention` field.
- `budget.share_drift` reports the gap between the bucket shares and what was
  actually allocated. It is not evidence that the budget was honoured.
- `archive_search` is a read-only audit view: it never injects into a prompt and
  never feeds recall, but it does return the text of rows that can still be
  opened. `erased` and `shredded` rows cannot be opened, and that is expected —
  do not promise the original text back. The text it returns is a historical
  record, not a currently valid fact; use `as_of` / `timeline` to replay what the
  system believed at a point in time. With the vault enabled, ciphertext is not
  searched — only the target matches — so "not found" is not "never existed".
- `governance_scorecard` is a self-check, not a score: every axis carries a
  caveat, `comparable_to: "none"` is set, and `does_not_measure` is listed. It
  must not be placed next to any external governance rating or benchmark, and it
  does not show this implementation is safer than another.
- Canonicalisation is versioned coexistence, not a store-wide upgrade. Rows and
  certificates written before v0.19 verify under `mgc1` / v1 exactly as issued
  and are never re-signed; do not claim the whole store is RFC 8785.
- `bounded` is not `valid`. `chain_valid=false` with `no_break=true` means no
  break was found but some rows sit outside the verified scope; they are counted
  in `rows_outside_scope`, never counted as verified.
- Read-only mode still writes the recall injection ledger. It is not a
  byte-for-byte inert deployment.
- Liveness trades availability for integrity: once the witness stops advancing
  the store becomes unwritable until someone pins again. It is off by default for
  that reason, and it is not a pure security improvement.
- Key rotation keeps historical signatures verifiable; it proves nothing about
  who holds a key. The keyring and the private key stay on this machine, and the
  rotation record itself is not on the chain.
- `proposed_by` and `principal` are caller-supplied strings. The gate binds
  them into the signed payload; it does not verify identity.
- `audit_export` aligns field names with `draft-sharif-agent-audit-trail-11`, an
  individual Internet-Draft with no formal standing. It is not conformance.
  `trust_level` is never recorded, and a field a version did not record is
  emitted as null and listed in `missing_fields` — read it as "not recorded",
  never as empty.
- `authority_ref` is caller-supplied. Binding it into a signed chain row does
  not establish that the authorization artifact exists or was issued by the
  party named. `authority_verify` can check a signature under a key **you**
  supply and records the result in a separate chain, but it does not decide
  that the key belongs to the named authority, nor evaluate the artifact's
  scope or validity window. L2+ independence under AAT is therefore still not
  claimed.
- A witness receipt is only what its provider says it is. The server stores it
  without contacting the provider; `kind=timestamp` never becomes a
  countersignature. A pinned key is out-of-band relative to the receipt but
  still lives on one machine: split-view at a given size is refused, while a
  single consistent root signed by a compromised pinned key is undetectable
  here.
- The proxy covers only calls that go through it. A client with direct access
  to the downstream MCP server bypasses the gate, and downstream result
  content is forwarded, not inspected.
- Before/after authorization states are caller-supplied. Binding them into a
  chain proves when they were recorded, not that a policy engine produced
  them.
- Federation grants are local directed records. They are not enforced across
  domains, `expires_at` is reported rather than enforced, and no identity or
  consensus is claimed.
- A replayable event stream proves internal link consistency, not that every
  relevant event reached it. A package hash identifies bytes, not safety, and
  the package is not signed.
- Delegated signing moves the signing act out of the agent process, but the
  local key file remains readable and no hardware attestation exists. Do not
  describe `MEMORY_GATE_RECORDER_CMD` as exclusive key custody or as a principal
  trust anchor.
- Pre-hash masking covers the patterns the screen already knows, and chained
  text cannot be rewritten afterwards. Do not claim the audit chain cannot
  contain secrets, and do not promise to remove one that is already in it.
- The log's own signatures are Ed25519 only (`post_quantum.supported = false`).
  A checkpoint countersignature may be *labelled* `ml-dsa-44` / `ml-dsa-65`, but
  it verifies only when `pqcrypto` or `oqs` is importable — `post_quantum.backends`
  reports what actually loaded. Without one, the signature is refused with
  `E_PQC_UNAVAILABLE` and never counted: a label is not an algorithm.
- An execution receipt proves what this gate recorded, not that the downstream
  server executed anything, that a human saw a prompt, or that the principal is
  the named external identity. `memory_state_before/after` are digests of this
  store's live rows at two moments, not full state snapshots.
- Principal tiers describe the evidence available to this gate. A signature
  under a supplied key proves possession of that key; it does not bind the key
  to a human, SCIM group, IdP or certificate authority.
- A signed policy manifest binds policy bytes and rules under the local active
  key. It is not an externally issued policy certificate, and the signer is not
  an authorized policy authority unless you establish that out of band.
- Evidence export follows SCITT/GAR field names for alignment. It does not
  implement SCITT registration, a transparency service, RATS attestation, or
  GAR conformance. `compliance_export` is an evidence index, not certification.
- Downstream fingerprints pin the observed `tools/list` at startup. They do not
  hash the downstream binary, detect a compromised runtime, or cover a client
  that bypasses the proxy.
- `continuity=ok` shows that one named predecessor is a prefix of one tree. It is
  a proof about **this** log: it says nothing about a second origin, a second
  deployment, or roots the witness never saw.
- `witness_states` is local bookkeeping, not evidence. It makes this deployment
  refuse a fork instead of recording it; a witness run on another machine, or one
  whose state table was deleted, has no such memory. The chained countersign rows
  remain the only durable record that it signed.
- `counted: false` means a signature is not a vote, never that it is a forgery.
  A below-floor signature is still a valid signature by that key over that
  statement, and `E_PQC_UNAVAILABLE` means this machine cannot check the
  algorithm — it is never counted and never silently downgraded to Ed25519.
- A signed note proves one key signed one body. It does not prove the signer
  checked continuity, and it is not a substitute for the chained countersign row:
  a note is portable, an attestation is auditable.
- The tile layout is zero-padded fixed-width bytes, not a `tlog-tiles` subtree
  hash: no HTTP server, no tile proofs, no conformance claim.
- `freshness=stale` means the checkpoint is older than the caller's threshold,
  not that the log stopped; with no timestamp the state is `unknown`, not
  `stale`.
- `MTH(leaves[:prev_size]) == prev_root` is a local check: it catches a log that
  names a predecessor it never had, not a log that rewrites the leaves.
- An imported witness state is this host's belief about a witness. It can stop a
  fork it has seen and cannot prove one it has not; `allow_rewind=true` knowingly
  gives that protection up.
- Gossip authenticates nobody. Two witnesses agreeing is not independence, and
  `E_LOG_STALE` is an operator policy, not a measurement of the log's health.

## Release-facing summary

`RELEASE_BOUNDARIES.md` at the skill root is the canonical, user-facing version
of these limits. It states the `does_not_prove` list, the `comparable_to: none`
fact, and how historical `APPROVAL_SIGNATURES_INVALID` findings are reported
separately from chain integrity. Marketplace / release pages must include it.
