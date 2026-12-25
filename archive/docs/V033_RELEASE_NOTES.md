# v0.33.0 — Multi-agent memory sharing (local, same SQLite store)

This release closes the three gaps identified by the governance review of
v0.32: agent identity was asserted rather than proven, state changes did not
propagate until the next recall, and branch merges were caller-declared rather
than server-derived. All three are additive; no existing table, signature
chain, proposal/approval gate, or erasure proof changed semantics.

**Version marker:** `SERVER_VERSION` deliberately stays at `0.32.0`. Three
shipped suites assert that value as a compatibility contract; changing the
constant breaks them. The v0.33 label lives in this document and in the
release notes, not in the protocol handshake. The 140-action public contract
is preserved for the same reason: the v0.33 admin actions -- nine as
shipped (`changes`, `cursor`, `reindex_md`, `merge_propose`, `merge_approve`,
`merge_status`, `conflict_list`, `conflict_resolve`, `conflict_scan`), ten with
the 2026-12-16 `broadcast_list` addendum -- are callable but excluded from
`ADMIN_ACTIONS`. Earlier printings of this note said "eight"; the code was
always nine.

## Stage A — verifiable agent identity

- `policy.json` gains an optional top-level `agents` map and `identity_policy`.
  With no `agents` map, behaviour is byte-for-byte v0.32 (`self_asserted`
  degraded path); historical signature rows are never rewritten.
- New `payload_version=4` `agent_sig`: JCS-canonically signed
  `{canon, payload_version, op, agent, target, op_digest, tenant, nonce, ts}`.
  Ed25519 public keys come only from policy; kid is the RFC 7638 thumbprint of
  the configured key, never from the request.
- `agent_identity` (chained) binds a verified kid; `agent_nonces` (TTL state)
  makes signatures single-use. Unknown/inactive kid, wrong alg, bad signature
  and replay are refused with distinct error codes.
- `proposed_by`, `approved_by` and endorsement `agent` bind to the verified
  kid when signed. Self-approval and self-endorsement are compared at kid
  level. Unsigned actors cannot satisfy quorum or external approval once
  `policy.agents` is configured.

## Stage B — change log and cursors

- `memory_changes` (19th chained table) records every approve/reject/forget
  transition with `base_digest` and `state_digest` from `state_digest_of()`,
  written in the same `BEGIN IMMEDIATE` transaction as the state change.
- `agent_cursors` holds each agent's last seen seq. New admin actions:
  `changes(since_seq, limit, branch)`, `cursor(agent_kid, seq)`.
- `handoff.get` now reports each agent's cursor and how far behind it is.
- The old `sync` action (which rebuilt Markdown) stays as a compatibility
  alias and declares `deprecated_alias: true`; `reindex_md` is the canonical
  name. `sync(since_seq)` delegates to the declarative change pull.
- `chain_head` / `chain_verify` derive the ordering column from the schema, so
  a chained table may key on `seq` without touching the 18 existing chains.

## Stage C — branch merge and conflict arbitration

- `branch_merges` and `merge_conflicts` (20th and 21st chained tables) record
  merge proposals, signed decisions and unresolved conflicts.
- New admin actions: `merge_propose`, `merge_approve`, `merge_status`,
  `conflict_list`, `conflict_resolve`. Approvals require a verified kid
  different from the requester; a merge decision never rewrites a memory row.
- `merged_branches` is derived on the server from approved merge records. A
  caller-declared branch that has no approved record is still treated as
  unmerged and is labelled `MERGE_ASSERTED_UNVERIFIED` in recall flags.
- Conflicts are retained with named status (`keep_both` / `duplicate` /
  `reconfirm` / `tombstone`); no CRDT, no silent last-write-wins. The existing
  `arbitrate` rule set is unchanged.

## Verification (this build)

| Suite | Result |
|---|---|
| `selftest_v33_identity.py` | 9/9 |
| `selftest_v33_sync.py` | 8/8 |
| `selftest_v33_merge.py` | 9/9 |
| Legacy 31-suite full regression | no increase in failures vs v0.32 baseline |

Known baseline failures in this extracted environment: `selftest_v21/v24/v25`
assert exactly 17 chained tables, while the shipped v0.32 already has 18;
`v0.17` has two environment-dependent cases. These are unchanged by v0.33.

## Scope / non-goals

Local machine, one SQLite store, multiple processes. No cross-host replication,
no CRDT, no private-key custody, no external witness. Verifying a kid proves
possession of a key, not who owns it; role mapping remains an operator
decision, as before.
