## 10.24 The multi-agent round: identity, change propagation and merge (v0.33)

Review of v0.32 established that the store was shared across processes, but
three things were caller-asserted rather than proven: who an agent was, whether
another agent had seen a change, and whether a branch had merged. v0.33 closes
these with additive tables and parameters. No existing row, signature chain or
approval gate was rewritten.

**Identity.** `policy.json` may carry an `agents` map: kid -> `{pub_hex, label,
role, alg, active}` plus `identity_policy`. The kid is the RFC 7638 thumbprint
of the configured Ed25519 public key, computed by the existing `_signer_kid()`.
A signed operation carries `agent_sig` over the RFC 8785 canonical body
`{canon, payload_version:4, op, agent, target, op_digest, tenant, nonce, ts}`.
Verification reads the public key from policy only, rejects unknown/inactive
kids, wrong algorithms, bad signatures and replayed nonces with distinct error
codes, and binds the verified kid into `proposed_by` / `approved_by` /
endorsement `agent`. Once an `agents` map is configured, an unsigned actor is
`self_asserted` and cannot satisfy quorum, external approval, or merge
approval. With no `agents` map, behaviour is v0.32.

**Change propagation.** `memory_changes` is an append-only chained log with
`seq, tenant, kind, object_id, actor_kid, base_digest, state_digest, branch,
state_json, ts`. It is written in the same `BEGIN IMMEDIATE` transaction as the
state transition it describes. `agent_cursors` records each agent's last seen
seq. `memory.admin(action=changes, since_seq=...)` is a declarative pull; it
never auto-merges content. `memory.admin(action=cursor, agent_kid=..., seq=...)`
advances a cursor, and rejects a seq ahead of the log. `handoff.get` reports
each agent's cursor and behind count. The old `sync` action (Markdown rebuild)
survives as a deprecated alias, declares `deprecated_alias: true`, and has the
canonical name `reindex_md`; `sync(since_seq)` delegates to the change pull.

**Merge.** `branch_merges` and `merge_conflicts` are chained. A merge proposal
records the claimed memory ids and the conflicts it detected; approval requires
a verified kid different from the requester and writes only a decision status.
`merged_branches` is derived on the server from approved merge records. A
caller-declared branch without an approved record is still treated as unmerged
and is labelled `MERGE_ASSERTED_UNVERIFIED`. Conflicts are retained with named
statuses; no CRDT, no last-write-wins, no memory row is deleted by a merge.

**Chains.** `agent_identity`, `memory_changes`, `branch_merges` and
`merge_conflicts` join `chain_verify` and the export/replay commands. The
ordering column is derived from each table's schema (`id`, or `seq` where that
is the key), so the pre-existing chains are byte-identical. The public contract
of 140 admin actions is preserved: the v0.33 actions (nine as shipped, ten with the
2026-12-16 `broadcast_list` addendum) are callable through the admin dispatcher but are intentionally not added to `ADMIN_ACTIONS`, so
callers that assert the action count keep working.

**Boundaries.** Verifying a kid proves possession of a key, not ownership of an
identity; role mapping remains an operator decision. This is local, single-store
multi-agent sharing, not cross-host replication or consensus. Private keys never
enter the server. Erasure proofs still cover this store only.
