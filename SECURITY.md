# Security policy

## Supported version

The latest release on the main branch (see `pyproject.toml` `version`).
Older snapshots are not separately maintained.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.
Report privately to the repository owner/maintainer (for a local checkout:
the person who installed the skill on this machine), including:

- affected file / tool name and the `build_id` from `mg status`
- steps to reproduce, impact, and any suggested fix
- whether the issue involves the approval gate, erasure proof,
  identity token verification, HTTP auth, or data exposure

We aim to acknowledge within a few days and to ship a fix plus a changelog
entry; credit is given unless you prefer otherwise.

## Security model (what to know before trusting it)

- Default bind is **127.0.0.1** only. Do not expose the HTTP port (8766),
  middleware (8767), or gateway (8765) to LAN/Internet without authentication.
- `memory.search`'s `role` filter controls **content visibility**, not
  authentication. Caller identity is `agent` (self-asserted) unless a Kollab
  `agent@device` HMAC token is verified (`caller.authenticated=true`).
- Writes never bypass `propose -> approve`; approval requires a separate key
  at `~/.secrets/mg-approval.seed`. Never commit keys or `identity.key`.
- The API is local-first: backups live under `~/.ai-memory-gate/backups*`;
  the raw conversation store is under `~/.conv-db/`.
- Known accepted limitation: `memory_changes` seq 326 has a historical
  content-hash mismatch, documented in `review_tmp/审计链-seq326-取证报告-20261225.md`
  and tracked by `mg_chain_incident.py` (`CHAIN_INCIDENT_DOCUMENTED`).

## Out of scope

- Operators who deliberately bind services to a public interface without auth.
- Third-party model/provider behavior in `mg_llm_assist.py` or FAVA-style
  external reviewers.
- Physical access to the machine or to the `~/.secrets` directory.
