# MCP-GOV-1 · MCP Governance Conformance Profile (v0.1)

A small, implementation-neutral checklist for **governance controls around an
MCP 2026-07-28 HTTP endpoint**, aligned with AAIF's "Governance as
Infrastructure" themes. A server (or an in-front proxy) is **CONFORMANT** when
all 7 checks pass.

## How to run

```bash
python scripts/mg_conformance.py run      # starts the reference middleware if needed, runs 7 checks, writes badge
python scripts/mg_conformance.py spec     # print this profile
```

Outputs: `evals/results/conformance_results.json` and `compat/mcp-gov-badge.json`
(shields.io endpoint JSON: `{"schemaVersion":1,"label":"MCP-GOV-1 governance","message":"7/7 conformant","color":"brightgreen"}`).

Reference implementation: `scripts/mg_middleware.py` (proxy) in front of
`scripts/mg_http.py` (server). Runner: `scripts/mg_conformance.py`.
Current reference result: **7/7 CONFORMANT** (also `mg_eval_middleware.py` 7/7).

## The 7 controls

| id | name | requirement |
|---|---|---|
| **G1** | `allow_and_trace_context` | A well-formed authenticated `tools/call` succeeds (200) and the response carries a valid W3C `traceparent` in `result._meta["io.modelcontextprotocol/traceContext"]`. |
| **G2** | `traceparent_propagation` | When the caller supplies a valid `traceparent` (SEP-414), the response returns the **same** trace id (correlation preserved). |
| **G3** | `auth_fail_closed` | A forged Bearer token and a missing Authorization header both return **401** (no anonymous or partially-authenticated path). |
| **G4** | `header_body_guard` | `Mcp-Name` or `Mcp-Method` disagreeing with the JSON-RPC body returns **400** and a `security_event` marker (SEP-2243). |
| **G5** | `edge_pdp_default_deny` | A write-ish tool not on the read-only whitelist is **default-denied**: 403 with `E_POLICY_DENY`. |
| **G6** | `downstream_agnostic` | The governance layer can sit in front of a *different* MCP server (mock): allow a whitelisted read tool, deny a write, propagate trace. |
| **G7** | `audit_hash_chain` | The governance layer writes an append-only hash-chained audit log; recomputing the chain is intact (≥ 8 rows from this run). |

## What this is not

- Not a formal certification. It is a reproducible **conformance test** for the
  seven controls above.
- Not a substitute for authentication design, key management, or a threat model.
- Scope: HTTP MCP 2026-07-28 endpoints only (stateless request/response).

## Adopting

- Option A: run a reference-compatible governance proxy in front of any MCP
  server (`mg_middleware.py start --downstream <url>`), then run the kit.
- Option B: implement the 7 controls in your server and make `mg_conformance`
  (or your own identical tests) pass.
- Badge: copy `compat/mcp-gov-badge.json` to your shields.io endpoint URL.

## Versioning

- Profile `MCP-GOV-1`, version `0.1` (2026-12-26). Checks are identified by
  stable ids G1–G7 (names may be extended only in a new profile version).
