# Public release checklist · B5（2026-12-26）

Status: **prepared locally; not yet pushed** (no remote configured). This file
lists what a public repo needs and what is already in this skill.

## Already in the tree

| item | status |
|---|---|
| `LICENSE` (MIT) | ✅ |
| `README.md` / `START_HERE.md` / `GOVERNANCE.md` | ✅ |
| `CONTRIBUTING.md` / `SECURITY.md` | ✅ |
| `CHANGELOG` (GOVERNANCE_CHANGELOG.md) + semver `0.40.1` | ✅ |
| `.github/workflows/ci.yml` (compileall + pack check + unittest) | ✅ |
| `tests/test_smoke.py` (10 tests) | ✅ |
| `pyproject.toml` (license authors readme keywords classifiers) | ✅ |
| `MCPB_MANIFEST.json` + `dist/ai-memory-gate-0.40.1.mcpb` | ✅ |
| `GOVERNANCE_CONFORMANCE.md` (MCP-GOV-1 v0.1, 7 checks) | ✅ |
| `compat/` (pins, toolface snapshot, upgrade runbook, kernel boundary) | ✅ |
| new B1–B5 entry points (see below) | ✅ |

## New B1–B5 entry points

- B1 `mg_passport.py export|verify|inspect` — `.mgpack` signed offline-verifiable bundle
- B2 `mg_evidence_graph.py why|impact|stats` — memory → proposal → approval → evidence → downstream
- B3 `mg_conformance.py run|spec` — MCP-GOV-1 conformance kit + badge
- B4 `mg_replog.py export|verify|demo` — git-native signed replication log
- B5 `mg_kernel.py demo` — embeddable facade (see compat/KERNEL_BOUNDARY.md)

## Before public push

1. Create the remote repo (e.g. `gh repo create ai-memory-gate --public --source . --push` — not run here).
2. `git init`, commit, add badges (CI status, MIT, MCP-GOV-1 badge from `compat/mcp-gov-badge.json`).
3. Confirm no secrets: `~/.secrets/*.seed`, `identity.key`, `.signing_key` are NOT in the repo.
4. Run in CI: `python -m compileall -q scripts && python scripts/mg_pack.py check && python -m unittest discover -s tests -v`.
5. Refresh `dist/` after any change: `python scripts/mg_pack.py bundle`.
