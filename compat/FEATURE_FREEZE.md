# Feature freeze · 2026-12-26

**Status: FROZEN.** No new features. Maintenance and guards only.

## Allowed

- bug fixes / security fixes
- evidence / anchor data quality repair (data-level)
- tests, docs, changelog
- compat pins, `mg_evolve` guard, release/maintain
- dependency updates

## Not allowed (without an approved RFC)

- **new scripts** or new MCP tools / new subcommands
- new schema tables/columns or changes to the frozen 12-tool toolface
- new external integrations / adapters
- new evaluation suites

## How to propose an exception

1. Write a 1-page RFC under `review_tmp/` (problem / evidence / cost / risk / rollback).
2. Needs explicit human approval (not auto).
3. The RFC must name what will be frozen back afterwards.

## Frozen inventory (2026-12-26)

- TRACKED: 122 files (after adding this doc)
- MCP tools (TOOLFACE_CONTRACT): 12
- Version: 0.40.1; build: `34591f28e7a5`

## What is still running

- `mg release` → maintain → selftest → acceptance → evolve scan (guard)
- `mg evolve scan` / `compat` / `probe` (guard)
- periodic `mg backup create` (existing)

## How to lift

Explicit human instruction; remove this file and record the date in GOVERNANCE_CHANGELOG.
