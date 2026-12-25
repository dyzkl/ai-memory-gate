# compat/ · 升级守门（R8.4）

Purpose: pin the versions of the mature products in the recommended combo
(Kollab + Hindsight + FAVA Trails; SuperLocalMemory as the erasure-compliant
variant) and snapshot our own tool contract, so silent upgrades become a
reviewable finding instead of a broken integration.

## Files

- `compat.json` — for each external product: `pin` (the version we tested
  against), `probe` (how to detect the installed version), `watch` (release
  feed), `expected_surface` (the capability we depend on).
- `toolface.json` — snapshot of `TOOLFACE_CONTRACT.json` (sha256, tool_count,
  tools). Written by `mg evolve compat --snapshot`.

## Commands

```bash
mg evolve compat             # check installed vs pin + toolface snapshot drift
mg evolve compat --snapshot  # record current toolface (after an intentional bump)
mg evolve scan               # also includes L4 compat findings (P1 drift / P2 toolface change)
```

Statuses: `match` · `drift` (installed != pin → P1) · `not_installed` (skip) ·
`unpinned` (no pin yet, e.g. hindsight before first install).

## Policy

- **Never auto-upgrade.** A drift is a finding to review: read the changelog,
  run the contract tests in an isolated copy, then either update `pin` here or
  roll back.
- Network fetch is optional; `compat.json` `watch` URLs are for manual/signal
  capture via `mg evolve signal --url ...` (urllib is blocked on this host).

## More (P2)

- `UPGRADE_RUNBOOK.md` — step-by-step canary upgrade procedure (0.33→0.35 experience encoded)
- `upgrades.jsonl` — append-only upgrade ledger (from/to, canary checks, backup path)
- `mg evolve compat --watch` — also print each product's release feed URL
- `mg evolve compat --probe` — import the external API and read a sample (Kollab CrystalStore)
