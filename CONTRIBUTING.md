# Contributing to ai-memory-gate

Thanks for taking a look. This is a local-first, MIT-licensed governed memory
server (MCP, stdlib-only) for multiple agents.

## Development setup

```bash
python -m pip install -e .        # editable install (console scripts: mg, memory-gate)
python -m compileall -q scripts
python -m unittest discover -s tests -v
python scripts/mg_pack.py check   # packaging contract (py-modules / entry point / MCPB manifest)
```

Optional local end-to-end checks (need a live store; skip on CI):

```bash
python scripts/mg_eval_fullchain.py
python scripts/mg_acceptance.py
python scripts/selftest_all.py
```

## Ground rules

- **Never edit the audit chain.** `memory_changes` rows are append-only; a broken
  hash is an incident to document (`mg_chain_incident.py`), not something to rewrite.
- **No auto-approve.** Anything that writes authoritative memory goes through
  `memory.propose -> memory.approve`; changes to that gate need an explicit
  rationale and a test.
- **Keep the public tool contract stable.** `TOOLFACE_CONTRACT.json` is frozen;
  changing a tool schema requires `mg_contract.py --bump` and a changelog entry.
- **Add a check when you fix a bug.** If a defect can recur, add it to
  `mg_eval_fullchain.py` / `selftest_all.py` / `tests/` and note it in
  `GOVERNANCE_CHANGELOG.md`.
- **Docs stay in sync.** Run `python scripts/mg_docs_check.py --fix` and
  `mg maintain --note "..."` after edits.

## Pull requests

- Keep changes small and explain the "why" in `GOVERNANCE_CHANGELOG.md`.
- Run the four commands above; include the output summary in the PR description.
- By contributing you agree your changes are licensed under the repository MIT license.

## Reporting issues

- Functional bugs: open an issue with reproduction steps and the `build_id` (`mg status`).
- Security problems: follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
