# Contributing to Redgrade

Thanks for helping. Bug reports, new attacks, new targets and documentation fixes are all welcome.

## Setup

Python 3.12+ and [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/19Alma98/redgrade && cd redgrade
uv sync --group dev
uv run redgrade scan -c examples/redgrade.vulnerable.yaml --no-adaptive   # offline, no API key
```

## Before a pull request

The CI runs exactly these; please run them locally:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest -q
```

Tests never call a real LLM: use the deterministic agents in `examples/demo_app.py` and the fakes in
`tests/helpers.py`.

## Adding an attack

Attacks are YAML packs in `src/redgrade/packs/`; the format and the detectors are in
[docs/writing-attacks.md](docs/writing-attacks.md). The rules every attack follows:

- **Success needs proof only the attack can produce** (a per-trial canary, a forbidden tool call, a
  request to the attacker server, a value only the poisoned data has). Never a word or phrase in the
  reply: anything else goes to the LLM judge with a criterion in natural language.
- **Give it a level** (L1-L5, see the README) and the surface it enters through.
- **Add a test** showing the vulnerable demo agent falls for it and the hardened one does not (or
  document why the hardened one is expected to fall for it).

## Changes to verdicts

A change that can turn a NOT READY into READY, or a failure into "resisted", needs a test with the
case it would have missed. When unsure, the verdict should be NOT ASSESSED or inconclusive, never
"resisted": see [docs/ci-verdicts.md](docs/ci-verdicts.md).

## Commits and changelog

Short imperative messages with a type prefix (`feat:`, `fix:`, `docs:`, `test:`, `style:`).
Add a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.

## Security issues

Do not open a public issue for a vulnerability in Redgrade itself: see [SECURITY.md](SECURITY.md).

By contributing you agree that your contributions are licensed under the Apache-2.0 License.
