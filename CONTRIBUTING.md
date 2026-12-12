# Contributing to Kashif

Thanks for being here. Kashif is built in small, reviewable pieces and there is room for
contributors at every level — from a typo to a whole new scanner module.

## Ways to contribute

| Area | Examples | Label |
|---|---|---|
| **Fingerprints** | new product markers, better version extraction | `area:fingerprint` |
| **Feed sources** | new public exploit feeds, parsers for other digests | `area:feed` |
| **Matching** | version-range edge cases, confidence scoring | `area:matching` |
| **LLM adapters** | new providers, better failover and cost tracking | `area:llm` |
| **Docs & tests** | tutorials, fixtures, property-based tests | `good first issue` |

## Development setup

```bash
git clone https://github.com/kashif-scanner/kashif && cd kashif
uv venv && uv pip install -e ".[dev]"
pre-commit install          # optional but recommended
```

Run the checks the CI runs:

```bash
ruff check . && ruff format --check .
pytest -q
```

## Project conventions

- **Python 3.11+**, type hints on public functions, `from __future__ import annotations`.
- **No network in unit tests.** Parsers, matchers and version logic must be pure; use the
  fixtures in `tests/`.
- **Never add a scanner step that is destructive.** Detection and proof only.
- **Every new module must be a function the registry can call**, documented in one paragraph.
- **Keep `assets/brand/` reproducible** — regenerate with the scripts there, never hand-edit
  the generated PNG/SVG files.

## Adding a fingerprint

1. Add a marker to `STATIC_SIGNATURES` in `kashif/assets/fingerprint.py`, or derive it from a
   CVE's Shodan query (preferred — it stays in sync with the feed).
2. Add a fixture in `tests/test_fingerprint.py` with a captured HTML sample.
3. Verify against a lab instance you control.

## Adding an LLM provider

1. If the API is OpenAI-compatible, no code is needed:

   ```bash
   kashif models add name --base-url https://.../v1 --api-key env:KEY --model model-id
   ```

2. Otherwise add an adapter function in `kashif/llm/client.py` and register it in `ADAPTERS`.

## Pull requests

- One logical change per PR, with a short description of the *why*.
- Include tests for behaviour changes.
- Run `ruff` and `pytest` before pushing.
- Reference the issue you are closing (`Closes #123`).

We review within a few days. If a PR goes quiet, ping it — that is a bug on our side, not
yours.

## Commit messages

Conventional commits are appreciated: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`.

## License

By contributing you agree that your work is licensed under AGPL-3.0-or-later, the same terms
as the project.
