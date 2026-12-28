# Contributing to Volk

Thanks for helping build an evidence-first defensive harness.

## Ground rules

1. **Read-only by default in v0.1.** `response_enabled` enables the response-policy checks but adds no write capability or execution path. Without an explicit design and security review, do not add write, isolate, block, quarantine, delete, exclusion or credential-change methods to connectors, tools or the workflow. Containment is out of scope for v0.1.
2. **No model-controlled execution.** Models may propose plans, queries, findings and recommendations. The harness owns state, budgets, tool policy, evidence and stage gates.
3. **Evidence or it did not happen.** New finding/claim fields must preserve evidence citations. Do not loosen citation validation without tests.
4. **Default-deny for tools.** New MCP or external tool integrations start denied and must be read-only.
5. **No secrets or real tenant data in tests, fixtures, issues or screenshots.** Use synthetic values; never commit real API keys, tenant IDs, customer data or live indicators that could be harmful.
6. **Honest coverage labels.** An empty or partial result must never be presented as proof of absence. Custom connectors and sources that cannot be checked must remain visibly unverified.

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints.txt -e ".[dev]"
pytest
./scripts/dev.sh
```

For browser smoke checks:

```bash
python -m pip install -c constraints.txt playwright
python -m playwright install chromium
python scripts/browser_smoke.py --browser chromium
```

`constraints.txt` is the tested dependency set; update it deliberately when changing dependencies and rerun CI. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for operator deployment instructions and [docs/RELEASING.md](docs/RELEASING.md) for packaging, manifest and release checks.

## Pull requests

- Keep changes focused; one concern per PR.
- Add or update tests (`pytest`) for behaviour changes.
- Update docs when you add a connector, provider, MCP behaviour, methodology rule, audience projection or security control.
- `pytest` must pass. If you change `assurance.py`, `source_checks.py` or `query_shape.py`, also run the offline regression scenarios in `tests/offline/`: they must keep passing with no new all-clear.
- Do not weaken the containment guard, CSRF/auth checks, citation sanitizer, coverage honesty or privacy projection to make a test pass.
- Run `python scripts/release_manifest.py dist/*` after a build when touching packaging.

## Feedback and issue process

Use the structured issue templates under `.github/ISSUE_TEMPLATE/`:

- **Bug report** — build/commit, install path, browser, expected versus observed result and minimal synthetic steps.
- **Incorrect evidence or coverage decision** — the minimal synthetic rows, the expected state/reason and the actual reason code. Never attach real tenant logs or customer screenshots.
- **Feature request** — the problem, proposed workflow and privacy/read-only impact.

Security reports follow [SECURITY.md](SECURITY.md), not public issues. Do not upload real telemetry, credentials, setup codes, databases, recordings or tenant screenshots anywhere in the repository or issue tracker.

## Adding capabilities

| To add… | Do this |
|---|---|
| Telemetry platform | Try the configurable `custom_http` connector first; for a special protocol add a `BaseConnector` subclass with `test()` + `run_query()` only; register in `CONNECTOR_KINDS` and `CONNECTORS`; add `respx` tests; document scopes in `docs/CONNECTORS.md` and `docs/SECURITY.md` |
| LLM provider | `LLMProvider` adapter in `app/providers.py`; add to `PROVIDER_KINDS`; test with mocked HTTP |
| Threat-intel source | Try the configurable `custom_http` provider first; otherwise extend `app/ti.py`; add to `TI_KINDS`; normalise to the existing result shape; test parsing, errors and scope controls |
| Detection output type | Add to `DETECTION_OUTPUT_TYPES` and prompt schema; ensure it stays a draft |
| Methodology change | Update `app/methodology.py` (single source of truth), `docs/METHODOLOGY.md`, tests and UI copy |

## Code style

- Python 3.11+; type hints where practical; Pydantic for request/schema validation.
- No new mandatory infrastructure for the core: SQLite + local files by default.
- Keep the UI responsive and keyboard-accessible; no external CDN dependencies.
- Never import test-only stand-ins into the application; keep synthetic fixtures under `tests/` and never ship real tenant data.

## License

By contributing you agree that your contributions are licensed under Apache-2.0.
