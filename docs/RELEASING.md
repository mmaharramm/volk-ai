# Releasing and maintaining Volk

This checklist keeps a public Volk release deliberate, reviewable and reproducible. It is written for maintainers.

## 1. Public repository boundary

- Keep private working repositories, coordination notes, development exports and personal workspace data out of the public project.
- Publish from a clean reviewed export or a dedicated public repository, never by mirroring a private development repository or its full history. If a public repository already exists, develop public changes from that tree so old private history cannot return through a merge.
- Before a release, use `git ls-files` and inspect every artifact (source archive, sdist, wheel) for private notes, local absolute paths, runtime databases, keys, recordings and real identifiers. Do not ship test-run outputs, recorded benchmark results, customer screenshots or internal review documents in the public repository.
- Run a dedicated secret scanner over the exact public tree/history being released. The limited offline scan in `scripts/release_manifest.py` is a structural guard, not a replacement for a full secret scan.
- Keep the public tree focused: the banner, current interface assets, source, tests, scripts and user/operator documentation. Do not ship alternative design iterations or development documents.
- Record the private source commit/export mapping in the maintainers' release record (not in the public tree).

## 2. GitHub repository settings

- Enable **GitHub private vulnerability reporting** under repository Security settings before inviting reports, and confirm the advisory form works from a non-maintainer account. Update `SECURITY.md` if the reporting route changes; keep a monitored fallback if available.
- Restrict who can push to `main`; require pull requests and passing CI.
- Review repository description, topics, license detection, README links and the social preview before launch. Upload `docs/brand/volk-social.jpg` (1280 × 640) in the repository social preview setting; adding the file to Git does not configure the preview.
- Tag the first public prerelease only after the CI matrix, package, browser and container jobs pass on the release commit.

## 3. Dependency and artifact checks

The tested dependency set is pinned in `constraints.txt`. Update it deliberately when upgrading dependencies, then rerun CI on Python 3.11 and the current Python version.

```bash
# From the repository root
uv build
python scripts/release_manifest.py dist/*.whl dist/*.tar.gz

# Fresh install outside the checkout
python3 -m venv /tmp/volk-release-venv
/tmp/volk-release-venv/bin/python -m pip install -c constraints.txt dist/volk-0.1.0-py3-none-any.whl
cd /tmp
VOLK_DATA_DIR=/tmp/volk-release-data /tmp/volk-release-venv/bin/volk init
VOLK_DATA_DIR=/tmp/volk-release-data /tmp/volk-release-venv/bin/volk version
```

`scripts/release_manifest.py` must pass for both the wheel and source distribution. The sdist must not contain private working notes, alternative design-iteration assets, runtime data, test-run outputs or local absolute paths.

Browser smoke (Chromium at minimum; repeat with Firefox/WebKit where available):

```bash
python -m pip install -c constraints.txt playwright
python -m playwright install chromium
python scripts/browser_smoke.py --browser chromium
```

Container smoke (Docker or Podman):

```bash
podman build -t volk:release .
podman run --rm --entrypoint sh volk:release -c 'volk version && VOLK_DATA_DIR=/tmp/volk-data volk init && test -f /tmp/volk-data/volk.db'
```

Run the full pytest suite on the release tree before tagging:

```bash
pytest
```

## 4. Release notes and rollback

Each public release should state:

- commit/tag, application/package version and artifact SHA-256 values;
- what changed, known limitations and which connectors/providers were tested only against mocks or fixtures;
- upgrade steps (back up the whole `VOLK_DATA_DIR` while stopped, keep `secret.key`/`VOLK_SECRET_KEY` safe) and the exact rollback procedure (stop Volk, restore the previous artifact and the matching data backup);
- links to `docs/DEPLOYMENT.md`, `docs/SECURITY.md` and the issue templates.

The deployment, backup, restore, upgrade and rollback procedures are documented for operators in [DEPLOYMENT.md](DEPLOYMENT.md).

## 5. Feedback and cadence

- Use the structured issue templates under `.github/ISSUE_TEMPLATE/` for bugs, evidence/coverage decisions and feature requests. Warn reporters never to upload real telemetry, credentials, setup codes, databases, recordings or tenant screenshots.
- Label issues at least by `connector`, `installation`, `ui`, `evidence-quality`, `security` and `documentation`.
- Keep a small, predictable release cadence (for example a release when a meaningful batch of fixes is verified) and publish honest release notes.
- Track useful quality signals when real authorized testing starts: time to first verified evidence, incorrect negative/coverage outcomes, analyst corrections, inconclusive outcomes and run costs. Do not present star counts or unverified impressions as effectiveness evidence.
