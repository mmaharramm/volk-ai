## Summary

Describe the change and the problem it solves.

## Safety and evidence checklist

- [ ] Action guard preserved (no write/containment execution added; `read_only` remains the default).
- [ ] Evidence, citations, coverage labels and uncertainty stay honest; no empty/partial result is promoted to proof of absence.
- [ ] Tests added/updated (including custom HTTP coverage/completion cases when relevant).
- [ ] Docs updated when behaviour, integrations or security boundaries change.
- [ ] No real tenant data, credentials, setup codes, databases, recordings or customer screenshots are included.
- [ ] `pytest` passes; `python scripts/release_manifest.py dist/*` passes if packaging changed.
