# Security policy

Volk is a defensive harness that runs **read-only by default** and does not include containment, blocking, isolation or other write actions in v0.1. Please read [`docs/SECURITY.md`](docs/SECURITY.md) for the full threat model and controls.

## Reporting a vulnerability

Do **not** open a public issue with vulnerability details. Use the repository's private GitHub Security Advisory feature (**Security → Report a vulnerability**) or the maintainers' monitored private contact once it is published with the repository. If the private reporting form is not available yet, open only a minimal public issue asking for a private channel and do not include exploit details, real tenant data, secrets or third-party targets.

Include:

- affected version / commit,
- description and impact,
- minimal reproduction steps (no real tenant data, secrets or third-party targets),
- suggested fix if known.

We aim to acknowledge reports within a few business days. Please give us reasonable time to remediate before public disclosure.

## Scope

In scope:
- Volk code in this repository (web app, connectors, workflow, MCP client, action guard).
- Bypasses of read-only enforcement, CSRF/auth, secret encryption, citation validation, prompt-injection boundaries, or MCP default-deny policy.
- Local file read/write or command execution beyond documented admin-configured MCP stdio servers.
- Custom HTTP connector/provider limits that could turn incomplete or unverified results into false “not found” answers.

Out of scope:
- Issues in CrowdStrike, Microsoft, Elastic, VirusTotal, Google Threat Intelligence, MCP servers or LLM providers.
- Misconfiguration by the operator (e.g. binding `0.0.0.0` without TLS/auth, using an unapproved AI provider, or pointing a custom HTTP connector at a non-read-only endpoint).
- Social engineering, physical attacks, or testing against third-party environments without authorisation.

## Safe harbour for good-faith research

Do not test against any tenant, account or data you do not own or have explicit permission to test. Use local fixtures and synthetic data. Never exfiltrate real customer data, degrade production systems, or use Volk or its connectors for unauthorised access.
