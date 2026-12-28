# Volk roadmap (post-v0.1)

v0.1 deliberately ships a complete, read-only vertical slice rather than broad shallow coverage. The next milestones, in priority order, are:

> **Landed since the initial v0.1 slice**: read-only query/tool policy guard and policy dry-run, per-case allow/deny constraints injected into prompts (optional enforced deny regex), background runs with persisted live events, durable checkpoints and startup resume, cooperative cancel and pause/resume, per-case run conflict (409) and concurrency cap (429), separate run outcomes (`complete/partial/no_data/invalid_model_output/budget_reached/cancelled/interrupted/error`), findings table with stable IDs, human triage and CSV/Markdown export, structured counterevidence/confidence rationale/alternative explanations and verified row-level evidence quotes, finding re-check, no-tools case Q&A, optional encrypted LLM request/response recording with retention, optional case-data retention for closed hunts and incidents (off by default), token usage ledger and per-run/daily token budgets, evidence manifest/verify and self-contained case bundle export, JSONL audit export, cross-case entity index, evidence map graph with finding→detection links, approvals/audit JSON APIs, attention list, prompt-injection warnings on evidence, coverage rows and workspace matrix, built-in + custom templates, signed outbound webhook notifications with delivery log/retry, provider health/latency and opt-in failover, list search/sort/paging, workspace-wide `/api/search`, case `PATCH` editing with audit, and `GET /api/settings`. Remaining items below are still open.

## 1. Real-tenant hardening (CrowdStrike + Defender first)

- Live-test CrowdStrike NG-SIEM CQL adapter against a real view: query-job pagination, time-format edge cases, result caps, rate-limit handling, NGSIEM field normalisation.
- Live-test Microsoft Defender Graph hunting adapter against a tenant: schema normalisation across `results`/`Result`, timespan validation, throttling/backoff (HTTP 429).
- Add Falcon XQL execution via a native adapter (if a supported public API path exists) or document the Falcon MCP route as the supported XQL execution path.
- Add golden query library for common hunts (encoded PowerShell, LSASS access, web shell, impossible travel, mailbox rule, DLL sideloading, cloud persistence) with tenant-specific field notes.

## 2. True batch / continuous operations

- Persistent hunt backlog with a scheduler: run N cases on a cadence, priority queue, scheduled/continuous operations (templates, concurrency cap, pause/resume, budgets and notifications already exist).
- Multi-hunt campaign templates and recurring hunt rotation.
- Ticketing via MCP read-only tools (webhook notifications and JSONL audit export already exist).
- Legal hold, archive and configurable retention for audit logs (closed case data and LLM-recording retention exist; evidence is tamper-evident).

## 3. Model and tool depth

- MCP server mode: expose Volk's read-only tools (get case, evidence, query lab, intel lookup) to Claude Desktop/Code or any MCP client.
- Tool-calling loop for read-only MCP tools during analysis (currently planned tools are requested by the planner and executed by the harness).
- Local-embedding retrieval over past closed cases/hunts for "have we seen this before?" without sending data externally.
- More providers: Azure OpenAI, Bedrock, Vertex, generic gateway.

## 4. Audience and governance

- Native SSO/OIDC, roles that limit access (local accounts and admin-only settings exist, but every account sees all cases), per-workspace tenancy.
- Electronic-signature style records for closing cases and approving detections.
- WORM audit storage and external SIEM forwarding.
- Microsoft Word / PDF report exports (Markdown and JSON available now).
- Legal hold and archive, and configurable retention for audit logs (closed case data retention exists: off by default, open cases never removed).

## 5. Validation and quality

- Validate connectors against authorized test tenants and extend regression fixtures without publishing live tenant data.
- Third-party assessment, false-positive / severity calibration, cost and human-intervention metrics.
- Publish honest limitations and test methodology; do not use self-reported leaderboard numbers.

## 6. Response actions (deliberately last)

Containment execution remains **out of scope** until the response product is independently validated and the policy contract is implemented and audited:

- `response_enabled` policy mode is configurable (`VOLK_EXECUTION_MODE=response_enabled`), but no write capabilities or execution path are implemented in v0.1;
- approval requests with real identities (the policy exists: one person by default, a team workflow if set);
- target grounded in evidence, allow-list, blast-radius limits, expiry, dry-run and rollback;
- append-only audit and immediate revocation;
- independent security assessment before release.

See `app/action_guard.py` and `docs/SECURITY.md`.
