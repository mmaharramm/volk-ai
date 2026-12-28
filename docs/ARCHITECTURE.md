# Volk architecture

## 1. Design goals

1. **Method over prompts.** The lifecycle, gates, priority model, outcomes, rules of engagement and output taxonomy are code (`app/methodology.py`), not suggestions in a prompt.
2. **Evidence before conclusions.** Every finding cites tamper-evident evidence records. The model cannot create facts; it interprets evidence and proposes conclusions, which the harness validates before storage.
3. **Read-only by construction.** No connector has a write method. There is no containment execution path. See `app/action_guard.py` and `docs/SECURITY.md`.
4. **Vendor- and model-agnostic.** Connectors, LLM providers, threat-intelligence providers and MCP servers are pluggable through small interfaces.
5. **Auditable and replayable.** Each run stores prompts version, model, steps, warnings, evidence IDs and citations removed. Evidence keeps a SHA-256 hash of query + params + rows.

## 2. Component map

```
app/main.py            FastAPI routes, auth/CSRF middleware, server-rendered UI
app/services.py        Case services: creation, phase gates, escalation, close, metrics
app/workflow.py        Plan -> collect -> analyse -> validate -> report engine
app/methodology.py     Lifecycle phases, gates, priority, outcomes, outputs, RoE
app/prompts.py         Versioned prompts and strict JSON contracts
app/providers.py       Anthropic / OpenAI-compatible / Ollama adapters
app/connectors.py      Read-only telemetry adapters (CrowdStrike NG-SIEM, Defender, Sentinel, Splunk, QRadar, Elastic, custom HTTP/JSON)
app/json_fields.py     JSON path/list helpers for custom integrations
app/ti.py              VirusTotal v3, Google Threat Intelligence, custom HTTP/JSON providers
app/mcp_client.py      Minimal MCP stdio + HTTP/Streamable HTTP + legacy SSE client (JSON-RPC 2.0)
app/policy.py          Read-only query/tool guard, constraint enforcement, policy dry-run
app/entities.py        Evidence entity extraction for cross-case pivot index
app/injection.py       Prompt-injection warning scanner for untrusted evidence
app/run_manager.py     Background run threads + persisted run events/cancellation/pause + per-case/cap reservations
app/coverage.py        ATT&CK/data-source coverage row derivation and counts
app/notify.py          Signed outbound webhook channels, delivery log and retry
app/templates_lib.py   Built-in hunt templates
app/reports.py         Audience filtering + Markdown export + citation sanitizer + run-outcome banner + counterevidence/quotes
app/action_guard.py    Execution mode + approval policy for response actions (no write execution)
app/hiding.py          hides passwords, keys and tokens in what leaves Volk
app/team_secrets.py    the team's own words and formats to hide, checked before they are saved
app/security.py        Fernet secret box, session auth, CSRF token helpers, hashing, IDs
app/db.py              SQLite schema + repository (cases, runs, run events, evidence, findings, entities, detections, usage, audit...)
app/seed.py            Defaults for a new workspace
```

## 3. Case and evidence model

A **case** is a JSON document (table `cases`) with relational rows for its `runs`, `evidence`, `detections` and `approvals`.

```
case
 ├─ kind: hunt | incident
 ├─ phase: one of the five explicit lifecycle phases
 ├─ status/outcome/severity/priority_score/owner
 └─ data
     ├─ hypothesis / disproving_condition / asset_scope / priority_factors
     ├─ hypotheses[]        H1.. with technique_ids, data_sources, disproof, status
     ├─ plan{}              summary, assumptions, data_requirements, scope_plan, generated_by
     ├─ queries[]           planned / executed, query text, language, evidence_id, row_count
     ├─ findings[]          id (local F1…), finding_id (stable FND-…), status (AI), human_disposition, triage fields, confidence, confidence_rationale, severity, summary, technique_ids, evidence_ids, counter_evidence_ids, alternative_explanations, evidence_quotes, last_recheck
     ├─ constraints[]       id, kind (allow|deny), text, optional enforced regex pattern for deny
     ├─ coverage_rows[]     technique, data_source, status (covered|partial|blind|waived), reason, evidence_ids, source (analysis|manual)
     ├─ qa[]                recent no-tools Q&A history (question, answer, citations, uncertainty, provider, model)
     ├─ last_run_outcome    complete | partial | no_data | invalid_model_output | budget_reached | cancelled | interrupted | error
     ├─ entities[]          host / user / ip / domain / hash / url / file / process / email
     ├─ timeline[]          UTC events with evidence_ids
     ├─ coverage_gaps[]     data_source, gap, impact, recommendation
     ├─ intel[]             indicator, type, provider, verdict, score, summary, evidence_id
     ├─ mcp_results[]       tool, server, arguments, result
     ├─ response_plan{}     recommendations only: executed=false, requires_human_authorisation=true
     ├─ report{}            executive_summary, technical_summary, customer_notice, recommendations, next_steps
     ├─ closure{}           by, at, reason, open_points
     ├─ earlier_closures[]  the same for every closure before a reopening, with report and outcome
     ├─ phase_history[]     audit of stage transitions
     └─ links               source_hunt_id / escalated_to
```

**Evidence** (table `evidence`) is append-only by convention; the service layer never edits a record. Fields: `id`, `case_id`, `run_id`, `kind` (`query|mcp|intel`), `source`, `query_text`, `query_language`, `params`, `summary`, `rows`, `row_count`, `result_hash`, `executed_at`, `metadata`. The hash covers `{rows, query, params}`. `GET /api/cases/{id}/evidence/verify` recomputes every hash and a manifest digest; `GET /api/cases/{id}/export` returns a self-contained JSON bundle. Evidence metadata also carries `injection_warnings` from `app/injection.py` (warnings only).

**Findings** have their own table (`findings`) for cross-case views and triage: stable `id` (`FND-…`), `case_id`, `run_id`, `local_id`, `title`, `severity`, `confidence`, `ai_status` (never overwritten by triage), `summary`, `technique_ids`, `evidence_ids`, `entities`, `iocs`, `counter_evidence_ids`, `confidence_rationale`, `alternative_explanations`, `evidence_quotes`, `human_disposition`, `triage_reason`, `triaged_by`, `triaged_at`, `source`, timestamps. The case document mirrors the same findings (`id` = local id, `finding_id` = stable id, triage and counterevidence fields copied) so reports and templates keep working. Re-running a case reuses the stable id and triage state for a matching local id/title; escalation copies findings into the incident with fresh IDs and empty triage. Evidence quotes survive only if they are verbatim substrings of the cited stored row/field; otherwise they are dropped with a run warning. `finding_rechecks` stores re-check history (`verdict`: `still_reproducible`, `not_observed`, `inconclusive`) with the re-run query results and new evidence IDs; `not_observed` means the cited queries matched no rows in the period, not proof that the issue is fixed. Detections carry `validation.source_finding_ids` so the graph links findings to the detections derived from them.

**Coverage rows** live in case data and are worked out on every run from the queries that tested a technique or from named gaps. A query counts as `covered` only when it reads telemetry, is complete, returned data, did not stop at its own limit, passed the checks of its log source and found a recorded known-event test; otherwise the row is `partial` and the reason names what is missing. Named gaps seed `blind` rows and analyst-edited rows (`source: manual`) win by `(technique, data_source)` on re-run. The post-processing recheck in `app/coverage.py` downgrades unproven analysis `covered` rows to `partial`, flags manual `covered` rows that Volk's checks do not confirm and notes when a row's recorded scope changed or was not recorded. `GET /api/coverage` aggregates rows across all cases. **Q&A** keeps no-tools answers in case data only. **Templates** live in the `templates` table (built-ins seeded read-only, user templates editable).

**Entities** (tables `entities`, `case_entities`) are extracted from evidence rows when evidence is added and linked to the case/evidence. The index is local. `GET /api/entities` offers paging/sort and per-entity case lists; `GET /api/entity?type=&value=` pivots across cases; deleting a case removes links and orphan entities.

**Findings never exist without evidence.** `Workflow._normalise_analysis`:
- removes any `evidence_ids` not in the current run's evidence set and records the removals;
- replaces unknown `EV-…` tokens inside narrative fields with `[unresolved-evidence-ref]`;
- demotes a `confirmed`/`suspected`/`ruled_out` finding with no valid evidence to `inconclusive`;
- validates enums (severity, confidence, status, outcome) and normalises unknown values.

## 4. Workflow loop

`skill_ids` may explicitly select up to three switched-on team skills for one run; otherwise Volk chooses skills automatically by ATT&CK technique. Optional local voice dictation (`docs/VOICE.md`) only fills browser text fields before the analyst submits them; the workflow receives ordinary text and does not store audio.

```
run_case(case_id, provider_id?, connector_id?, instruction?, skill_ids?)
  │
  ├─ 1 PLAN        LLM: hypotheses, assumptions, data requirements, queries,
  │                intel indicators, allowed MCP requests
  │                → persist plan; intake→prepare (hunt) / triage→scope (incident)
  │
  ├─ 2 COLLECT     For each planned query: cancel check, policy guard (built-in deny rules +
  │                case deny constraints), language check, budget check, read-only adapter call,
  │                tamper-evident evidence record (query text, rows, hash), query status update.
  │                For each MCP request: allow-list + read_only + server enabled + policy guard → call → evidence.
  │                Extract IOCs from planned indicators, evidence rows and case text → TI lookups
  │                (cached, budgeted) → intel evidence.
  │                No evidence → explicit visibility gap, skip analysis/report, run outcome = no_data.
  │                prepare→execute / scope→analyze when evidence exists.
  │
  ├─ 3 ANALYSE     LLM over projected evidence, intel and MCP results.
  │                Empty/unusable model output raises ModelOutputError → run failed with
  │                run_outcome=invalid_model_output (evidence kept, no report).
  │                Validate/sanitise citations; create detection proposals as drafts.
  │                Persist findings (table + case mirror), entities, timeline, gaps, response plan.
  │
  └─ 4 REPORT      LLM produces narrative; code renders audience-specific report.
                   Empty/unusable report → run completes without replacing the report,
                   run_outcome=invalid_model_output. Outcome/severity are recommendations only.
```

Budgets: `max_model_calls`, `max_queries`, `max_mcp_calls`, `max_intel_lookups`, `max_rows`, `max_seconds`, `max_tokens_per_run` and `max_tokens_per_day` (`app/config.py`; token caps are editable in Settings). Token usage is recorded per model call in the `llm_usage` ledger; missing provider usage is estimated from prompt/response size and flagged `estimated`. Hitting a cap stops the run with `run_outcome=budget_reached` while keeping partial work.

**Runs, events and outcomes:** `RunManager` executes background runs in daemon threads (`POST /api/cases/{id}/runs` → 202). Only one run may be active per case (a second background start or legacy sync `/run` gets 409 `{error, run_id}`); a workspace cap (`max_concurrent_runs`, default 3) returns 429 `{error, active_runs}`. The workflow writes numbered `run_events` (`run_started`, `plan_started/completed`, `query_started/completed/failed/blocked`, `mcp_*`, `intel_*`, `stage_completed`, `analyse_*`, `report_*`, `warning`, `run_paused/resumed`, `run_completed/failed/cancelled`), polled via `GET /api/runs/{id}/events?after=`. `POST /api/runs/{id}/cancel` and `POST /api/runs/{id}/pause|resume` set cooperative SQLite flags checked before queries/stages; collected evidence is kept and cancel wins over pause. Background runs persist `run_input` and durable checkpoints (stage, query progress, evidence reuse keys, state) in `runs.data_json`. On startup, `create_app` resumes runs that have a saved checkpoint (`run_resumed` event, idempotent query/MCP/intel replay that reuses already stored evidence) and marks older or non-resumable `running` rows `interrupted`. Keep one process per workspace. Run `status` (`running|completed|failed|cancelled|interrupted`) is separate from `run_outcome` (`complete|partial|no_data|invalid_model_output|budget_reached|cancelled|interrupted|error`), which is exposed in run APIs and in exported report text.

**Providers:** each provider row tracks last success/error timestamps, last error and latency; `health` is derived (`healthy`, `error`, `untested`). Provider calls update health. Failover is opt-in twice: the selected provider must have `failover_enabled=true`, and only other providers with `failover_enabled=true` are tried (sorted by `failover_priority`). There is no silent fallback to providers that did not opt in.

**LLM recording and notifications:** when `llm_record_enabled` is true, every model call (plan/analyse/report/ask) stores the exact request and the raw response, encrypted with the local Fernet key, with a configurable retention window. Webhook notifications are off by default; when enabled, configured channels receive metadata-only payloads signed with HMAC-SHA256 and every attempt is logged with retry support. Failed runs, escalation, closure, return-for-rework and detection approval emit events.

**Policy guard:** `app/policy.py` screens query text (leading/chained write statements, Kusto management commands, write/response pipe stages such as `| delete`, `| collect`, `| outputlookup`, `| rtr`, `| sendalert`), MCP tool names (write/response/deployment verbs) and MCP arguments (case deny patterns). Per-case constraints are validated, stored in case data, injected into plan/analysis prompts as trusted policy, and deny constraints with a regex pattern are enforced on query and MCP input. Blocked attempts are audited (`policy.*_blocked`); `POST /api/policy/check` supports dry-run checks.

**Phase auto-advance:** only forward from intake/triage into preparation/scoping and from there into execution/analysis once evidence exists. The workflow never records an outcome, never escalates, never approves detection proposals and never closes a case. Those are human actions in the UI with server-side gate checks.

## 5. Escalation and citation remapping

`GET /api/cases/{id}/escalation` gives the facts for choosing a severity (`app/escalation.py`): findings that are not ruled out or dismissed, attack signs nobody has explained, computers, users, what Volk could not see, and a suggestion. The analyst chooses any level. A reason is needed if the choice differs from the suggestion or there is none.

`escalate_hunt` (in `app/services.py`) stores everything in one transaction, so an error leaves nothing behind and a hunt has one incident:
1. Checks that the suggestion is still the one the analyst saw (409 `suggestion_changed`) and that the hunt has no incident yet (409 `already_escalated`).
2. Creates the incident with the title of the hunt, and copies evidence and findings under new numbers and replaces the old numbers everywhere: references, names of fields and sentences. Only `copied_from`, `source_case`, `source_hunt_id` and `decided_in` keep them.
3. A decision about a finding goes along (`decided_in` names the hunt). The hunt's own copy gets `handed_to` and no longer counts as undecided while the incident exists. If a later run finds something new for it, it counts in the hunt again.
4. Stores the choice in `severity_set` of the incident, which later edits do not change.
5. Marks the hunt `outcome=escalated`, `escalated_to=<incident>`, adds phase history, an `escalation_to_ir` record and audit entries.

**Closed cases:** the database refuses every write to a closed case in the transaction that writes (409 `case_closed`). A search that finishes after closing is kept in `late_results`, outside the case (409 `case_closed_late`). The closed case, its report and the list "needs attention" say so, and reopening adds it. `verify` compares these results with their hashes in the case.

**Outcomes** keep the question they answer (`outcome_question`). If hypothesis, hosts or period change, "benign" is withdrawn. Accepted alarms and dismissals only count for events the person had before them: the same text at another time or by another user is asked about again. A row counts as known only if it names an event time or a unique event number; a count never does.

**Rechecks** ask the original connection of each cited search. If it was removed, switched off or changed, the result is inconclusive and names it.

## 6. Audience projection

`app/reports.py:build_report_payload` and `render_markdown` build views from the same case:

| Audience | Queries / rule text | Evidence IDs | ATT&CK IDs | Defanged IOCs | Timeline |
|---|---|---|---|---|---|
| Analyst | Yes | Yes | Yes | Yes | Yes |
| Technical (key `lead`) | No raw queries | Yes | Yes | Yes | Yes |
| Manager | No | No evidence table | Yes | No (in report findings) | Yes without evidence IDs |
| Executive | No | No | No | No | No |

The executive summary and customer notice are generated with instructions to omit query syntax, raw indicators and ATT&CK IDs. Code removes structured technical fields regardless of what the model wrote.

## 7. What goes to the AI provider

Volk sends evidence to the AI provider as collected: host names, user names, addresses and command lines. It hides passwords, keys and tokens in the forms it knows (`app/hiding.py`), and the words and formats an admin adds for the team (`app/team_secrets.py`). It cannot recognise every secret, for example one inside base64. The stored evidence keeps the original. If names and command lines may not leave your network, use an approved provider or a local model (Ollama).

`Workflow._complete_with_failover` is the one place that every model call passes. It refuses while `ai_paused(store)` is true: the workspace used the name replacement of an earlier version, and no admin has confirmed `POST /api/settings/confirm-real-names`. Old runs and AI recordings keep the mode they ran with.

## 8. Persistence

SQLite (`data/volk.db`) with WAL. Tables: `settings`, `providers`, `connectors`, `ti_providers`, `mcp_servers`, `mcp_tools`, `cases`, `runs`, `run_events`, `run_cancellations`, `run_pauses`, `evidence`, `findings`, `finding_rechecks`, `entities`, `case_entities`, `detections`, `approvals`, `llm_usage`, `llm_records`, `templates`, `notify_channels`, `notify_deliveries`, `intel_cache`, `audit_log`. Secrets (provider/connector/TI/MCP/webhook secrets, LLM recording payloads) are Fernet-encrypted columns. `init_schema` applies `_ensure_column` migrations for older databases. Deleting a case cascades to runs/events/evidence/findings/entity links and cleans orphan entities; detections keep `case_id` without a strict FK so review history survives if needed.

## 10. Operational APIs

- `GET /api/attention` — failed/partial/cancelled/interrupted runs, cases that are ready to close (phase `report`), detections awaiting review, unhealthy connectors and evidence with `injection_warnings`.
- `GET /api/findings`, `/api/cases/{id}/findings`, `/api/findings/export?format=csv|md`, `POST /api/findings/{id}/triage`.
- `GET /api/usage`, `/api/cases/{id}/usage`, `POST /api/settings {max_tokens_per_run, max_tokens_per_day}`.
- `GET /api/cases/{id}/constraints`, `POST/DELETE /api/cases/{id}/constraints`.
- `GET /api/cases/{id}/graph` — hypothesis → query → evidence → finding (supports/contradicts) + detection nodes, including failed/blocked queries.
- `GET /api/approvals?case_id=&kind=`, `GET /api/audit?actor=&action=&case_id=&limit=`, `GET /api/audit/export`.
- `GET /api/cases/{id}/evidence/manifest|verify`, `GET /api/cases/{id}/export` (from one moment; `contents` lists numbers and hashes, `left_out` names what is missing).
- `GET /api/entities`, `GET /api/entity?type=&value=`, `GET /api/cases/{id}/entities`.
- Live run responses include `generated_at`/`updated_at` for staleness display; `GET /api/runs`, `GET /api/runs/{id}`, `GET /api/runs/{id}/events?after=`, `POST /api/runs/{id}/cancel|pause|resume`.
- Findings: `GET /api/findings/{id}`, `GET /api/findings/{id}/rechecks`, `POST /api/findings/{id}/recheck`.
- Q&A: `POST /api/cases/{id}/ask`, `GET /api/cases/{id}/qa`.
- Coverage: `GET/PUT /api/cases/{id}/coverage`, `GET /api/coverage`.
- Templates: `GET/POST /api/templates`, `GET/PATCH/DELETE /api/templates/{id}`.
- LLM records: `GET /api/llm-records`, `GET/DELETE /api/llm-records/{id}`, `POST /api/llm-records/purge`.
- Notifications: `/api/notify/events`, `/api/notify/channels` CRUD + `/test`, `/api/notify/deliveries`, `/api/notify/deliveries/{id}/retry`.
- Providers: `GET /api/providers`, health fields on provider rows, `POST /api/providers/{id}/test` updates health.
- Lists/search/editing: `GET /api/cases?kind=&status=&phase=&q=&sort=&page=&page_size=`, `PATCH /api/cases/{id}`, `GET /api/search?q=&limit=`.
- Settings: `GET /api/settings` and `POST`/`PATCH /api/settings` cover workspace, budgets, concurrency cap, LLM recording, notifications, base URL, and threat-intelligence scope (`ti_auto_domains`, `ti_owned_domains`, alias `owned_domains`). Store lookups inject those TI policy fields into provider rows; `app/ti_policy.py` normalises owned domains, strips URL userinfo/query/fragment, refuses private IPs/owned domains, and enforces automatic hashes-and-public-IPs-only unless opted in.

## 9. Extending

- **New telemetry platform:** try the built-in `custom_http` kind first (base URL, path, method, parameter names, JSON row paths, API-key/basic auth, extra params, optional query guide and report-check templates). For a protocol that needs special request/signing semantics, implement `BaseConnector` in `app/connectors.py` with `test()` and `run_query()` only; add an entry to `CONNECTOR_KINDS` and `build_connector`. Never add a write method.
- **New LLM provider:** implement `LLMProvider.complete` in `app/providers.py`; add to `PROVIDER_KINDS`.
- **New TI provider:** try the built-in `custom_http` kind first (URL templates, request parameters, API-key/query/body/basic auth, JSON field paths, verdict map or score thresholds, optional collection search). Otherwise implement `TIProvider.lookup` (and optional `search_collections`) in `app/ti.py`.
- **MCP:** no code change needed; register via UI/API (stdio, HTTP, Streamable HTTP or legacy SSE).
- **New detection output type:** add to `DETECTION_OUTPUT_TYPES` in `app/methodology.py` and prompt schema in `app/prompts.py`.

## Log source checks

A query that finds nothing only means something if its log source could have shown the answer. After the collection stage Volk therefore asks the platform about the source of every telemetry query, with extra read-only queries:

| Check | Passes when |
|---|---|
| Query | Volk understands the whole query: one named source, then plain conditions that compare a column with fixed values and can be true together, then output steps |
| Receiving | The source sent events on every day of the time range, and no day has less than 5% of the usual volume |
| Fields | Every field the query filters on or counts holds data, for every host in scope, and the filtered fields hold data together in the same events |
| Scope | Every host in scope sent events on every day that the query's own conditions on hosts let through. For a pattern such as `FIN-WS-*`, every matching host the platform knows from any source (Defender: `DeviceInfo`) |
| Complete | The search ran to its end, without a row limit or a shorter time range |

Each check is pass, fail or unknown. The scope check is a control query: the same query without the conditions being hunted for. `app/query_shape.py` reads the queries. It does not guess: `let`, `join`, `union`, functions, calculated columns, free text, most regular expressions, and conditions on users or times all give "unknown". So does every column that `app/known_columns.py` does not list, because it may limit the search to one machine or user. A part of the case scope that is not a host name or a pattern also gives "unknown", and is named. Users in scope and scope notes count as such parts. Host names in the hypothesis or description that are missing from the scope cause a warning.

**The checks are information only for now:** Volk does not recommend "benign" by itself even when all of them pass, because they have not run on a real platform yet. The results and the check queries are stored in the case as `source_checks`.

Limits:

- Volk does not judge whether the source, the columns and the values are the right ones for the question. A misspelt value looks like a value that never occurred.
- Every host in scope must have sent an event in the last 15 minutes of the search (`ALIVE`). The covered time ends 15 minutes before the end.
- In searches of two days or more, two or more empty hours in a row count as a gap when the host was active right before and after and usually is at that time. A single empty hour, or silence next to the usual off time, is only shown. So a pause of up to almost three hours can pass.
- One silent host is enough for "unknown", so a large scope rarely passes completely. In a simulation, 4% of healthy office computers were refused because of a pause: about one in three groups of 10, and nearly every group of 100.
- A host that sent nothing to any source is only noticed when the case names it exactly.
- At most 200 hosts and patterns are checked. More than that gives "unknown".
- Many real hunting queries are too complex for these checks and stay "unknown".
- MCP results are not checked.
- The checks add queries: usually two or three per log source.

## Follow-up queries and the independent check

After the planned queries, the model sees the results and the errors and may ask for more. A run has at most `VOLK_MAX_QUERY_ROUNDS` rounds (default 3) and `VOLK_MAX_QUERIES` queries. Every follow-up query passes the same read-only policy. The search only counts as finished when the model says so without asking for another query. If it stops at a limit, repeats itself or gives no usable answer, the case is inconclusive and the reason is stored.

Before any conclusion that is not "malicious", a second model call looks for reasons why an all-clear could be wrong (`challenge` in the case). It gets the question, the queries, the errors, the evidence and the source checks, but not the first analysis. It can only add doubts: each objection, each missing query, each unreviewed result and each failure of the check blocks "benign". Approval has no effect. When it quotes a stored row that could be an attack, a finding that ruled this out goes back to inconclusive. It uses the same AI provider as the run, so both may share a blind spot.

**Known limit of quotes:** Volk compares the computer and the user of a quoted row with those of the finding. It reads the fields that name them. A user who appears only inside raw text, such as `event.original`, is not noticed, so a row about somebody else can then support a finding.

## The all-clear statement

Every case and every report answers "Is an all-clear justified?" (`assurance.statement`). Code writes the answer from the stored case: the model has no part in it. It lists what Volk could not see or confirm, what was searched with the state of each log source, what did not run, and how to close the gaps. All audiences get the same answer; the executive view only gets the number of open points.
