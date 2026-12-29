# Volk security model

Volk is a defensive analyst-assistance harness. It reads telemetry and produces evidence, findings, reports and detection drafts. **It is not a SOAR and does not execute containment.** This document describes the trust boundaries and the controls in v0.1.

## 1. Threat model

| Asset | Threat | Control |
|---|---|---|
| Tenant telemetry and API credentials | Leakage to an unintended model or via logs/UI | Fernet encryption at rest; API returns masked values only; localhost bind; optional password auth |
| Tenant environment | Accidental or injected containment/write action | Execution mode defaults to `read_only` and validates `read_only`/`response_enabled`; connectors have no write methods; model output is never mapped to write calls; no write capabilities are registered and no containment execution path exists; query/tool policy guard (`app/policy.py`) refuses write/DDL/response syntax and write-like MCP tool names; per-case deny constraints can be enforced on query/tool input |
| Investigation data at rest | Raw evidence, findings, entity index and usage ledger in local SQLite | Localhost bind, optional password session, file permissions; no telemetry leaves except configured providers/connectors/MCP; case export contains raw evidence and should be handled as sensitive |
| Investigation conclusions | False positives / hallucinated evidence / confirmation bias | Evidence IDs required; invalid citations removed & warned; findings without evidence demoted to inconclusive; benign control queries in plans; skeptics prompts |
| Prompt integrity | Prompt injection through logs, MCP output, TI records, file names, alert fields | Untrusted-evidence framing in system and user prompts; JSON-only outputs; harness owns tools/state; no tool call chosen directly by evidence text without policy check |
| MCP servers | Malicious/over-broad tools, data exfiltration to a third-party tool, supply chain | Admin-configured servers; tools start denied; only server-marked read-only tools can be enabled; tool output treated as untrusted; no auto-registration |
| Credentials in browser / CSRF | Cross-site request forgery against localhost API | Double-submit CSRF token on all `/api/*` unsafe methods; SameSite=Lax cookies; no CORS opened |
| Secrets in logs/DB | Exposure through screenshot, backup, audit | Keys/passwords never returned unmasked; connector test messages avoid echoing secrets; audit stores only metadata |
| Model provider data policy | Sending names and addresses to an unapproved provider | Volk sends evidence to the AI provider as collected: host names, user names, addresses and command lines. It hides passwords, keys and tokens in the forms it knows (`app/hiding.py`), and the words and formats an admin adds for the team (`app/team_secrets.py`). It cannot recognise every secret, for example one inside base64. The stored evidence keeps the original. If names and command lines may not leave your network, use an approved provider or a local model (Ollama). Provider failover is **opt-in on both the selected and fallback provider** and there is no silent fallback |
| Optional LLM recording | Prompts/responses at rest containing sensitive investigation data | Off by default; when enabled encrypted Fernet at rest, retention days enforced, plaintext never returned in list responses, manual delete/purge available; requests are recorded as sent |
| Outbound webhook notifications | Data exfiltration or SSRF via a webhook URL; forged callbacks | Off by default; admin-configured http/https URLs only; payloads contain metadata only (case id/title, severity, status, outcome, link, bounded error) and never evidence/query/findings; optional HMAC-SHA256 signature header; webhook URLs and signing secrets encrypted at rest and URLs shown only to admins; delivery log with bounded error text |

Out of scope for v0.1: hostile local administrators, compromised host OS, malicious browser extensions, side-channel attacks, supply-chain compromise of Python dependencies, multi-tenant isolation, and legal/compliance certification.

## 2. Read-only default and containment guard

The containment concern is addressed at multiple independent layers:

1. **Execution mode.** `VOLK_EXECUTION_MODE` defaults to `read_only`; `response_enabled` enables the response-policy evaluation path. Unknown values fall back to `read_only`. In both modes v0.1 registers zero write capabilities and has no containment execution path; `writes_enabled` stays `false` until an actual write capability is registered.
2. **No write code.** Every connector in `app/connectors.py` implements only `test()` and `run_query()`. No method exists for isolate, block, quarantine, kill, disable, delete, update or exclusion. The QA test `test_connectors_have_no_write_methods` asserts forbidden names are absent.
3. **Schema / repository guard.** The `connectors` table defaults `read_only=1`; `update_connector` forces `read_only=1` and the API never accepts a change to it. `manual_query` refuses a connector not marked read-only.
4. **Workflow boundary.** The AI workflow has no code path that calls a write method. Response actions are plain recommendation dictionaries with `executed: false` and `requires_human_authorisation: true`. Test `test_no_action_executed` checks this in every offline regression scenario.
5. **Detection approval is not deployment.** Approving a detection proposal only records a human review decision (`approved_for_deployment`) in the local DB. No CrowdStrike/Defender/Splunk/Elastic write API is called.
6. **Query and tool policy guard (defence-in-depth).** `app/policy.py` screens query text before connector calls and in Query Lab for write/DDL statements, chained writes, Kusto management commands and write/response pipe stages (`| delete`, `| collect`, `| outputlookup`, `| rtr`, `| sendalert`, etc.). MCP tool names containing write/response/deployment verbs are refused even if a server marks them read-only; MCP arguments and queries are also checked against enforced per-case deny constraints. Blocked attempts are audited and never executed. Because real connectors expose no write method, this guard can only reduce risk further; it is not the sole control. `POST /api/policy/check` performs the same check without executing anything.
7. **One view; permissions are separate.** There are no audience views: every account sees the full workspace. Roles and per-area permissions control what an account may change, never what a case shows. No permission unlocks a containment action.
8. **Approval policy for future containment.** `app/action_guard.py` defines the contract any future containment capability must satisfy. It is deny-by-default; in `read_only` mode every request returns `read_only_mode`, while `response_enabled` evaluates the policy gates and can return only `approved_for_manual_execution` (never an execution; `executed: false`). No write capabilities are registered in v0.1. The policy requires:
   - explicit `response_enabled` deployment mode (default is `read_only`; no executor exists);
   - a named person as requestor, never an AI;
   - the approval the team has set (`approval_policy`): by default one person decides alone, also about their own request; a team can ask for one to three approvals by other people with chosen roles. Never an AI. A damaged setting asks for three admins;
   - target present in the case evidence graph;
   - action in the allow-list with matching target type;
   - 30-minute approval expiry and single-use semantics;
   - dry-run completed and rollback note present;
   - audit record of actor, policy version, approval IDs, request and result. Even when all gates pass, the evaluator returns `approved_for_manual_execution` — the module itself executes nothing.

## 3. Authentication and deployment

- Default bind: `127.0.0.1:8765`. Do not bind `0.0.0.0` without a reverse proxy, TLS and network restrictions.
- **Host allowlist:** every request's `Host` header must be `localhost`, `127.0.0.1`, `[::1]`, the configured bind host, or a hostname listed in `VOLK_ALLOWED_HOSTS` (comma-separated hostnames). Unknown or malformed hosts are rejected with **421** before authentication, CSRF, routing or any handler. This blocks DNS-rebinding style access to the local API.
- **Origin checks:** every state-changing request (anything except `GET`/`HEAD`/`OPTIONS`) with an `Origin` header must use `http`/`https` and an allowed hostname; `Origin: null`, userinfo/paths, or foreign hosts are rejected with **403**. When `Origin` is absent, a cross-site `Sec-Fetch-Site` value is rejected with 403. Non-browser clients without either header still need the CSRF token for `/api/*` writes.
- **stdio MCP is password-gated:** adding or editing a stdio MCP server (`POST /api/mcp-servers`, `POST /api/mcp-servers/{id}`) is refused with **403** unless accounts exist or `VOLK_PASSWORD` is configured, and the request carries a signed-in session. Without either, the API returns a clear error naming `VOLK_PASSWORD`.
- **First start:** until the first account exists, Volk answers only `/setup`, `/healthz`, `/readyz` and static files, on any address. All other pages lead to `/setup`, and the API answers `401` with `code: setup`. The person who sets Volk up becomes an admin and is signed in; of several requests at the same time exactly one wins.
- **Setup code:** `/setup` asks for a code of 128 bits, which only the terminal shows and which is new after every start. It is not needed when the request provably comes from a browser on the same computer: Volk was started with `volk serve` on a loopback address, `VOLK_ALLOWED_HOSTS` is empty, the connection and the host name are loopback, the `Origin` has exactly the scheme, host and port of Volk itself, and no header of a proxy is present. A proxy on the same computer that rewrites the host name and the `Origin` and adds no header cannot be recognised. **Behind any proxy, set `VOLK_ALLOWED_HOSTS` to the name people type; Volk then always asks for the code.** After 5 wrong codes an address has to wait, up to one minute; other addresses are not affected.
- Optional shared password: set `VOLK_PASSWORD`. It tells nobody apart. After signing in with it, `/setup` creates the first account, and from then on the shared password signs nobody in.
- **Accounts:** admins add people in Settings (`/api/people`) or with `volk user add NAME --role ROLE` (also `password`, `role`, `disable`, `enable`, `list`). Volk makes a one-time password, shows it once and stores only its hash. It is valid for 72 hours and opens nothing but the page where the person chooses their own password. The last active admin cannot be disabled or lose the role, neither in Settings nor on the command line. Passwords need 12 to 1,000 characters and are stored as salted scrypt hashes. Changing a password or role, disabling an account, or signing out ends all its sessions. Every action is logged under the account's name.
- **Shared computers:** pages and answers are sent with `Cache-Control: no-store`, so the Back button shows no case after signing out.
- **Forgotten password of the only admin:** run `volk user password NAME` on the computer where Volk runs.
- **Backup:** the data folder holds the accounts, the cases and the key that decrypts the stored API keys. Back it up as a whole and protect the copy like a password. A restored copy has the accounts and passwords of that time.
- **Failed sign-ins:** in five minutes, 5 per name and address, 20 per address and 50 per name are allowed. They are counted before the password is compared and stored in the database. The shared password has the same limit per address. Somebody with many addresses can still pause a name for everybody. Behind a reverse proxy all people may share one address, so 5 wrong guesses can then pause somebody else's name; limit sign-ins in the proxy as well. The session cookie is marked `Secure` when the request came over TLS (`X-Forwarded-Proto: https` from a proxy counts).
- **What roles do:** only an `admin` may change providers, connectors, threat intelligence, MCP servers and tool approvals, settings, templates, notifications and stored model records. This matters most for stdio MCP servers, because adding one runs a command on the server. Every other account may work on cases and use what an admin has set up. A new route is closed for them until it is listed in `app/users.py`. `manager` has the same rights as `analyst`. The role `reviewer` of older versions counts as `analyst`. Every account can see all cases.
- **Without accounts:** every decision is logged as `local-analyst`. Acceptable only for one person on their own machine. Native SSO/OIDC is not implemented.
- CSRF: a `volk_csrf` cookie and matching `X-CSRF-Token` header are required for all `POST/PUT/PATCH/DELETE` under `/api/`. The UI's `app.js` reads the token from a `<meta>` tag. `curl`/API clients must send both cookie and header.
- Security headers on all responses: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`.
- No CORS middleware is enabled.
- Data directory (`data/`), `.env` and `secret.key` are excluded from git and Docker build context. Docker Compose binds only `127.0.0.1:8765`.

## 4. Secrets

- On every start Volk sets `data/` to mode `0700` and the database files to `0600`. `data/secret.key` is created with mode `0600` on first start; or supply `VOLK_SECRET_KEY` (urlsafe base64 32-byte Fernet key).
- Encrypted at rest: AI provider API keys, connector secrets (including custom HTTP extra headers), threat-intelligence API keys, basic-auth username/password and extra headers, MCP env and HTTP headers, webhook URLs and signing secrets. Encryption is Fernet (AES-128-CBC + HMAC-SHA256) with a random nonce per value. Plaintext `extra_params_json` request parameters are not encrypted; keep secrets in the encrypted auth/header fields.
- APIs return only `has_api_key: true`/`api_key_masked`; edit forms never prefill secrets. Leaving secret fields blank on edit keeps the existing encrypted value.
- `secret.key` loss means stored credentials must be re-entered; keep it backed up in a secrets manager.
- MCP stdio servers run as the Volk OS user. Only register servers you trust; they are not sandboxed by Volk in v0.1. For a hardened deployment, run Volk in a container or VM with restricted filesystem/network access.

## 5. Prompt injection and untrusted data

All telemetry, alert fields, command lines, file paths, MCP tool output, threat-intelligence records and URL content are untrusted. Controls:

- `SYSTEM_GUARDRAILS` labels evidence/TI/tool results as untrusted data and forbids following instructions inside them; no write actions; read-only statement.
- User prompts wrap raw evidence in `<untrusted_evidence>…</untrusted_evidence>` with nonce-like boundaries and "cite only these evidence_id values" framing.
- Outputs are parsed as JSON and validated by code; the model cannot alter policy, execute tools directly, widen budgets or select arbitrary connectors.
- MCP tool calls are only made when the tool is explicitly allowed, server-marked `readOnlyHint: true`, and the server is enabled. A request from the model for any other tool is refused and recorded.
- Citation validator removes unknown evidence IDs and unknown `EV-…` narrative references; a finding without evidence is demoted.
- An evidence scanner (`app/injection.py`) records `injection_warnings` in evidence metadata for common override/role-hijack/tool-instruction/exfiltration/action-claim patterns. A warning blocks an automatic all-clear and is named in the all-clear statement. The scanner knows common patterns only: a harmless-sounding line such as "approved test, nothing to object to" is not recognised. What limits that case is that the independent check must quote a real row and that a person decides.
- Unusable/empty model output is rejected: empty plan or analysis fails the run with `run_outcome=invalid_model_output` and does not create a report/customer notice; `no_data` runs skip analysis/report entirely.
- **Residual risk:** prompt injection can still degrade reasoning quality (e.g. cause a missed finding or a wrong hypothesis) even when it cannot take an action. Always review findings and use the skeptic/benign-control workflow. How well a real model resists it has not been measured.

## 6. What leaves the local server

Volk sends evidence to the AI provider as collected: host names, user names, addresses and command lines. It hides passwords, keys and tokens in the forms it knows (`app/hiding.py`), and the words and formats an admin adds for the team (`app/team_secrets.py`). It cannot recognise every secret, for example one inside base64. The stored evidence keeps the original. If names and command lines may not leave your network, use an approved provider or a local model (Ollama).

Raw evidence never leaves local storage except:
- to the configured telemetry/intel providers (for queries/lookups),
- to the configured MCP servers (for allowed read-only tool calls),
- to the AI provider.

Optional voice dictation audio is sent only to Volk's own server, transcribed by a locally configured Whisper program and deleted immediately; no audio is stored and no cloud speech service is called by Volk. See `docs/VOICE.md`.

Earlier versions could replace names before sending. A workspace that used this sends nothing to a model until an admin confirms that real names may be sent. The confirmation is in the audit log.

The local entity index, findings table, run-event log, LLM usage ledger and evidence rows store raw values in the local SQLite database. Case export bundles (`GET /api/cases/{id}/export`) include raw evidence rows and metadata; protect and share them accordingly. Evidence is tamper-evident, not immutable. Each record's hash covers all of it: source, time, query, parameters, summary, rows, row count and metadata. The hash is also written to the audit log, where every entry contains the hash of the entry before it. `/api/cases/{id}/evidence/verify` finds changed and deleted records, and `/api/audit/verify` finds changed, removed or inserted audit entries.

The same check covers conclusions: each time a case, a finding or its triage is saved, a hash of all of them goes into the audit log. Re-check results, detections and run logs are not covered.

Reports and case exports contain the latest audit hash.

Limit: someone who can write the database file can rebuild the whole chain or cut off its end. To detect that, regularly save the `head` value of `/api/audit/verify` somewhere outside Volk, and check it later with `/api/audit/verify?head=<saved value>`. Records stored before this version keep their older hash, which does not cover source, time, summary or row count; verification lists them under `older_format`.

## 6b. Threat-intelligence scope

Before any indicator is sent to a threat-intelligence provider (manual or automatic):

- **Owned domains** configured in `ti_owned_domains` (domains and all subdomains) are refused; `PATCH /api/settings` accepts a list or comma-separated string and normalises case/wildcards.
- **Private, loopback, link-local and reserved IPs** are refused, as are URLs whose host is such an address or a local/private hostname.
- **Automatic enrichment** (the workflow's intel step) sends only file hashes and public IPs to external providers by default. Domains and URLs require a manual lookup or the explicit workspace opt-in `ti_auto_domains=true`.
- **URL hygiene:** userinfo, query strings and fragments are stripped before a URL is sent or stored (`https://user:pass@host/path?token=...` becomes `https://host/path`). The value itself decides the indicator kind, never the caller's label.
- The same guard runs inside `TIProvider.lookup` (including manual `/api/intel/lookup`, `/api/cases/{id}/intel` and automatic workflow calls), so a refused indicator raises a policy error and uses no lookup budget/network request. Extraction also avoids treating usernames like `j.miller` or identity fields such as `UserName`/`AccountName` as domains.

## 7. Connector security notes

- **CrowdStrike NG-SIEM:** only OAuth token, `POST /humio/api/v1/repositories/{repo}/queryjobs` and `GET …/queryjobs/{id}` are called. CrowdStrike requires `NGSIEM: WRITE` scope to create a query job, so the API client likely has more capability than Volk uses. Use a dedicated least-privilege client, restrict repository/view access, and rotate secrets.
- **Microsoft Defender:** only OAuth token and `POST /graph.microsoft.com/v1.0/security/runHuntingQuery` are called. Requires `ThreatHunting.Read.All` application permission. The client secret is stored encrypted.
- **Microsoft Sentinel / Log Analytics:** only OAuth token and `POST {api_base_url}/workspaces/{workspace_id}/query` are called. Use an Entra app with read access to the workspace (for example Log Analytics Reader); the client secret is stored encrypted. Queries are read-only KQL with the requested timespan.
- **Splunk:** only `POST {base_url}/services/search/jobs/export` is called (read-only search export); no search-job deletion, configuration or write endpoint is used. Use a dedicated bearer token or read-only account with access limited to the required indexes. The token/password are stored encrypted.
- **IBM QRadar:** only `POST /api/ariel/searches`, `GET /api/ariel/searches/{id}` and `GET /api/ariel/searches/{id}/results` are called; no offense update, rule, reference or configuration endpoint is used. Use a dedicated SEC token or read-only account. The token/password are stored encrypted.
- **Elasticsearch:** only `GET /` (test) and `POST /{index}/_search` with a time-range filter are called. API keys are preferred over basic auth.
- **Custom HTTP / JSON connector:** calls only the configured read-only `GET` or `POST` endpoint(s). Volk cannot verify that the remote service is actually read-only or that its rows are complete; use a dedicated least-privilege read-only endpoint, keep secrets only in encrypted credential fields (custom extra headers are encrypted and hidden from list pages/APIs), and leave `verify_tls=false` for isolated labs only. Query text is still screened by the policy guard (using the configured language name, with all rules when the language is unknown), and source checks stay unknown for custom connectors so they never support an automatic benign.
- **Custom HTTP / JSON threat-intelligence provider:** receives only indicators that passed the same owned-domain/private-IP/URL-hygiene scope guard as built-in providers. The API key, basic-auth username/password and extra headers are encrypted at rest and omitted from list pages/APIs; plaintext `extra_params_json` must not hold secrets. Volk cannot verify the provider's accuracy or completeness, and benign/unknown responses keep the "does not prove safe" caveat.
- **MCP:** stdio commands are arbitrary local commands. HTTP, Streamable HTTP and legacy SSE servers receive encrypted headers (e.g. bearer tokens). Every tool is denied by default; only read-only tools can be enabled. Review the MCP server source and credentials before use.
- **Internal CA certificates:** Providers, data-source connectors, threat-intelligence providers and HTTP MCP servers accept an optional `.cer`/`.crt`/`.pem` CA certificate. Uploaded content is validated as X.509 (private keys rejected), normalised to PEM, encrypted at rest and never returned by list APIs or pages; audit entries record only whether it changed. Each integration trusts the base public roots plus its own uploaded CA; `verify_tls=false` still disables verification and is not a substitute for a CA certificate. Claude Code/OpenCode CLI adapters pass temporary `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE` files plus process proxy variables to the child, while continuing to filter Volk/API secrets out of the child environment. CLI failures are classified in memory into curated categories; raw stderr/stdout, JSON error text, credentials, proxy URLs and certificate PEMs are never written to provider health, responses, run events or audit records.

## 8. Reporting and human review

- Closing: one person closes a case with a reason; with accounts the name comes from the sign-in. This works from every phase, and Volk writes the report if it is missing. No AI run may be active, and a benign outcome whose basis changed has to be recorded again. Volk shows what is still open and stores it with the closure, but does not block. Whoever can run commands on the server can create accounts, so the log protects against mistakes in the app, not against the server's administrator.
- Detection approval requires a validation note and is recorded for the person who approves. It deploys nothing.
- Reopening needs a reason. The earlier closure stays readable with its report and open points, and a benign outcome is withdrawn until a person records an outcome again. Reviews recorded by older versions stay in the case and in the audit log.
- Human finding triage (`human_disposition`, reason, actor, timestamp) is stored separately from `ai_status` and never overwrites the AI/harness conclusion.
- Reports label AI output and say no containment was executed. Non-complete run outcomes (`partial`, `no_data`, `invalid_model_output`, `budget_reached`, `cancelled`, `interrupted`, `error`) are shown in exported Markdown/JSON report metadata. Audience projections hide raw queries and, for executives, ATT&CK identifiers, IOCs and evidence IDs.
- Background runs are cooperative-cancel/pause; control flags are checked between queries and stages, cancel wins over pause. Evidence already collected is kept. Durable checkpoints in the run record let a restarted single process resume a run idempotently; stale `running` runs without a checkpoint are marked `interrupted` at startup. Only one run per case is allowed (409 with active run id) and a workspace concurrency cap bounds active runs (429).
- Finding re-check adds new evidence from cited queries over a new time range but never overwrites `ai_status` or human triage; closed cases reject re-checks. No-tools Q&A answers only from stored case state/evidence and never calls connectors, MCP or intelligence providers.
- Findings keep `human_disposition` separate from `ai_status`; counterevidence/confidence rationale/alternative explanations and verified row-level evidence quotes are stored and shown in reports for technical and management audiences, hidden from executives.
- No claim of compliance or completeness is made by the software; “no findings” is blocked when evidence is absent by recording a visibility gap.

## 9. Reporting a vulnerability

Please report security issues privately to the maintainers (open a private security advisory on the repository) rather than a public issue. Include affected version, reproduction steps and impact. Do not test against third-party tenants or data you do not own.

## 10. Hardening checklist for production use

- [ ] Create an account for each person in Settings and terminate TLS at a reverse proxy; restrict source IPs/VPN.
- [ ] Run in a dedicated VM/container as a non-root user with a persistent encrypted volume for `/data`.
- [ ] Back up `data/secret.key` into a secrets manager; restrict `data/` to the Volk user (`chmod 700`).
- [ ] Use dedicated read-only API clients for CrowdStrike NG-SIEM, Defender, Sentinel, Splunk, QRadar, Elastic and any custom HTTP/TI endpoint.
- [ ] Decide whether evidence with real names may go to your AI provider. If not, use a local model.
- [ ] Review MCP servers before adding; allow only read-only tools; keep stdio servers to vetted packages/scripts.
- [ ] Keep webhook notifications off unless needed; if enabled, use HTTPS endpoints you control, set a signing secret, and verify `X-Volk-Signature` on receipt.
- [ ] Leave LLM recording off unless needed for audit/debugging; if enabled set a short retention window and protect the data directory.
- [ ] Review provider failover settings: only opt in providers approved to receive the same evidence classification.
- [ ] Restrict egress from the Volk host to required providers/connectors/webhooks only.
- [ ] Monitor `/audit` and export audit entries to your SIEM (not automated in v0.1).
- [ ] Treat outputs as analyst assistance, not final truth; a person reads the evidence and closes the case.
