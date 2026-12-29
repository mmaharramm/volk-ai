<p align="center"><img src="docs/brand/volk-watch.png" width="100%" alt="VOLK — self-hosted defensive AI framework for threat hunting and incident response"></p>

# Volk

**Volk is a self-hosted defensive AI framework for threat hunting and incident response, built to counter AI-powered attacks. It keeps evidence, uncertainty, coverage gaps and human decisions together.**

> **Version 0.1.0.** Volk is self-hosted software you deploy on your own machine or server. It is **read-only by default**; configure data sources, models, skills, roles and integrations to fit your workflow, or set `VOLK_EXECUTION_MODE=response_enabled` to enable the response-policy path. This build still registers no write capabilities and never executes containment. It does not replace analyst judgement, and is not a compliance-certified product. Built-in connectors follow vendor documentation and are tested against mocked fixtures; validate them against your own tenant before relying on them for live investigations.

Volk is strongest when a search comes back empty. It shows what was searched, what the log source could or could not confirm, what argues for and against a conclusion, and what a person decided. A person closes a case; the AI cannot.

## Inside VOLK

Excel launched encoded PowerShell on a finance workstation. An IT workstation ran a similar command. Which one needs investigation?

![A synthetic hunt connects Office and HTTPS evidence to a high-severity finding and rules out an approved IT patch job.](docs/demo/walkthroughs/hunt.gif)

*Illustrated walkthroughs using synthetic data. Click any screenshot to open it at full size.*

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <a href="docs/demo/hunt-summary.png"><img src="docs/demo/hunt-summary.png" width="430" alt="Static hunt summary connecting Office and HTTPS evidence to a high-severity finding and ruling out an IT patch job"></a><br>
      <sub><strong>Hunt summary</strong> — how the evidence connects to the finding</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <a href="docs/demo/screenshots/02-report.png"><img src="docs/demo/screenshots/02-report.png" width="430" alt="Report intake screenshot showing the collected host and time and two checks outstanding"></a><br>
      <sub><strong>Report intake</strong> — how an observation becomes a hunt to review</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top" width="50%">
      <a href="docs/demo/screenshots/03-hunt.png"><img src="docs/demo/screenshots/03-hunt.png" width="430" alt="Hunt screenshot showing the investigation workspace, evidence and findings"></a><br>
      <sub><strong>Hunt workspace</strong> — evidence, findings and the case record together</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <a href="docs/demo/screenshots/05-agents.png"><img src="docs/demo/screenshots/05-agents.png" width="430" alt="Agents screenshot showing the planner, analyst, challenger, report writer and case question roles"></a><br>
      <sub><strong>Agents</strong> — the five specialist roles and how they contribute</sub>
    </td>
  </tr>
</table>

Static reference: [hunt summary](docs/demo/hunt-summary.png), [report intake](docs/demo/screenshots/02-report.png), [hunt workspace](docs/demo/screenshots/03-hunt.png), [agents](docs/demo/screenshots/05-agents.png).

### From report to hunt

A user notices a PowerShell window after opening an invoice. See how the report becomes a hunt for an analyst to review.

![Intake collects the host and time, then opens a hunt with two checks outstanding.](docs/demo/walkthroughs/intake.gif)

### Trace a finding

Follow the selected path from a search result to a finding and a draft detection. The rule stays in draft for human review.

![A simplified exploration graph links a process search to evidence, a finding and a draft rule.](docs/demo/walkthroughs/graph.gif)

### Meet the five agents

See how the planner, analyst, challenger, report writer and case question roles contribute to an investigation.

![VOLK’s five animated agents explain their roles in a synthetic hunt.](docs/demo/walkthroughs/agents.gif)

## Deploy Volk

Volk runs as one application process per workspace, with a local SQLite database and encrypted credentials in a data directory. Both deployment paths below only need a shell and either Docker Compose or Python 3.11+.

### Docker Compose (recommended for a server)

```bash
git clone https://github.com/mmaharramm/volk-ai.git volk
cd volk
cp .env.example .env
docker compose up -d --build
docker compose logs volk
```

Open `http://127.0.0.1:8765`. On first start, Volk prints a setup code in the logs (and in the terminal output); enter it on the setup page to create the first admin account. On a remote machine, keep the published port on loopback and put a TLS reverse proxy in front of it as described in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md); set `VOLK_ALLOWED_HOSTS` in `.env` before using a domain name.

Volk's data lives in the Compose volume `volk_data`. `docker compose stop` preserves it; do not remove the volume unless you intend to delete the workspace. Back up the volume together with its encryption key as described in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### Python virtual environment

**Prerequisites:** Python 3.11 or newer and a shell. The commands below are for macOS/Linux shells; on Windows use PowerShell or WSL with equivalent `python -m venv` commands.

```bash
git clone https://github.com/mmaharramm/volk-ai.git volk
cd volk
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints.txt .
volk serve
```

Open `http://127.0.0.1:8765`. Until the first account exists, the browser on the same computer can create it; from another computer or behind a proxy, enter the setup code printed in the terminal. `constraints.txt` records the tested dependency set. From an extracted source archive, use the same virtual-environment and `pip install` commands inside the extracted directory.

Do not bind Volk to `0.0.0.0` without TLS authentication and a reverse proxy. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for reverse proxy, systemd, backup, restore and upgrade instructions, and [docs/SECURITY.md](docs/SECURITY.md) for the deployment boundary.

### First steps after setup

1. Create the first account, then add one account per person under **Settings**. Roles control what a person may change, not which cases they can see.
2. Connect a data source under **Data sources** and run **Test connection**. Before relying on it, follow [Verify a connector before relying on it](docs/CONNECTORS.md#verify-a-connector-before-relying-on-it) with a harmless marker event.
3. Configure a model provider under **Models** if you want automated planning, analysis and reporting. Volk can record and organise hunts without a model; model calls send case data to the provider you configure.
4. Optionally configure **Threat intelligence**, **MCP servers** and **Notifications**. Each integration is off or unconfigured until an admin adds it.
5. Open **Tell something**, record an observation or report, and submit it as a hunt. Review **Assessment**, **Findings**, **Evidence** and **Reports** as the work progresses.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `VOLK_DATA_DIR` | `./data` | SQLite database, encryption key, logs. Back up the whole folder and protect it like a password. |
| `VOLK_BIND` | `127.0.0.1` | Bind address. Keep localhost unless you add TLS/auth/reverse proxy. The Compose image binds inside the container and publishes only to host loopback. |
| `VOLK_ALLOWED_HOSTS` | unset | Extra allowed `Host` header names beside loopback and `VOLK_BIND`; unknown hosts get 421. Set this behind a proxy so the setup code is always requested. |
| `VOLK_PORT` | `8765` | Web port. In Compose this also selects the published host port. |
| `VOLK_PASSWORD` | unset | Optional shared operator password before accounts exist. After the first account is created it signs nobody in. |
| `VOLK_SECRET_KEY` | auto-generated in `data/secret.key` | Fernet key for encrypting stored secrets. |
| `VOLK_EXECUTION_MODE` | `read_only` | `read_only` or `response_enabled`. `response_enabled` enables the response-policy/approval checks; no write capabilities are registered in v0.1, so containment is never executed. Unknown values fall back to `read_only`. |
| `VOLK_MAX_QUERY_ROWS` | `200` | Per-query row cap. |
| `VOLK_MAX_MODEL_CALLS` | `12` | Per-run model-call budget. Too few calls skip follow-up/challenge stages and leave the case inconclusive. |
| `VOLK_MAX_QUERIES` | `8` | Per-run query budget. |
| `VOLK_MAX_QUERY_ROUNDS` | `3` | Query rounds per run (plan plus follow-ups). |
| `VOLK_MAX_MCP_CALLS` | `6` | Per-run MCP call budget. |
| `VOLK_MAX_INTEL_LOOKUPS` | `6` | Per-run threat-intelligence lookup budget. |
| `VOLK_MAX_TOKENS_PER_RUN` | `200000` | Admission threshold for a run (0 = unlimited). An in-flight call can exceed it; see Settings and provider-side limits. |
| `VOLK_MAX_TOKENS_PER_DAY` | `0` | Daily admission threshold across runs (0 = unlimited); in-flight calls can exceed it. |
| `VOLK_MAX_CONCURRENT_RUNS` | `3` | Maximum concurrent active AI runs across the workspace (1–32); also editable in Settings. |
| `VOLK_VOICE_WHISPER_CLI` | unset | Optional path or command name for a local whisper.cpp-compatible executable for voice dictation. No audio leaves the server. |
| `VOLK_VOICE_WHISPER_MODEL` | unset | Model file used by the local voice executable (required with `VOLK_VOICE_WHISPER_CLI`). |
| `VOLK_VOICE_LANGUAGE` | `en` | Language passed to the local voice program (`auto` lets it detect). |
| `VOLK_VOICE_MAX_SECONDS` | `120` | Maximum voice recording length in seconds (5–600). |
| `VOLK_VOICE_TIMEOUT_SECONDS` | `180` | Local transcription timeout in seconds (10–600). |

### Voice input and skills

Optional **local voice dictation** is available on Tell something, case questions, Query Lab, new report checks and the run-focus field: click **Dictate**, speak, then click **Stop**. Audio is converted in the browser to 16 kHz mono WAV, transcribed by the locally configured Whisper program, and deleted immediately; Volk does not store audio or call a cloud speech service. If you already use Superwhisper or another OS dictation tool, it works with any focused field without configuring anything. See [docs/VOICE.md](docs/VOICE.md) for setup.

Runs can use **automatic skills** (chosen by the case's ATT&CK techniques) or an explicit choice of up to three switched-on skills in **Run with options**; API callers can send `skill_ids` on `/api/cases/{id}/runs` or `/run`. Volk ships the **Exposure & social-engineering defense** skill for suspicious emails, sign-ins and authorized employee-protection checks; it guides public-source verification, confidence labels, defensive exposure review and internal log pivots without contacting anyone or collecting private, breached or minors' data. Skills only advise the planner and cannot change evidence, policy or outcomes.

## How an investigation works

1. **Intake** — record a report, alert or hypothesis. Direct reports can stay as a conversation and become a hunt only when submitted.
2. **Prepare** — state a specific, falsifiable hypothesis, its disproving condition, the asset scope and the time range.
3. **Collect** — run read-only queries through a configured data source. Evidence is stored with query text, language, parameters, rows, source identity and integrity hashes.
4. **Analyse** — group findings around evidence, keep counterevidence and alternative explanations, and record what the control or search could not see.
5. **Challenge and report** — review findings as a person, decide an outcome, write technical and management reports, and leave detection proposals as drafts.
6. **Close or escalate** — one named person closes with a reason, or escalates a hunt to an incident. Closing is always a human decision; a closed case can be reopened with a reason.

**Methodology:** Hunts follow Intake → Preparation → Execution → Action → Reporting & Improvement. Incidents follow Triage & Validation → Scoping & Evidence Collection → Root Cause & Timeline → Response Planning (read-only) → Report & Lessons Learned. The in-app **Methodology** page explains every stage and gate.

**Outcomes:** Escalated, Probable malicious, Suspicious, Benign (explained), Inconclusive, Visibility gap. An empty result never becomes an all-clear on its own: coverage checks must pass and a person decides. `AUTOMATIC_CLEAR` is off by default.

**Safety rules enforced in code:** all connectors implement only `test()` and `run_query()`; there is no write, isolate, block, quarantine or deployment method. The query/tool policy guard refuses write/DDL/response syntax and write-like MCP tools. Model output is never mapped to a response action; recommendations are stored with `executed: false` and `requires_human_authorisation: true`.

## Evidence graph and visibility gaps

Volk keeps hypotheses, queries, evidence, findings and detection drafts linked in a case graph. Counterevidence is shown next to supporting evidence.

A missing source or partial search is a first-class result. The case page shows which evidence is only partly searched, and the coverage gap stays visible instead of collapsing into “no findings”.

![Example investigation. A 12-minute gap in endpoint data covers the reported event at 09:26 UTC. Despite zero matches, the analyst keeps the case open and checks another source.](docs/brand/visibility.png)

## Supported integrations

Volk is local-first, but it works with the services you already use. The table below distinguishes what is implemented from what has been exercised against live services.

| Area | Implemented in v0.1 | Verification status |
|---|---|---|
| **Data sources** | CrowdStrike Falcon NG-SIEM (CQL query jobs), Microsoft Defender XDR (KQL via Graph `runHuntingQuery`), Microsoft Sentinel / Log Analytics (KQL), Splunk (SPL via REST export), IBM QRadar (AQL via Ariel API), Elasticsearch/OpenSearch (Lucene query string), and a configurable **Custom HTTP / JSON API** for in-house or other services | Built-in adapters tested with mocked HTTP fixtures. No real-tenant validation yet. Verify each source on your own tenant before trusting it. Custom HTTP connectors require the remote endpoint to enforce read-only and least privilege. |
| **Models** | Anthropic API (Claude), OpenAI-compatible endpoint (OpenAI, vLLM, LiteLLM, gateway), local Ollama, Claude Code subscription adapter, OpenCode connection adapter | Adapter/unit tests only; validate latency, quality and cost against your provider before relying on outputs. |
| **Threat intelligence** | VirusTotal v3, Google Threat Intelligence (GTI) lookups and collection search, and a configurable **Custom HTTP / JSON API** with field mapping, auth options and optional collection search | Unit tests only; no live provider calls in the repository. Owned-domain, private-IP and URL-hygiene guards run before every lookup. |
| **MCP servers** | stdio, legacy HTTP+SSE, HTTP and Streamable HTTP servers. Tools start **denied**; only server-marked read-only tools can be explicitly allowed | Unit/integration tests with local mock/loopback servers. Stdio servers are admin-configured local commands and are not sandboxed. |
| **Notifications** | Optional signed outbound webhooks for escalation, closure, reopening, detection approval and failed runs; metadata only, delivery log and retry | Unit tests; notifications are off by default. |

Use the actual navigation names: **Data sources**, **Models**, **Hunts**, **Tell something**, **Threat intelligence** and **MCP servers**.

### Data-source details

- **CrowdStrike NG-SIEM:** create a dedicated API client with `NGSIEM: READ` and `NGSIEM: WRITE` (CrowdStrike requires write permission to start a query job; Volk calls only query-job start/poll endpoints). Enter the region base URL and view/repository. **Test connection** runs a one-event search over the last 24 hours. Falcon XQL prompts can be drafted; native XQL execution is not implemented.
- **Microsoft Defender XDR:** Entra app with application permission `ThreatHunting.Read.All` and admin consent. **Test connection** reads one row from main tables and reports which have data and which are unavailable.
- **Elasticsearch / OpenSearch:** base URL, index pattern, optional API key or basic auth, time field and TLS preference. Queries are read-only `_search` calls over the selected range.
- **Splunk:** management URL (normally port 8089), optional bearer token or dedicated username/password, TLS preference and a configurable test query. Queries run through the read-only `services/search/jobs/export` endpoint with the requested time window; searches that hit the row cap are marked incomplete.
- **Microsoft Sentinel / Log Analytics:** workspace ID, Entra app (`tenant_id`, `client_id`, `client_secret`), optional custom API/authority hosts, test query and timeout. Queries are read-only KQL calls to the Log Analytics Query API with the requested timespan.
- **IBM QRadar:** API base URL (normally `https://<console>/api`), SEC token or username/password, TLS preference, test query and poll timeout. Queries create and read Ariel AQL searches with the requested start/stop window.
- **Custom HTTP / JSON API:** base URL/search path, `GET`/`POST`, configurable query/time-range/start/end/limit parameter names, response JSON paths for rows/total/completion/columns, API-key header/prefix, query parameter or POST JSON body field, basic auth, encrypted extra headers, optional static request parameters, optional query guide for the planner, test/sample query and report-check indicator templates. **Important:** Volk cannot verify a custom endpoint's source coverage, field completeness or read-only enforcement. Configure a read-only least-privilege endpoint. A custom query is treated as complete only when the endpoint returns a recognized positive completion flag (or matching non-truncated total) **and** the requested time window was actually transmitted and mapped; missing/null/unrecognized completion, missing/contradictory totals, truncation, failed controls or an unmapped time window produce an inconclusive result, never “not found”. See [docs/CONNECTORS.md](docs/CONNECTORS.md).

### Threat intelligence details

Configure **VirusTotal**, **Google Threat Intelligence (GTI)** and/or a **Custom HTTP / JSON API** under **Threat intelligence**. GTI and VirusTotal use `x-apikey` against the unified VirusTotal v3 API; GTI adds `X-Tool: Volk` and supports collection/actor search via `/intelligence/search`. IOC lookup supports IPv4/IPv6, domain, URL and MD5/SHA1/SHA256.

A custom provider can map in-house or third-party JSON responses: lookup URL/path or template, `GET`/`POST`, API-key header/prefix, query parameter, POST JSON body field or basic auth, encrypted extra headers, optional static request parameters, score/severity/verdict paths and verdict mapping (or score thresholds) to `malicious`/`suspicious`/`benign`/`unknown`, optional details/references/tags, and optional collection search. Unknown or benign provider replies retain the “does not prove safe” caveat. Forms and APIs accept arbitrary JSON APIs without code changes; see [docs/CONNECTORS.md](docs/CONNECTORS.md) for every field.

**Automatic enrichment scope:** by default only hashes and public IPs are sent to external providers; domains and URLs require a manual lookup or `ti_auto_domains=true`. Owned domains (`ti_owned_domains`), private/loopback/reserved IPs and URLs pointing at them are never sent, even manually. URLs are stripped of userinfo, query string and fragment before use.

### MCP servers

Under **MCP servers**, add a server with **Local command** (stdio), **HTTP**, **Streamable HTTP** or legacy **SSE**. Tools are discovered immediately and start denied; review the server's tool annotations and allow only read-only tools you trust. Stdio servers execute local programs as the Volk OS user and require an account or `VOLK_PASSWORD`. Tool output is treated as untrusted data, not instructions; this reduces prompt-injection risk but does not make a malicious server safe.

## Security and privacy boundaries

Before any live run, know what leaves the local server:

- **Model providers:** case text, hostnames, usernames, command lines and identifiers may be sent to the configured AI provider. Fallback is opt-in on both providers, but an enabled fallback may receive case data if the primary fails. Volk hides passwords/keys/tokens in forms it knows and team-defined patterns; it cannot recognise every secret (for example one inside base64). Use a local model or an approved provider for sensitive data.
- **Data sources:** queries go to the configured SIEM/telemetry endpoint (including custom endpoints). Use dedicated read-only credentials with least privilege.
- **Threat intelligence:** lookups send the scoped indicator (with the owned-domain/private-IP rules above) to the configured provider.
- **MCP servers:** only server-marked read-only tools that an admin explicitly allows can be called; their arguments/results leave the local server.
- **Notifications:** off by default; when enabled, webhook payloads contain metadata only (no evidence rows, queries or findings) and are optionally HMAC-signed.
- **AI recording:** off by default; when enabled, prompts/responses are encrypted at rest with a retention window.
- **Workspace visibility:** every account sees all cases in a workspace. Roles control what a person may change, not case visibility. Use separate workspaces/deployments for separate audiences.
- **Local data:** `data/volk.db` stores cases, evidence, the entity index and audit logs; `data/secret.key` decrypts stored credentials. Back up and protect the whole data folder like a password.
- **Voice dictation:** optional, local-only when configured with Whisper; audio is sent to Volk's own server, transcribed by the local process, deleted immediately and never stored. OS dictation such as Superwhisper works without server configuration. See [docs/VOICE.md](docs/VOICE.md).

**Safety boundary:** in v0.1 no connector has a write method, SQLite forces `read_only=1`, `VOLK_EXECUTION_MODE` defaults to `read_only` (or accepts `response_enabled` to enable response-policy checks; unknown values fall back to `read_only`), zero write capabilities are registered, and the policy guard blocks write/DDL/response syntax and write-like MCP tools. Configuration, not Volk, enforces the permissions of custom HTTP endpoints and MCP servers. See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model.

## Known limitations

- **Built-in connectors have not been validated against a real tenant in this release.** Their field names, pagination, time zones and completeness semantics follow vendor documentation and mocked fixtures. Use [Verify a connector before relying on it](docs/CONNECTORS.md#verify-a-connector-before-relying-on-it) with harmless test markers before trusting a real source.
- **Custom HTTP sources cannot be verified by Volk.** Remote read-only enforcement, field permissions, response accuracy/completeness and source coverage are the operator/provider's responsibility.
- **Model quality and cost depend on your provider.** No live model evaluation is bundled; validate outputs, latency and spending limits with the provider and model you configure. `AUTOMATIC_CLEAR` is off by default.
- **Coverage checks depend on connector capabilities, query shape and evidence.** They are information for the analyst, not proof that a question was answered.
- **Browser coverage:** the interface is checked with automated Chromium checks and server-rendered tests; Firefox/WebKit visual and assistive-technology verification is still outstanding.
- **Deployment:** use one application process per workspace. The active-run registry and startup recovery are process-local; `/healthz` only shows that the process answers, while `/readyz` checks workspace database readiness. Each model provider, data source, threat-intelligence provider and HTTP MCP server can store its own internal CA certificate (`.cer`, `.crt` or `.pem`); see [docs/CONNECTORS.md](docs/CONNECTORS.md). Container, reverse-proxy and backup/restore guidance is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
- **Reliability and SOC operations:** background investigations run in worker threads and save durable checkpoints. On startup, runs with a saved checkpoint resume automatically; runs without one are marked interrupted and must be re-run. Automated alert ingestion, correlation, scheduling, persistent investigation memory, playbooks and SSO/MFA are not implemented yet; every account can view every case in a workspace.

## CLI

```bash
volk --help
volk serve [--host 127.0.0.1 --port 8765]
volk init          # creates the data folder, database and default settings
volk user add NAME --role analyst|manager|admin
volk user password NAME
volk user list
volk version
```

Accounts can also be managed in the browser under **Settings** after setup. Token limits are admission thresholds; an admitted/in-flight model call can exceed them, so configure spending limits at the provider when hard limits matter.

## Development and contributing

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints.txt -e ".[dev]"
pytest
./scripts/dev.sh
```

`constraints.txt` records the tested dependency set. `python -m pip install -c constraints.txt -e ".[dev,browser]"` adds Playwright for the browser smoke check (`scripts/browser_smoke.py`). See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules and [docs/RELEASING.md](docs/RELEASING.md) for packaging, manifest and release checks.

Project layout highlights:

```text
app/
  main.py          FastAPI routes + server-rendered UI
  workflow.py      Plan → execute → analyse → validate → report engine
  assurance.py     Decides whether an all-clear is justified; the AI cannot override it
  source_checks.py Was the log source able to show the answer?
  connectors.py    Read-only CrowdStrike NG-SIEM, Defender, Sentinel, Splunk, QRadar, Elastic and custom HTTP/JSON adapters
  providers.py     Anthropic, OpenAI-compatible, Ollama adapters
  ti.py            VirusTotal, Google Threat Intelligence and custom HTTP/JSON providers
  mcp_client.py    MCP stdio, HTTP/Streamable HTTP and legacy SSE client
  policy.py        Read-only query/tool guard, constraints enforcement, policy dry-run
  reports.py       Report versions, Markdown export, outcome banners, counterevidence/quotes
  db.py / services.py / security.py / prompts.py / seed.py
  templates/, static/   Self-hosted UI assets (no external CDNs)
scripts/              Dev launcher, release manifest and browser smoke checks
tests/                pytest suite (tests/offline/ stand-ins are never loaded by the app)
docs/                 Deployment, security, architecture, connectors, MCP, methodology, release guide
```

**Roadmap and feedback:** Volk is an early self-hosted release and welcomes careful issue reports about installation, evidence quality, UI accessibility and connector behaviour. See `.github/ISSUE_TEMPLATE/` for bug, evidence-quality and feature templates, and read [SECURITY.md](SECURITY.md) before reporting a vulnerability. Do not include real tenant data, credentials, setup codes, databases, recordings or customer screenshots in issues.
