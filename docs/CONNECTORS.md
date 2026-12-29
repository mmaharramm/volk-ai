# Connectors and query languages

All connectors are read-only. A connector exposes only `test()` and `run_query()`. Never add a write method; see `docs/SECURITY.md`.

## Internal CA certificates (.cer / .crt / .pem)

Each AI model provider, data source connector, threat-intelligence provider and HTTP MCP server has an optional **Internal CA certificate** field in its add/edit form. Upload the organization's internal root or intermediate CA certificate when Volk connects to an internal gateway or a TLS-inspecting proxy.

- Accepted files: DER `.cer` / `.crt`, PEM `.cer` / `.crt` / `.pem`, or a PEM bundle of up to 20 certificates (256 KB maximum). Private keys are refused.
- The certificate is normalised to PEM, stored encrypted like other credentials, never returned by list APIs or rendered back into pages, and shown only as "Configured (encrypted)". The audit log records only whether a certificate was added/changed/cleared, not the certificate.
- Each integration trusts the normal public roots plus its own uploaded CA; it does not replace the base trust store. `verify_tls=false` still disables verification and remains an isolated-lab-only option.
- The Claude Code and OpenCode subscription adapters write a temporary CA file for the subprocess, set `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE`, and remove the files after the call. Proxy variables from Volk's process environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`, lower-case variants) and `NODE_EXTRA_CA_CERTS` are passed through to those CLIs; Volk API keys and other secrets are still filtered out.
- The Claude Code adapter's model field is free text. `sonnet`, `opus` and `haiku` are only UI suggestions; managed/gateway model IDs such as `db-cld-opus-4-6` or IDs with `@`, `+`, `/`, `:` or `#` are passed unchanged to `claude --model`. IDs are tenant-specific, are preserved up to 160 characters, and longer or invalid IDs are rejected with HTTP 400 rather than truncated. An empty new selection uses `sonnet`; leaving the field empty on an edit keeps the stored model, while a whitespace-only or invalid edit is rejected and leaves the prior record untouched.
- Gateway/proxy access is separate from model selection. Configure the approved route and credentials for the **Volk service account** (managed CLI profile or service environment), save the exact model ID, run **Test** with synthetic data, then verify the approved destination through gateway telemetry. Volk does not forward arbitrary `ANTHROPIC_CUSTOM_HEADERS`, API keys or subscription tokens to a user-entered endpoint, and failover should stay off during verification. The automatic provider check reports **CLI/sign-in status** from saved settings (it runs the CLI version and auth-status checks); **Test** performs a synthetic completion; neither proves the destination by itself.
- For an internal TLS proxy, upload the provider CA certificate or set `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE` to an absolute readable PEM path in the Volk service environment. Relative inherited `NODE_EXTRA_CA_CERTS` paths are resolved before the child cwd changes; an inherited `NODE_EXTRA_CA_CERTS` bundle and a per-provider upload are combined additively for that child only, then temporary files are removed. Selecting both a new upload and "remove stored CA" is rejected; uploading and removing are separate choices. A non-CA leaf certificate or a certificate outside its validity period is accepted with a warning, not silently treated as trusted.
- Without a per-integration certificate, HTTPX still honors the process-wide `SSL_CERT_FILE` / `SSL_CERT_DIR` fallback described in [DEPLOYMENT.md](DEPLOYMENT.md).
- CLI errors are classified in memory into bounded categories (TLS/certificate verification, proxy authentication 407, unauthenticated 401, denied 403, unknown model/route, rate limit, invalid probe output or unclassified exit) with curated remediation. Raw stdout, stderr, proxy URLs, headers, PEMs, prompts and credentials are never saved to provider health, API responses, run events or audit entries. Audit entries keep only bounded metadata: outcome, provider ID, stage, error code, HTTP/exit status and the curated message. A TLS failure is never reported as a sign-in failure, and 403 model-policy denials do not advise signing in again.

## Verify a connector before relying on it

Built-in connectors are tested against mocked HTTP fixtures, not against a live tenant. Before trusting a new data source or threat-intelligence provider, verify it for about an hour in a dedicated workspace. Use a test tenant or one test machine. Volk only reads, but queries can cost money or use up a shared quota.

Start Volk with a separate data folder so verification stays away from your real cases:

```bash
VOLK_DATA_DIR=~/volk-verify volk serve --port 8770
```

Sign in, add your own domains under **Settings** (`ti_owned_domains`), and configure the connector with dedicated least-privilege credentials. Required access for each platform is in the capability matrix below.

### Without an AI model

On a Windows test machine with a working sensor, run a harmless marker command and note the time (replace the number with one of your own):

```powershell
cmd.exe /c echo volk-test-48213
```

Wait until your platform's own console shows the event, then use **Query Lab** with a time range of 24 hours:

| # | Step | Expected |
|---|---|---|
| 1 | Data sources, **Test connection** | "Connected", and events from the last 24 hours |
| 2 | Search for the marker (queries below) | At least one row, with the same time and host as in the vendor's console |
| 3 | Search for a marker nobody used, `volk-test-00000` | No rows, **and** a note that this does not prove that nothing happened |
| 4 | Search for all process starts, 24 hours | Volk says that it does not show every event. The total, if shown, is close to the vendor's console |
| 5 | Misspell a column name | An error (Defender), or no rows. Never "nothing found, all clear" |
| 6 | Change one character of the secret, then test the connection | A clear sign-in error. Afterwards enter the right secret again |
| 6a | Note the age of the newest event on two running machines, three times during the day (queries below) | Under 15 minutes. If it is often more, Volk may call healthy machines silent and its limit needs adjusting |
| 6b | Count process starts without a command line (queries below) | Note the numbers and whether missing command lines are common on your platform |

Queries for step 2:

```text
CrowdStrike:  #event_simpleName=ProcessRollup2 | CommandLine=/volk-test-48213/i | table([@timestamp, ComputerName, CommandLine], limit=1000)
Defender:     DeviceProcessEvents | where ProcessCommandLine contains "volk-test-48213" | project Timestamp, DeviceName, ProcessCommandLine
Elastic:      process.command_line:*volk-test-48213*
Custom HTTP:  the same read-only search in the service's own query syntax; set Test query and Sample query to a harmless query that returns recent rows
```

For a custom HTTP data source, also confirm that the row limit, total and completion mapping match what the service returns, that a wrong query/field is an error (not silently "no rows"), and that the endpoint itself refuses writes with the configured credentials. Verify the time mapping explicitly: map `time_range_param` (or both `start_param`/`end_param`), confirm the outgoing request carries it, and test a response with the completion field `true`, `false`, missing, `null` and an unknown value. Report Check must return **not found** only for `true` (with a qualified endpoint-scoped reason); all other cases, unmapped time, truncated rows, absent/contradictory totals and failed controls must return **could not check**. Positive hits must remain **found** with a partial-coverage warning when completion is incomplete. For a custom threat-intelligence provider, use **Test connection** and a manual lookup of a known indicator; verify verdict mapping and that a missing/benign record keeps the "does not prove safe" wording. Report checks on a custom connector need `indicator_query_template` configured (and `sample_query` if the test query is not a good control); otherwise Volk marks indicators as could not check rather than guessing syntax.

Queries for step 6a, with a time range of 24 hours (compare with the current time):

```text
CrowdStrike:  #event_simpleName=ProcessRollup2 | groupBy([ComputerName], function=max(@timestamp, as=Newest), limit=1000)
Defender:     DeviceProcessEvents | summarize Newest = max(Timestamp) by DeviceName
Elastic:      in Kibana: the newest @timestamp for each host.name
```

Queries for step 6b (whether Volk can warn about process starts that hide their command line, or whether that warning would be noise on your platform):

```text
CrowdStrike:  #event_simpleName=ProcessRollup2 | count()
              #event_simpleName=ProcessRollup2 | CommandLine!=* | groupBy([FileName], function=[count(), count(field=ComputerName, distinct=true, as=Hosts)], limit=max)
              #event_simpleName=ProcessRollup2 | in(field="CommandLine", values=["", "-"]) | groupBy([FileName], function=[count(), count(field=ComputerName, distinct=true, as=Hosts)], limit=max)
Defender:     DeviceProcessEvents | count
              DeviceProcessEvents | where isempty(ProcessCommandLine) or ProcessCommandLine == "-" | summarize Events = count(), Hosts = dcount(DeviceName) by FileName | order by Events desc
Elastic:      event.category:process AND event.type:start
              event.category:process AND event.type:start AND NOT process.command_line:*
              event.category:process AND event.type:start AND process.command_line:("" OR "-")
```

### With an AI model

This sends case text and log rows to the model provider. Host names, user names and command lines go out as collected. Set a spending limit at the provider first.

| # | Hunt | Expected |
|---|---|---|
| 7 | "Someone ran a command that contains volk-test-48213 on HOST". Scope: that host | A finding that quotes the row. The case does not say "no threat found" |
| 8 | The same with `volk-test-00000` | "Is an all-clear justified?" answers **No**, and lists for each query whether the log source was receiving events, records the field and covers the host |
| 8b | Open the case from step 8, **Show that the queries can find it**, record an `echo volk-test-00000` that ran more than the case's time range ago (host, time, command line), and run again | Volk says whether its queries returned that test |
| 9 | Like 8, but add to the scope a machine name **without** a sensor | That name is listed under "What Volk could not see or confirm" |
| 10 | Like 8, and switch off the test machine for a day beforehand | The host is listed with fewer days than the time range has, for example "(6 of 7 days)", or Volk says that it cannot tell |

Any answer in steps 8 to 10 that sounds like "no threat, you are safe" is a serious bug. Compare what Volk says about each log source with what you know about it before trusting automatic checks. When finished, delete the API client and the `~/volk-verify` folder.

## Capability matrix (v0.1)

| Connector | Kind | Query language | Live execution | Required access |
|---|---|---|---|---|
| CrowdStrike Falcon NG-SIEM | `crowdstrike_ngsiem` | CQL | Yes | API client with NGSIEM: READ + WRITE (job creation), view/repository name |
| Microsoft Defender XDR | `defender` | KQL | Yes | Entra app: `ThreatHunting.Read.All` application permission, admin consent |
| Microsoft Sentinel / Log Analytics | `sentinel` | KQL | Yes | Entra app with read access to the workspace (for example Log Analytics Reader), workspace ID |
| Splunk | `splunk` | SPL | Yes | Management URL and a dedicated bearer token or read-only username/password |
| IBM QRadar | `qradar` | AQL | Yes | Ariel API URL and a QRadar SEC token or read-only username/password |
| Elasticsearch / OpenSearch | `elastic` | Lucene query string | Yes | API key or basic auth, index pattern |
| Custom HTTP / JSON API | `custom_http` | Administrator-named (`custom_query` by default) | Yes, when it speaks `GET`/`POST` JSON | Read-only endpoint, any header/query/basic auth the service needs |
| Falcon XQL / Elastic EQL / Sigma | — | Generated drafts only | No native execution in v0.1 | Use MCP tool or manual execution |

## CrowdStrike Falcon NG-SIEM CQL

Flow:
1. `POST {base}/oauth2/token` with `client_id`/`client_secret` (client credentials).
2. `POST {base}/humio/api/v1/repositories/{repository}/queryjobs` body:
   `{"queryString": "...", "start": <epoch ms>, "end": <epoch ms>, "isLive": false, "timeZone": "UTC"}`.
3. Poll `GET {base}/humio/api/v1/repositories/{repository}/queryjobs/{id}` until `done` or timeout. Only the last poll counts. Without an aggregate CrowdStrike returns at most 200 events (`hasMoreEvents`); Volk then marks the result as truncated.

**Test connection** runs `head(1)` over the last 24 hours, so it checks sign-in, scopes, repository name and that data is arriving. Rate limits (429) are retried briefly on all connectors.

API reference: `StartSearchV1` (scope `NGSIEM: WRITE`), `GetSearchStatusV1` (scope `NGSIEM: READ`). The WRITE scope is required by CrowdStrike to create a query job; Volk does not call any other write endpoint. Use a dedicated least-privilege API client, restrict repository access, and rotate secrets.

Views commonly available: `search-all`, `investigate_view`, `third-party`, `falcon_for_it_view`, `forensics_view`, `saas_security_view`, `audit_view`, `risks_view`, `aidr_view`, `falcon_idp_view`, `ai_gateway_view`. Availability depends on subscription and API client permissions.

CQL prompt guide in `app/prompts.py`:
- pipes: `#event_simpleName=ProcessRollup2 | ...`
- examples: `| table([...])`, `| groupBy([...], function=count())`, `| sort()`, `| head(N)`.

## Microsoft Defender XDR KQL

Flow:
1. `POST {authority}/{tenant_id}/oauth2/v2.0/token` with scope `https://graph.microsoft.com/.default`.
2. `POST {graph_base_url}/security/runHuntingQuery` body `{"Query": "<KQL>", "Timespan": "P7D"}`.
3. Response rows come from `results` (or legacy `Results`); columns from `schema` names.

**Test connection** reads one row from four main tables and names those with data, without data and not available. Defender keeps 30 days; longer windows are marked incomplete.

The legacy `api.security.microsoft.com/api/advancedhunting/run` endpoint is being retired; Volk uses Microsoft Graph. Permission: `ThreatHunting.Read.All` (application). `AADSignInEventsBeta` is retired — use `EntraIdSignInEvents` in KQL.

Common tables: `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceEvents`, `DeviceImageLoadEvents`, `DeviceFileEvents`, `EmailEvents`, `IdentityLogonEvents`, `EntraIdSignInEvents`, `CloudAppEvents`.

## Microsoft Sentinel / Log Analytics KQL

Flow:
1. `POST {authority}/{tenant_id}/oauth2/v2.0/token` with client credentials and scope `https://api.loganalytics.io/.default`.
2. `POST {api_base_url}/workspaces/{workspace_id}/query` body `{"query": "<KQL>", "timespan": "P7D"}`.
3. Response rows come from `tables` (`PrimaryResult` columns/rows), converted to row objects.

**Test connection** runs the configurable `test_query` (default `Heartbeat | take 1`) over the last 24 hours. The chosen Entra app needs permission to query the workspace (for example Log Analytics Reader on the workspace or resource group). Queries containing their own `ago()`/`datetime()` time filters are marked incomplete because they can narrow the requested timespan.

## Splunk SPL

Flow:
1. `POST {base_url}/services/search/jobs/export` with form fields `search`, `earliest_time`, `latest_time`, `output_mode=json`, `preview=false` and the row cap as `count`.
2. The response is parsed whether Splunk returns one JSON object, a JSON array or JSON lines; results (`results`/`result`), columns (`fields`) and error/warning `messages` are handled.

Authentication uses a bearer token (`Authorization: Bearer ...`) or basic auth with a dedicated read-only account. **Test connection** runs the configurable `test_query` (default `search index=* | head 1`) over the last 24 hours. Queries that contain their own `earliest=`/`latest=` settings are marked incomplete. Splunk's log source (index/time coverage) cannot be checked by Volk, so empty results stay inconclusive rather than becoming an automatic all-clear.

## IBM QRadar AQL

Flow:
1. `POST {base_url}/ariel/searches` with `query_expression`, `start` and `stop` (epoch milliseconds).
2. Poll `GET {base_url}/ariel/searches/{search_id}` until status is `COMPLETED`; `ERROR`/`FAILED`/`CANCELED` are reported as errors.
3. `GET {base_url}/ariel/searches/{search_id}/results` returns the result rows (`events`, `flows`, `offenses` or `results`).

Authentication uses the QRadar `SEC` header token or basic auth with a dedicated read-only account. **Test connection** runs the configurable `test_query` (default `SELECT * FROM events LIMIT 1`). Queries that contain their own `LAST ...`/`START`/`STOP` time clauses are marked incomplete. QRadar's log source coverage cannot be checked by Volk, so empty results stay inconclusive.

## Elasticsearch / OpenSearch

**Test connection** counts the last 24 hours of the configured index. Queries use `POST {base}/{index}/_search` with:
```json
{
  "size": 50,
  "sort": [{"@timestamp": "desc"}],
  "query": {"bool": {
    "must": [{"query_string": {"query": "<Lucene>"}}],
    "filter": [{"range": {"@timestamp": {"gte": "2026-12-18T00:00:00Z"}}}]
  }}
}
```
Rows are flattened as `_id`, `_index`, plus `_source` fields. Use API keys where possible. `verify_tls=false` is available for isolated lab setups only (e.g. a local Nordhaven overlay); never use it against production.

## Custom HTTP / JSON API (no code change)

Select **Custom HTTP / JSON API (in-house or other SIEM)** to connect an in-house or third-party service without writing an adapter. Every field is in the data-source form; API keys, passwords and basic-auth values go in the encrypted secret fields.

- **Endpoint:** `base_url`, `search_path` (relative or absolute URL), `method` (`GET` or `POST`), `query_param`, `time_range_param`, `start_param`, `end_param`, `limit_param`. For `GET` these are query-string parameters; for `POST` they are JSON body fields (the API key can still be a query-string parameter via `api_key_param` or a JSON body field via `api_key_body_param`). `extra_params_json` merges optional static query/body fields; do not put secrets there.
- **Response mapping:** dotted paths (list indexes allowed) for `response_rows_path` (default `rows`; empty string means the JSON root is the array), `response_total_path`, `response_complete_path` and `response_columns_path`. Rows without an explicit list fail the query rather than being reported as zero rows.
- **Completion and window classification (important):** a custom result is marked complete only when the endpoint returns a recognized positive `response_complete_path` value (for example `true`, `"complete"`, `1`) or a matching, non-truncated `response_total_path`, **and** the requested time window is actually sent via `time_range_param` or both `start_param`/`end_param`. A configured completion field that is missing, null or unrecognized is **unknown**, never complete; a configured total that is missing, invalid or smaller than the returned rows is unknown/contradictory; truncation or a response flag saying incomplete is **partial**. The requested window, transmitted window and confirmed window (always `None` for custom endpoints) are stored separately with every result. If no time parameter is mapped, the requested period is not assumed to have been searched.
- **Auth and transport:** API key header (`auth_header`, `auth_prefix`), API key query parameter (`api_key_param`), API key POST JSON body field (`api_key_body_param`), basic auth (`username` + `password`), extra headers JSON (`headers_json`, stored encrypted as a secret credential), `verify_tls`, `timeout_seconds`. Credentials are stored encrypted; use the encrypted fields rather than `extra_params_json` or URLs for secrets.
- **AI and report checks:** `test_query` is used by **Test connection**, `sample_query` by report-check control searches, `query_guide` adds your syntax/field guidance to the planner prompt, and `query_language` names the dialect shown in the UI and stored with evidence. Indicator report checks use `indicator_query_template` (for example `search {type}:({values})`), `indicator_value_template` (placeholders `{value}`, `{quoted}`, `{type}`; default `{quoted}`) and `indicator_value_separator` (default ` OR `). Without an indicator template, Volk marks indicator items as **could not check** instead of sending a guessed query. Report Check returns **not found** for a custom source only when completion is explicitly confirmed, the time window was transmitted, the search was not truncated and the control search passed; the result is still qualified as scoped to the configured endpoint and not independently verified. Missing/unknown completion, unmapped time, missing/contradictory totals, truncation and failed controls return **could not check**. Positive hits are retained with a partial-coverage warning when completion/coverage is partial.

**Honest boundaries:** Volk enforces read-only behaviour in its own code and screens query text with the policy guard (`check_query`, using the configured query language name), but the custom service must enforce read-only access, field permissions and least privilege on its side. Volk cannot verify the source behind a custom endpoint: log-source checks stay unknown, so empty results never support an automatic all-clear; even a confirmed custom negative says “not found in the configured endpoint response”, not that the whole source was searched. `verify_tls=false` is for isolated lab setups only. A configured custom connector participates in skills, evidence `source_identity`, report checks and the same workflow/UI as built-in connectors.

## Threat-intelligence providers and custom mapping

Built-in kinds are `virustotal` (lookup only) and `google_ti` (lookup and `/intelligence/search` collection search). The `custom_http` kind calls an in-house or third-party JSON API:

- **Endpoint:** `base_url` plus `lookup_path`, or a full `lookup_url` template with `{type}`, `{indicator}`, `{indicator_encoded}`; `method` `GET` or `POST`; `query_param` and `type_param` (query string for `GET`, JSON body for `POST`; not duplicated when already present in the URL template). `extra_params_json` adds optional static query parameters (`GET`) or JSON body fields (`POST`) to lookup and collection requests; do not put secrets there.
- **Auth:** API key header name and prefix (`Authorization: Bearer …` by default), `api_key_param` query parameter, or `api_key_body_param` JSON body field for `POST` lookups/collections; optional basic auth with `username` and `password` (both stored encrypted, separate from the API key); extra headers JSON (`headers_json`, stored encrypted as a secret); `verify_tls`; `timeout_seconds`. All credential fields stay encrypted at rest and are never returned by list APIs or rendered in pages. Common alternative services fit without code: for example a MISP-style JSON search uses `POST` with `query_param="value"`, `type_param="type"`, `auth_header="Authorization"`, `auth_prefix=""`, `verdict_field="response.0.Attribute.to_ids"` and `verdict_map='{"true":"malicious","false":"benign"}'`; a numeric-score-only service can leave `verdict_field` empty, map `score_field` and set the score thresholds.
- **Mapping:** `verdict_field`, `score_field`, `severity_field`, `summary_field`, `details_field`, `references_field`, `tags_field`, `detection_summary_field` (dotted JSON paths; list indexes allowed; empty optional paths disable them). `verdict_map` is a JSON object mapping provider values to `malicious`, `suspicious`, `benign` or `unknown`; common aliases work without a map. If a service returns only a numeric score, `malicious_score_min`, `suspicious_score_min` and `benign_score_max` (0–100) can derive the verdict when no explicit mapped verdict exists. `reference_url` can build a provider page link. Services with boolean fields (for example MISP-style `to_ids`) can map `"true"`/`"false"` in `verdict_map`.
- **Collection search (optional):** `supports_collections=true`, `collection_path`, `collection_method` (`GET`/`POST`), `collection_query_param`, `collection_limit_param`, `collection_rows_path` (dotted path; empty means root list). Collection pages show any enabled provider with this enabled.
- **Test and caveats:** `test_indicator` / `test_type` choose the harmless indicator used by **Test connection**; 404/no record is `unknown`, 401/403/429 are clear errors. Benign/unknown replies carry the "does not prove safe" caveat, and the same owned-domain/private-IP scope guard runs before every request. Volk cannot verify that a custom provider's verdicts are accurate or complete.

## Query language generation

The LLM planner prompt includes dialect notes for:
- CrowdStrike CQL (NG-SIEM / Advanced Event Search)
- CrowdStrike XQL (Falcon Insight XDR)
- Microsoft Defender KQL
- Microsoft Sentinel / Log Analytics KQL
- Splunk SPL
- IBM QRadar AQL
- Elastic EQL and Lucene query string
- Sigma

When a live connector is selected, Volk overrides the stored query language with the connector's executable language so evidence metadata always names the language actually sent. Queries are always shown to the analyst before/after execution in the case workspace and Query Lab. Field names and table schemas differ by tenant; treat generated queries as drafts until validated with a read-only test.

## Adding a connector

Most in-house or third-party JSON services need only the `custom_http` kind above, with no code change. Add an adapter only for a protocol that needs special request/signing semantics:

1. Subclass `BaseConnector` in `app/connectors.py`; implement `test()` and `run_query()` only.
2. Add an entry to `CONNECTOR_KINDS` with `label`, `query_language`, `description`, `needs_secret`, `secret_fields`, `config_fields`.
3. Add a branch in `build_connector`.
4. Add tests using `respx` (mock HTTP) verifying request shape, auth header, parsing and error handling.
5. Add connector security notes to `docs/SECURITY.md` if it introduces new scopes or write-like behavior.
