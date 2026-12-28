# MCP integration

Volk can use external **Model Context Protocol** servers as read-only tools. This lets teams plug in whatever they already run — ticketing, CMDB/asset inventory, CrowdStrike's `falcon-mcp`, a Microsoft Defender/Graph MCP server, internal APIs, or custom servers — without changing the harness.

## Supported transports

- **stdio** — Volk launches `command` with `args` and optional encrypted `env`; newline-delimited JSON-RPC 2.0 over stdin/stdout. The server's stderr is discarded.
- **Streamable HTTP** (`http` or `streamable-http`) — POST JSON-RPC 2.0 to `url` with optional encrypted `headers` (e.g. `Authorization: Bearer …`); supports `Mcp-Session-Id` and SSE (`text/event-stream`) responses.
- **Legacy HTTP+SSE** (`sse`) — opens a `GET` event stream at `url`, waits for the server's `endpoint` event, and POSTs JSON-RPC 2.0 messages there while responses arrive on the event stream. Optional encrypted `headers` are sent on both requests.

Protocol methods used: `initialize`, `notifications/initialized`, `tools/list`, `tools/call`. No resources/prompts/sampling are used in v0.1.

## stdio servers require a password

Adding or editing a **stdio** MCP server is refused unless accounts exist (`volk user add`) or `VOLK_PASSWORD` is configured, and you are signed in. stdio servers execute a local command, so Volk does not allow creating or changing them in password-less single-user mode. HTTP MCP servers remain configurable without a password, subject to the normal host/origin and tool allow-list controls.

## Security model: default deny

1. Servers are **admin-configured**; the model cannot start, register or modify a server.
2. On discovery every tool is stored with `allowed = 0`.
3. `read_only` is true only when the server itself marks the tool `annotations.readOnlyHint: true` (or the admin confirms it after reviewing the server source).
4. The UI/API **cannot allow a write-capable or unmarked tool** in v0.1. Attempting to call a denied, non-read-only or disabled server's tool returns `403`.
5. Tool descriptions/schemas/outputs are untrusted data. Outputs become evidence (`kind="mcp"`) and are wrapped in the prompt's untrusted-evidence block. A malicious MCP response cannot change harness policy or trigger execution in Volk, but it can still contain misleading text that influences model reasoning; review tool outputs and findings critically.
6. MCP server env vars and HTTP headers are encrypted at rest and never returned by the API.
7. **An approval covers one exact tool.** Volk stores a hash of everything the server says about it, and of the script or program files named in the command line. Before every call it asks the server for its tools again; if anything differs, the call is refused and the tool is denied until you approve it again. Changing a server's command, arguments, URL, environment variables or HTTP headers withdraws all its approvals, also when you only renew a token. **An approval covers what the server declares, not what it does:** Volk cannot see a change in a remote server, in a package that `npx` or `uvx` downloads without a pinned version, in files that the script imports, or in a module started with `python -m`. In these cases new code runs under the old approval. Pin package versions, name the script file directly, and approve again after every update.
8. **stdio servers do not inherit Volk's environment.** They get only basics such as `PATH`, `HOME` and the language settings. Enter everything else the server needs, including `PYTHONPATH`, proxy settings or API keys, under *Environment variables*.
9. A tool name that is allowed on more than one server is refused, because the model names tools without the server.
10. stdio servers run as the Volk OS user and are **not sandboxed** by Volk. Run Volk in a restricted container/VM if that matters.

## UI workflow

1. **MCP Servers → Add MCP server**.
2. Choose **Local command** (stdio: command + args), **HTTP**, **Streamable HTTP**, or **SSE** (URL + headers JSON).
3. Save — Volk runs `initialize` + `tools/list` immediately and reports discovery status/errors.
4. Review each tool's description and server-side `readOnlyHint`. Click **Allow** only on read-only tools you trust.
5. Use **Test call** to invoke an allowed read-only tool with JSON arguments and inspect the raw result.
6. During AI workflows, the planner may request allowed read-only tools in `mcp_requests` (bounded by `VOLK_MAX_MCP_CALLS`). Each call is policy-checked server-side and stored as evidence.

## Real-world examples

- **CrowdStrike Falcon MCP (`falcon-mcp`)**: add as stdio or HTTP with a dedicated API client. Tool names and annotations depend on the falcon-mcp version. Start it with its `--read-only` option. Only enable read/search tools; keep write/response tools disabled (they are also blocked by Volk's read-only gate).
- **Microsoft Defender / Microsoft Graph MCP**: configure the server URL and an `Authorization` bearer header. Review tool annotations; some Graph MCP servers may not set `readOnlyHint`, in which case Volk blocks them in v0.1 by design.
- **Ticketing (ServiceNow, Jira, etc.)**: add the MCP server provided by your platform or an internal gateway. Read-only search/get tools can be enabled; create/update tools cannot.
- **CMDB / asset inventory**: useful for asset criticality in prioritisation and escalation context.

## Writing a compatible server

Use any MCP SDK or implement JSON-RPC 2.0 with the four methods above. Tools should include accurate `annotations.readOnlyHint`/`destructiveHint` values. Never set `readOnlyHint: true` on a tool that mutates state. Example tools/list entry:

```json
{
  "name": "get_asset_owner",
  "description": "Look up the business owner and criticality of an asset by hostname. Read-only.",
  "inputSchema": {"type": "object", "properties": {"hostname": {"type": "string"}}, "required": ["hostname"]},
  "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
}
```

Volk's client lives in `app/mcp_client.py`; policy enforcement lives in `app/workflow.py:_execute_mcp` and the API routes in `app/main.py`.
