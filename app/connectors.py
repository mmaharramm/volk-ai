"""Read-only telemetry connectors.

Every connector exposes only ``test`` and ``run_query``. There is deliberately
no write, isolate, block or update method anywhere in this module.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx

from .config import settings
from .json_fields import as_bool, as_int, dig, parse_headers
from .query_shape import Shape
from .security import hash_value
from .source_checks import by_hour, DAY, host_regex, required_slots, slot_key, slot_seconds, slot_unit

CONNECTOR_KINDS: dict[str, dict[str, Any]] = {
    "crowdstrike_ngsiem": {
        "label": "CrowdStrike Falcon NG-SIEM (CQL)",
        "query_language": "crowdstrike_cql",
        "description": "Executes read-only CQL queries against a Falcon NG-SIEM view (repository) using the NGSIEM query-jobs API. Requires API client scopes NGSIEM: READ and NGSIEM: WRITE (write is required by CrowdStrike to create a query job; Volk only calls query endpoints).",
        "needs_secret": True,
        "secret_fields": ["client_id", "client_secret"],
        "config_fields": [
            {"key": "base_url", "label": "API base URL", "default": "https://api.crowdstrike.com", "placeholder": "https://api.crowdstrike.com or https://api.eu-1.crowdstrike.com"},
            {"key": "repository", "label": "View / repository", "default": "search-all", "placeholder": "search-all, investigate_view, third-party"},
            {"key": "timeout_seconds", "label": "Query timeout (s)", "default": "120"},
        ],
    },
    "defender": {
        "label": "Microsoft Defender XDR (KQL via Graph)",
        "query_language": "defender_kql",
        "description": "Executes read-only KQL advanced-hunting queries through Microsoft Graph security/runHuntingQuery. Requires application permission ThreatHunting.Read.All with admin consent.",
        "needs_secret": True,
        "secret_fields": ["tenant_id", "client_id", "client_secret"],
        "config_fields": [
            {"key": "graph_base_url", "label": "Microsoft Graph base URL", "default": "https://graph.microsoft.com/v1.0", "placeholder": "https://graph.microsoft.com/v1.0"},
            {"key": "authority_host", "label": "Login authority host", "default": "https://login.microsoftonline.com", "placeholder": "https://login.microsoftonline.com"},
        ],
    },
    "elastic": {
        "label": "Elasticsearch / OpenSearch (Lucene query string)",
        "query_language": "elastic_query_string",
        "description": "Read-only search against an index pattern. Uses the _search API with a Lucene query string. API keys or basic auth are encrypted at rest.",
        "needs_secret": False,
        "secret_fields": ["api_key", "username", "password"],
        "config_fields": [
            {"key": "base_url", "label": "Base URL", "default": "http://127.0.0.1:9200", "placeholder": "https://elastic.example.com:9200"},
            {"key": "index", "label": "Index pattern", "default": "logs-*", "placeholder": "logs-*"},
            {"key": "timestamp_field", "label": "Timestamp field", "default": "@timestamp"},
            {"key": "verify_tls", "label": "Verify TLS (true/false)", "default": "true"},
        ],
    },
    "splunk": {
        "label": "Splunk (SPL via REST API)",
        "query_language": "splunk_spl",
        "description": "Read-only SPL search through Splunk's services/search/jobs/export API. Use a Splunk bearer token or a dedicated read-only username/password.",
        "needs_secret": False,
        "secret_fields": ["api_key", "username", "password"],
        "config_fields": [
            {"key": "base_url", "label": "Splunk management URL", "default": "https://localhost:8089", "placeholder": "https://splunk.example.com:8089"},
            {"key": "verify_tls", "label": "Verify TLS (true/false)", "default": "true"},
            {"key": "test_query", "label": "Test query (last 24h)", "default": "search index=* | head 1"},
            {"key": "timeout_seconds", "label": "Query timeout (s)", "default": "120"},
        ],
    },
    "sentinel": {
        "label": "Microsoft Sentinel / Log Analytics (KQL)",
        "query_language": "sentinel_kql",
        "description": "Read-only KQL queries against a Microsoft Sentinel / Log Analytics workspace through the Log Analytics Query API. Uses an Entra service principal with read access to the workspace (for example Log Analytics Reader).",
        "needs_secret": True,
        "secret_fields": ["tenant_id", "client_id", "client_secret"],
        "config_fields": [
            {"key": "workspace_id", "label": "Log Analytics workspace ID", "default": "", "placeholder": "Workspace GUID"},
            {"key": "api_base_url", "label": "Log Analytics API base URL", "default": "https://api.loganalytics.io/v1", "placeholder": "https://api.loganalytics.io/v1"},
            {"key": "authority_host", "label": "Login authority host", "default": "https://login.microsoftonline.com", "placeholder": "https://login.microsoftonline.com"},
            {"key": "test_query", "label": "Test query (last 24h)", "default": "Heartbeat | take 1"},
            {"key": "timeout_seconds", "label": "Query timeout (s)", "default": "120"},
        ],
    },
    "qradar": {
        "label": "IBM QRadar (AQL via Ariel API)",
        "query_language": "qradar_aql",
        "description": "Read-only AQL searches through the QRadar Ariel API. Use a QRadar SEC token or a dedicated read-only username/password.",
        "needs_secret": False,
        "secret_fields": ["api_key", "username", "password"],
        "config_fields": [
            {"key": "base_url", "label": "QRadar API base URL", "default": "https://qradar.example.com/api", "placeholder": "https://qradar.example.com/api"},
            {"key": "verify_tls", "label": "Verify TLS (true/false)", "default": "true"},
            {"key": "test_query", "label": "Test query", "default": "SELECT * FROM events LIMIT 1"},
            {"key": "timeout_seconds", "label": "Query timeout (s)", "default": "120"},
            {"key": "poll_seconds", "label": "Poll interval (s)", "default": "1"},
        ],
    },
    "custom_http": {
        "label": "Custom HTTP / JSON API (in-house or other SIEM)",
        "query_language": "custom_query",
        "description": "Read-only JSON query endpoint for an in-house or other service. Configure the URL, method, parameter names and the JSON path that contains result rows. The backend must enforce read-only access; Volk cannot verify the source of a custom connector.",
        "needs_secret": False,
        "secret_fields": ["api_key", "username", "password", "headers_json"],
        "config_fields": [
            {"key": "base_url", "label": "Base URL", "default": "http://127.0.0.1:8080", "placeholder": "https://siem.internal"},
            {"key": "search_path", "label": "Search path", "default": "/search", "placeholder": "/search or /api/query"},
            {"key": "method", "label": "HTTP method (GET or POST)", "default": "GET"},
            {"key": "query_language", "label": "Query language name or dialect", "default": "custom_query"},
            {"key": "query_param", "label": "Query parameter / JSON field", "default": "query"},
            {"key": "time_range_param", "label": "Time range parameter (optional)", "default": "time_range"},
            {"key": "start_param", "label": "Window start parameter (optional)", "default": ""},
            {"key": "end_param", "label": "Window end parameter (optional)", "default": ""},
            {"key": "limit_param", "label": "Row limit parameter (optional)", "default": "limit"},
            {"key": "response_rows_path", "label": "Response rows JSON path", "default": "rows", "placeholder": "rows, data.hits, results.events"},
            {"key": "response_total_path", "label": "Response total JSON path (optional)", "default": ""},
            {"key": "response_complete_path", "label": "Response complete flag JSON path (optional)", "default": ""},
            {"key": "response_columns_path", "label": "Response columns JSON path (optional)", "default": "columns"},
            {"key": "auth_header", "label": "API key header name", "default": "Authorization"},
            {"key": "auth_prefix", "label": "API key header prefix", "default": "Bearer"},
            {"key": "api_key_param", "label": "API key query parameter instead of header (optional)", "default": ""},
            {"key": "api_key_body_param", "label": "API key JSON body field for POST (optional)", "default": ""},
            {"key": "extra_params_json", "label": "Extra request parameters JSON object (optional; not for secrets)", "default": ""},
            {"key": "verify_tls", "label": "Verify TLS (true/false)", "default": "true"},
            {"key": "timeout_seconds", "label": "Query timeout (s)", "default": "60"},
            {"key": "test_query", "label": "Test query", "default": "*"},
            {"key": "sample_query", "label": "Sample query for report checks (optional; defaults to the test query)", "default": ""},
            {"key": "query_guide", "label": "Query guide for the AI planner (optional: syntax, fields, examples)", "default": "", "multiline": True},
            {"key": "indicator_query_template", "label": "Report-check indicator query template (optional; placeholders: {type}, {values})", "default": "", "placeholder": "e.g. search {type}:({values})"},
            {"key": "indicator_value_template", "label": "Report-check value template (optional; placeholders: {value}, {quoted}, {type})", "default": "{quoted}"},
            {"key": "indicator_value_separator", "label": "Report-check OR separator", "default": " OR "},
        ],
    },
}

# A stable fingerprint of the place a connector reads from. It is stored with evidence
# so a recheck can prove it still asks the same tenant, repository or index. Names,
# API keys, passwords and other credentials are left out on purpose.
_BOUNDARY_URLS = {"base_url", "graph_base_url", "authority_host", "url"}
_BOUNDARY_KEYS = ("repository", "index", "timestamp_field", "workspace", "workspace_id", "project", "project_id", "tenant", "tenant_id", "organization", "org", "region", "cluster", "host")


def _boundary_url(value: Any, default: str) -> str:
    return str(value or default).strip().rstrip("/").lower()


def source_identity(connector: dict[str, Any]) -> str:
    kind, cfg, sec = str(connector.get("kind") or ""), connector.get("config") or {}, connector.get("secret") or {}
    if kind == "crowdstrike_ngsiem":
        boundary: dict[str, Any] = {"kind": kind, "base_url": _boundary_url(cfg.get("base_url"), "https://api.crowdstrike.com"),
                                    "repository": str(cfg.get("repository") or "search-all").strip()}
    elif kind == "defender":
        boundary = {"kind": kind, "tenant_id": str(sec.get("tenant_id") or "").strip().lower(),
                    "graph_base_url": _boundary_url(cfg.get("graph_base_url"), "https://graph.microsoft.com/v1.0"),
                    "authority_host": _boundary_url(cfg.get("authority_host"), "https://login.microsoftonline.com")}
    elif kind == "elastic":
        boundary = {"kind": kind, "base_url": _boundary_url(cfg.get("base_url"), "http://127.0.0.1:9200"),
                    "index": str(cfg.get("index") or "logs-*").strip(), "timestamp_field": str(cfg.get("timestamp_field") or "@timestamp").strip()}
    elif kind == "splunk":
        boundary = {"kind": kind, "base_url": _boundary_url(cfg.get("base_url"), "https://localhost:8089")}
    elif kind == "sentinel":
        boundary = {"kind": kind, "workspace_id": str(cfg.get("workspace_id") or "").strip().lower(),
                    "tenant_id": str(sec.get("tenant_id") or "").strip().lower(),
                    "api_base_url": _boundary_url(cfg.get("api_base_url"), "https://api.loganalytics.io/v1"),
                    "authority_host": _boundary_url(cfg.get("authority_host"), "https://login.microsoftonline.com")}
    elif kind == "qradar":
        boundary = {"kind": kind, "base_url": _boundary_url(cfg.get("base_url"), "https://qradar.example.com/api")}
    elif kind == "custom_http":
        boundary = {"kind": kind, "base_url": _boundary_url(cfg.get("base_url"), ""),
                    "search_path": str(cfg.get("search_path") or "/search").strip(),
                    "method": str(cfg.get("method") or "GET").strip().upper(),
                    "query_language": str(cfg.get("query_language") or "custom_query").strip()}
        header_raw = sec.get("headers_json") or cfg.get("headers_json")
        if header_raw:
            try:
                headers = parse_headers(header_raw)
            except ValueError:
                headers = {"raw": str(header_raw)}
            if headers:
                boundary["headers_identity"] = hash_value(headers)
    else:
        # Test doubles and future kinds: keep known destination settings, never credentials.
        boundary = {"kind": kind}
        for key in _BOUNDARY_KEYS:
            value = cfg.get(key)
            if value not in (None, ""):
                boundary[key] = _boundary_url(value, "") if key in _BOUNDARY_URLS else str(value).strip()
            if key in ("tenant", "tenant_id", "workspace", "workspace_id", "project", "project_id", "organization", "org", "region", "cluster", "host") and sec.get(key) not in (None, ""):
                boundary[key] = str(sec[key]).strip().lower()
    return hash_value({"source_identity_version": 1, **boundary})


QUERY_LANGUAGES: dict[str, dict[str, str]] = {
    "crowdstrike_cql": {"label": "CrowdStrike CQL (NG-SIEM / Advanced Event Search)", "platform": "CrowdStrike"},
    "crowdstrike_xql": {"label": "CrowdStrike XQL (Falcon Insight XDR)", "platform": "CrowdStrike"},
    "defender_kql": {"label": "Microsoft Defender KQL (Advanced Hunting)", "platform": "Microsoft Defender XDR"},
    "splunk_spl": {"label": "Splunk SPL", "platform": "Splunk"},
    "elastic_eql": {"label": "Elastic EQL", "platform": "Elastic Security"},
    "elastic_query_string": {"label": "Elasticsearch query string (Lucene)", "platform": "Elasticsearch"},
    "splunk_spl": {"label": "Splunk SPL", "platform": "Splunk"},
    "sentinel_kql": {"label": "Microsoft Sentinel KQL (Log Analytics)", "platform": "Microsoft Sentinel"},
    "qradar_aql": {"label": "IBM QRadar AQL", "platform": "IBM QRadar"},
    "sigma": {"label": "Sigma (vendor-neutral rule)", "platform": "Any Sigma backend"},
    "custom_query": {"label": "Custom query language", "platform": "Custom connector"},
}


class ConnectorError(RuntimeError):
    pass


def _extra_params(config: dict[str, Any]) -> dict[str, Any]:
    """Optional static query/body parameters for a custom API. Secrets belong in the encrypted secret fields."""
    raw = config.get("extra_params_json")
    if raw is None or (isinstance(raw, str) and not raw.strip()) or raw == {}:
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise ConnectorError("extra_params_json must be a JSON object of request parameters.") from exc
    if not isinstance(raw, dict):
        raise ConnectorError("extra_params_json must be a JSON object of request parameters.")
    out: dict[str, Any] = {}
    for key, value in list(raw.items())[:40]:
        name = str(key or "").strip()
        if not name:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[name[:80]] = value if not isinstance(value, str) else value[:2000]
        elif isinstance(value, list) and len(value) <= 40 and all(isinstance(v, (str, int, float, bool)) for v in value):
            out[name[:80]] = [str(v)[:500] if isinstance(v, str) else v for v in value]
        else:
            raise ConnectorError("extra_params_json values must be strings, numbers, booleans or short lists.")
    return out


@dataclass
class QueryResult:
    rows: list[dict[str, Any]] = field(default_factory=list)
    columns: list[str] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    # False when the source did not search everything that was asked. An incomplete
    # result, above all an empty one, must never be read as "nothing there".
    complete: bool = True
    limitations: list[str] = field(default_factory=list)


DEFAULT_TIME_RANGE = "7d"
_TIME_UNITS = {
    "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
}


def parse_time_range(value: str | None) -> timedelta:
    """Parse ``36h``, ``30d``, ``30 days``, ``2 weeks``. Unknown text is refused, never guessed."""
    raw = (value or DEFAULT_TIME_RANGE).strip().lower()
    m = re.fullmatch(r"(\d{1,6})\s*([a-z]+)", raw)
    if not m or m.group(2) not in _TIME_UNITS or int(m.group(1)) == 0:
        raise ConnectorError(f"Time range not understood: '{raw[:40]}'. Use a number and a unit, for example 36h, 7d or 2w.")
    return timedelta(seconds=int(m.group(1)) * _TIME_UNITS[m.group(2)])


def iso_duration(td: timedelta) -> str:
    """Exact ISO 8601 duration, so a window is never rounded on its way to the platform."""
    seconds = int(td.total_seconds())
    if seconds % 86400 == 0:
        return f"P{seconds // 86400}D"
    if seconds % 3600 == 0:
        return f"PT{seconds // 3600}H"
    return f"PT{max(1, seconds // 60)}M"


def _call(method: str, url: str, who: str, *, hint: str = "", **kw: Any) -> dict[str, Any]:
    """One API call with a short wait on rate limits and an error a person can act on."""
    for attempt in range(4):
        try:
            resp = httpx.request(method, url, **kw)
        except httpx.HTTPError as exc:
            raise ConnectorError(f"{who} request failed: {exc or type(exc).__name__}") from exc
        if resp.status_code != 429:
            break
        if attempt < 3:
            try:
                wait = float(resp.headers.get("retry-after") or 2 ** attempt)
            except ValueError:
                wait = 2.0 ** attempt
            time.sleep(max(0.5, min(wait, 15.0)))
    if resp.status_code == 429:
        raise ConnectorError(f"{who} rate limit reached (429); the query did not run. Try again later. {resp.text[:200]}".strip())
    if 300 <= resp.status_code < 400:
        raise ConnectorError(f"{who} redirected to {resp.headers.get('location') or 'another address'}. Check the base URL, for CrowdStrike the cloud region.")
    if resp.status_code >= 400:
        raise ConnectorError(f"{who} error {resp.status_code}: {resp.text[:400]}{' ' + hint if hint else ''}")
    try:
        data = resp.json()
    except ValueError as exc:
        raise ConnectorError(f"{who} sent a reply that is not JSON. Check the base URL.") from exc
    if not isinstance(data, dict):
        raise ConnectorError(f"{who} sent an unexpected reply.")
    return data


def _window(td: timedelta) -> dict[str, str]:
    now = datetime.now(timezone.utc)
    return {"start": (now - td).strftime("%Y-%m-%dT%H:%M:%SZ"), "end": now.strftime("%Y-%m-%dT%H:%M:%SZ")}


def _int(value: Any) -> int:
    """CrowdStrike sends numbers as text."""
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


def _millis(value: Any) -> int:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 0
    return int((when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp() * 1000)


def _age(last: int, end: datetime | None = None) -> float | None:
    """Seconds between the latest event (in milliseconds) and the end of the search. None: unknown."""
    return (end or datetime.now(timezone.utc)).timestamp() - last / 1000 if last else None


def _hours(td: timedelta, end: datetime | None = None) -> tuple[int, int]:
    """The whole hours of a search, counted from 1970: the first one and the one after the last."""
    last = (end or datetime.now(timezone.utc)).timestamp()
    return int(-(-(last - td.total_seconds()) // 3600)), int(last // 3600)


def _missed(rows: list[dict[str, Any]]) -> int | None:
    """Events that match only without regard to case. None: unknown, also when the wider search found less than the original."""
    if any("VolkLoose" not in r for r in rows):
        return None
    more = sum(_int(r.get("VolkLoose")) - _int(r.get("VolkStrict")) for r in rows)
    return more if more >= 0 else None


def _columns(rows: list[dict[str, Any]]) -> list[str]:
    cols: list[str] = []
    for r in rows:
        if isinstance(r, dict):
            for k in r.keys():
                if k not in cols:
                    cols.append(k)
    return cols


class BaseConnector:
    kind = "base"
    query_language = ""
    shape_language = ""  # the grammar in query_shape.py; empty when log sources cannot be checked
    no_checks = "Volk cannot check the log sources of this kind of connector."

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.config = cfg.get("config") or {}
        self.secret = cfg.get("secret") or {}
        self.name = cfg.get("name") or cfg.get("kind")

    def test(self) -> dict[str, Any]:
        raise NotImplementedError

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        raise NotImplementedError

    def source_facts(self, shape: Shape, *, time_range: str, hosts: list[str], probes: list[str]) -> list[dict[str, Any]]:
        """Facts for ``source_checks.evaluate`` about the sources a query reads. Only reads."""
        raise ConnectorError("This connector cannot check its log sources.")

    def _probe(self, query: str, time_range: str, probes: list[str]) -> list[dict[str, Any]]:
        """Run one check query. Queries on the same source share the answer."""
        cache = self.__dict__.setdefault("_probe_cache", {})
        if query not in probes:
            probes.append(query)
        if (query, time_range) not in cache:
            res = self.run_query(query, time_range=time_range, limit=5000, metadata={"source_check": True})
            if not res.complete or res.truncated:
                raise ConnectorError("The check query did not return a complete answer. " + " ".join(res.limitations))
            cache[(query, time_range)] = res.rows
        return cache[(query, time_range)]

    def _check_read_only(self) -> None:
        if not self.cfg.get("read_only", True):
            raise ConnectorError("Connector is not marked read-only; refusing to use it.")


class CrowdStrikeNGSIEMConnector(BaseConnector):
    kind = "crowdstrike_ngsiem"
    query_language = "crowdstrike_cql"
    shape_language = "cql"

    def _base(self) -> str:
        return (self.config.get("base_url") or "https://api.crowdstrike.com").rstrip("/")

    def _token(self) -> str:
        cid = self.secret.get("client_id")
        secret = self.secret.get("client_secret")
        if not cid or not secret:
            raise ConnectorError("CrowdStrike client_id/client_secret are not configured.")
        data = _call(
            "POST", f"{self._base()}/oauth2/token", "CrowdStrike sign-in", timeout=30,
            data={"client_id": cid, "client_secret": secret}, headers={"content-type": "application/x-www-form-urlencoded"},
            hint="(check the client ID, the secret and the cloud region in the base URL)",
        )
        token = data.get("access_token")
        if not token:
            raise ConnectorError("CrowdStrike OAuth response did not contain an access token.")
        return str(token)

    def test(self) -> dict[str, Any]:
        """Run the smallest useful search: it proves sign-in, permission, repository and data."""
        repo = self.config.get("repository") or "search-all"
        try:
            res = self.run_query("head(1)", time_range="24h", limit=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}
        if res.rows:
            return {"ok": True, "message": f"Connected. A test search in '{repo}' found events from the last 24 hours."}
        return {"ok": False, "message": f"Signed in, but a test search in '{repo}' found no events from the last 24 hours. "
                                        f"Check the repository name and that data is arriving. {' '.join(res.limitations)}".strip()}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        token = self._token()
        base = self._base()
        repo = self.config.get("repository") or "search-all"
        timeout_s = float(self.config.get("timeout_seconds") or 120)
        cap = int(limit or settings.max_query_rows)
        td = parse_time_range(time_range)
        window = _window(td)
        # The API reads text as relative time ("24hours"); an absolute time must be a number
        # of milliseconds.
        end_ms = int(datetime.fromisoformat(window["end"].replace("Z", "+00:00")).timestamp() * 1000)
        start_ms = end_ms - int(td.total_seconds() * 1000)
        headers = {"authorization": f"Bearer {token}", "content-type": "application/json", "accept": "application/json"}
        body = {"queryString": query, "start": start_ms, "end": end_ms, "isLive": False, "timeZone": "UTC"}
        job = _call("POST", f"{base}/humio/api/v1/repositories/{repo}/queryjobs", "CrowdStrike NG-SIEM", json=body, headers=headers, timeout=60,
                    hint="(check the NGSIEM: READ and NGSIEM: WRITE scopes and the repository name)")
        job_id = job.get("id") or job.get("queryId") or job.get("jobId")
        if not job_id:
            raise ConnectorError(f"NG-SIEM did not return a query job id: {str(job)[:300]}")
        deadline = time.time() + timeout_s
        events: list[dict[str, Any]] = []
        meta: dict[str, Any] = {}
        data: dict[str, Any] = {}
        done = False
        try:
            while time.time() < deadline:
                data = _call(
                    "GET", f"{base}/humio/api/v1/repositories/{repo}/queryjobs/{job_id}", "CrowdStrike NG-SIEM",
                    params={"paginationLimit": cap, "paginationOffset": 0}, headers=headers, timeout=60,
                )
                meta = data.get("metaData") or meta
                if data.get("cancelled"):
                    raise ConnectorError("NG-SIEM cancelled the query job.")
                done = bool(data.get("done"))
                batch = data.get("events") or []
                if isinstance(batch, dict):
                    batch = [batch]
                # Each poll returns the whole result set so far, so only the latest one is
                # valid. Adding polls together would keep running counts as if they were rows.
                events = [e for e in batch if isinstance(e, dict)]
                if done:
                    break
                time.sleep(max(1.0, min(float(meta.get("pollAfter") or 2) / 1000.0 if meta.get("pollAfter") and meta.get("pollAfter") > 100 else float(meta.get("pollAfter") or 2), 5.0)))
        finally:
            if not done:
                # Nobody will read this search any more. Left alone it keeps using query quota.
                try:
                    httpx.delete(f"{base}/humio/api/v1/repositories/{repo}/queryjobs/{job_id}", headers=headers, timeout=10)
                except httpx.HTTPError:
                    pass
        rows = events[:cap]
        limitations: list[str] = []
        if not done:
            limitations.append(f"The CrowdStrike search did not finish within {timeout_s:.0f} seconds; only partial results are stored.")
        for w in (data.get("warnings") or meta.get("warnings") or [])[:5]:
            text = (w.get("message") or w.get("text") or json.dumps(w, default=str)) if isinstance(w, dict) else str(w)
            limitations.append(f"CrowdStrike warning: {text[:300]}")
        if done and not rows and meta.get("processedEvents") == 0:
            limitations.append(f"CrowdStrike read no events at all for this search in '{repo}'. The event type, the repository name or the data feed may be wrong.")
        # A time setting inside the query wins over the requested window.
        searched_from, searched_to = meta.get("queryStart"), meta.get("queryEnd")
        slack = 120_000
        if (isinstance(searched_from, int) and searched_from > start_ms + slack) or (isinstance(searched_to, int) and 0 < searched_to < end_ms - slack):
            limitations.append("The query itself sets a time range that is shorter than the requested window.")
        matched = int(meta.get("eventCount") or 0)
        more = str((meta.get("extraData") or {}).get("hasMoreEvents") or "").lower() == "true"
        if meta.get("isAggregate"):
            # eventCount is the number of events counted, not the number of result rows.
            # table(), head(), tail() and sort() list events but stop at 200 rows by default.
            lists = re.search(r"\b(?:table|head|tail|sort|top)\s*\(", query)
            counts = re.search(r"\b(?:groupBy|count|stats|bucket|timeChart|top|sum|avg|min|max|percentile|collect)\s*\(", query, re.IGNORECASE)
            row_count = len(events)
            truncated = row_count > len(rows)
            if lists and not counts:
                row_count = max(row_count, matched)
                truncated = row_count > len(rows)
            elif lists:
                stops = {200, *(int(n) for n in re.findall(r"(?:limit\s*=\s*|(?:head|tail)\(\s*)(\d+)", query))}
                if len(events) in stops:
                    row_count, truncated = len(events) + 1, True  # at least one more is likely
        else:
            row_count = max(len(events), matched)
            truncated = more or row_count > len(rows)
            if truncated and row_count <= len(rows):
                row_count = len(rows) + 1  # at least one more; the platform does not say how many
        return QueryResult(
            rows=rows, columns=_columns(rows) or list((meta.get("fieldOrder") or [])),
            row_count=row_count, truncated=truncated,
            metadata={"job_id": job_id, "repository": repo, "done": done, "query_start": window["start"], "query_end": window["end"], "window": window, "events_matched": matched, "events_read": meta.get("processedEvents")},
            complete=not limitations, limitations=limitations,
        )


    def source_facts(self, shape: Shape, *, time_range: str, hosts: list[str], probes: list[str]) -> list[dict[str, Any]]:
        tag, values = shape.selector, shape.sources
        source = f'in(field="{tag}", values=[{", ".join(json.dumps(v) for v in values)}])'
        filled = [f"count(field=VolkHas{i}, as=f{i})" for i in range(len(shape.needs))]
        # CrowdStrike groups by day, hour or minute; Volk then puts hours and minutes into its own periods.
        pattern = "%Y-%m-%d" if slot_seconds(parse_time_range(time_range)) == DAY else "%Y-%m-%d %H:00" if slot_seconds(parse_time_range(time_range)) >= 3600 else "%Y-%m-%d %H:%M"
        day = " | ".join([f'formatTime("{pattern}", field=@timestamp, as=VolkDay)', *(f'case {{ {need} | VolkHas{i} := "1"; * }}' for i, need in enumerate(shape.needs.values())),
                          *([f'case {{ {shape.written} | VolkS := "1"; * }}', f'case {{ {shape.any_case} | VolkL := "1"; * }}'] if shape.any_case else [])])
        counts = ", ".join(["count(as=Events)", "count(field=ComputerName, as=HostRows)", "max(field=@timestamp, as=VolkLast)", *(["count(field=VolkS, as=VolkStrict)", "count(field=VolkL, as=VolkLoose)"] if shape.any_case else []), *filled])
        rows = self._probe(f"{source} | {day} | groupBy([{tag}, VolkDay], function=[{counts}], limit=max)", time_range, probes)
        td = parse_time_range(time_range)
        slot = slot_seconds(td)
        need = sorted(required_slots(td, datetime.now(timezone.utc), slot))
        seen_rows: list[dict[str, Any]] = []
        known: list[str] = []

        def periods(value: Any) -> list[str]:
            return [slot_key(datetime.fromisoformat(x).replace(tzinfo=timezone.utc), slot) for x in re.findall(r"\d{4}-\d\d-\d\d(?: \d\d:\d\d)?", str(value or ""))]
        hourly = by_hour(td)
        if hosts:
            names = [n for h in hosts for n in ([h] if h.endswith("*") else [h, f"{h}.*"])]
            scope = f'in(field="ComputerName", values=[{", ".join(json.dumps(n) for n in names)}], ignoreCase=true)'
            # The control query: this query without the hunted conditions.
            control = " | ".join([source, scope, *shape.control])
            per_host = ", ".join(["collect([VolkDay], multival=true, limit=1000)", "max(field=@timestamp, as=VolkLast)", *(["collect([VolkHour], multival=true, limit=2000)"] if hourly else []), *filled])
            hour = ' | formatTime("%Y-%m-%d %H:00", field=@timestamp, as=VolkHour)' if hourly else ""
            seen_rows = self._probe(f"{control} | {day}{hour} | groupBy([{tag}, ComputerName], function=[{per_host}], limit=max)", time_range, probes)
            if any(h.endswith("*") for h in hosts):
                known = [str(r.get("ComputerName")) for r in self._probe(f"{scope} | groupBy([ComputerName], limit=max)", time_range, probes) if r.get("ComputerName")]
        facts = []
        for value in values:
            mine = [r for r in rows if str(r.get(tag)) == value]
            seen = {str(r["ComputerName"]): {"days": len(set(need) & set(periods(r.get("VolkDay")))), "last_age": _age(_int(r.get("VolkLast"))),
                                             "hours": [int(datetime.fromisoformat(x).replace(tzinfo=timezone.utc).timestamp()) // 3600 for x in re.findall(r"\d{4}-\d\d-\d\d \d\d:\d\d", str(r.get("VolkHour") or ""))],
                                             "fields": {f: _int(r.get(f"f{i}")) for i, f in enumerate(shape.needs)}}
                    for r in seen_rows if str(r.get(tag)) == value and r.get("ComputerName")}
            daily: dict[str, int] = {}
            for r in mine:
                for key in periods(r.get("VolkDay")):
                    daily[key] = daily.get(key, 0) + _int(r.get("Events"))
            facts.append({
                "source": value, "missed_case": _missed(mine), "daily": daily, "expected": need, "unit": slot_unit(slot), "last_age": _age(max((_int(r.get("VolkLast")) for r in mine), default=0)),
                "fields": {f: sum(_int(r.get(f"f{i}")) for r in mine) for i, f in enumerate(shape.needs)},
                "records_hosts": any(_int(r.get("HostRows")) for r in mine), "end": datetime.now(timezone.utc).timestamp(), "hours": _hours(td) if hourly else None, "seen": seen, "known": known,
            })
        return facts


class DefenderConnector(BaseConnector):
    # Microsoft documents that hunting queries return data from the past 30 days.
    MAX_LOOKBACK = timedelta(days=30)
    kind = "defender"
    query_language = "defender_kql"
    shape_language = "kql"

    def _authority(self) -> str:
        return (self.config.get("authority_host") or "https://login.microsoftonline.com").rstrip("/")

    def _graph(self) -> str:
        return (self.config.get("graph_base_url") or "https://graph.microsoft.com/v1.0").rstrip("/")

    def _token(self) -> str:
        tenant = self.secret.get("tenant_id")
        cid = self.secret.get("client_id")
        secret = self.secret.get("client_secret")
        if not tenant or not cid or not secret:
            raise ConnectorError("Defender tenant_id/client_id/client_secret are not configured.")
        data = _call(
            "POST", f"{self._authority()}/{tenant}/oauth2/v2.0/token", "Microsoft sign-in", timeout=30,
            data={
                "client_id": cid, "client_secret": secret, "grant_type": "client_credentials",
                "scope": "https://graph.microsoft.com/.default",
            },
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        token = data.get("access_token")
        if not token:
            raise ConnectorError("Microsoft identity response did not contain an access token.")
        return str(token)

    def test(self) -> dict[str, Any]:
        """Read one row from the main tables: proves sign-in and permission, and shows which data exists."""
        found: list[str] = []
        empty: list[str] = []
        missing: list[str] = []
        for table in ("DeviceProcessEvents", "IdentityLogonEvents", "EmailEvents", "CloudAppEvents"):
            try:
                res = self.run_query(f"{table} | take 1", time_range="24h", limit=1)
                (found if res.rows else empty).append(table)
            except Exception as exc:  # noqa: BLE001
                # 400 means that this tenant has no such table; anything else concerns every table.
                if "error 400" not in str(exc):
                    return {"ok": False, "message": str(exc)}
                missing.append(table)
        parts = [f"Data in the last 24 hours: {', '.join(found) or 'none'}."]
        if empty:
            parts.append(f"No data in the last 24 hours: {', '.join(empty)}.")
        if missing:
            parts.append(f"Not available in this tenant: {', '.join(missing)}.")
        return {"ok": bool(found), "message": ("Connected. " if found else "Signed in, but no data was found. ") + " ".join(parts)}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        token = self._token()
        td = parse_time_range(time_range)
        timespan = iso_duration(td)
        cap = int(limit or settings.max_query_rows)
        body = {"Query": query, "Timespan": timespan}
        headers = {"authorization": f"Bearer {token}", "content-type": "application/json", "accept": "application/json"}
        data = _call("POST", f"{self._graph()}/security/runHuntingQuery", "Defender", json=body, headers=headers, timeout=200,
                     hint="(the app needs the ThreatHunting.Read.All application permission with admin consent; a 400 usually means an error in the KQL)")
        rows = data.get("results", data.get("Results"))
        if not isinstance(rows, list):
            raise ConnectorError("Defender replied without a result list, so this query cannot be counted as run.")
        total = len(rows)
        # A source check names dates only to count events per day; it does not narrow the window.
        limitations = self._limitations("" if (metadata or {}).get("source_check") else query, td)
        rows = [r for r in rows[:cap] if isinstance(r, dict)]
        schema = data.get("schema") or data.get("Schema") or []
        cols = [c.get("name") for c in schema if isinstance(c, dict) and c.get("name")] or _columns(rows)
        return QueryResult(
            rows=rows, columns=cols, row_count=max(total, len(rows)), truncated=total > cap,
            metadata={"timespan": timespan, "api": "graph.security.runHuntingQuery", "window": _window(td)},
            complete=not limitations, limitations=limitations,
        )

    def source_facts(self, shape: Shape, *, time_range: str, hosts: list[str], probes: list[str]) -> list[dict[str, Any]]:
        td = parse_time_range(time_range)
        # Whole hours keep the text the same within a run, so that queries on one table share the answer.
        slot = slot_seconds(td)
        step = min(slot, 3600)
        end = datetime.fromtimestamp(int(datetime.now(timezone.utc).timestamp()) // step * step, timezone.utc)
        start = f"datetime({(end - td).strftime('%Y-%m-%dT%H:%M:%SZ')})"
        days, size = int(td.total_seconds() // slot), "1d" if slot == DAY else f"{slot}s"
        length = f"{days}d" if slot == DAY else f"{days * slot}s"
        prepare = (f"where Timestamp >= {start} and Timestamp < {start} + {length} | extend VolkDay = toint((Timestamp - {start}) / {size}), "
                   'VolkHost = tolower(tostring(column_ifexists("DeviceName", "")))')
        filled = [f"f{i} = countif({need})" for i, need in enumerate(shape.needs.values())]
        scope = f"where VolkHost matches regex @'{'|'.join(host_regex(h) for h in hosts)}'"
        known: list[str] = []
        if any(h.endswith("*") for h in hosts):
            # DeviceInfo lists every onboarded device that reported in the window.
            known = [str(r.get("VolkHost")) for r in self._probe(f"DeviceInfo | {prepare} | {scope} | summarize Events = count() by VolkHost", time_range, probes)]
        facts = []
        for table in shape.sources:
            rows = self._probe(f"{table} | {prepare} | summarize " + ", ".join(["Events = count()", "HostRows = countif(isnotempty(VolkHost))", "VolkLast = max(Timestamp)", *([f"VolkStrict = countif({shape.written})", f"VolkLoose = countif({shape.any_case})"] if shape.any_case else []), *filled]) + " by VolkDay", time_range, probes)
            seen: dict[str, Any] = {}
            if hosts:
                # The control query: this query without the hunted conditions.
                control = "".join(f" | where {c}" for c in shape.control)
                for r in self._probe(f"{table} | {prepare} | {scope}{control} | summarize " + ", ".join(["VolkDays = make_set(VolkDay)", "VolkLast = max(Timestamp)", *(["VolkHours = make_set(tolong((Timestamp - datetime(1970-01-01)) / 1h))"] if by_hour(td) else []), *filled]) + " by VolkHost", time_range, probes):
                    found = r.get("VolkDays")
                    found = json.loads(found) if isinstance(found, str) else found
                    hours = r.get("VolkHours")
                    hours = json.loads(hours) if isinstance(hours, str) else hours
                    seen[str(r.get("VolkHost"))] = {"hours": [_int(x) for x in hours or []], "days": len({_int(d) for d in found or []}), "last_age": _age(_millis(r.get("VolkLast")), end), "fields": {f: _int(r.get(f"f{i}")) for i, f in enumerate(shape.needs)}}
            facts.append({
                "source": table, "missed_case": _missed(rows), "daily": {str(_int(r.get("VolkDay"))): _int(r.get("Events")) for r in rows}, "expected": [str(d) for d in range(days)], "unit": slot_unit(slot), "last_age": _age(max((_millis(r.get("VolkLast")) for r in rows), default=0), end),
                "fields": {f: sum(_int(r.get(f"f{i}")) for r in rows) for i, f in enumerate(shape.needs)},
                "records_hosts": any(_int(r.get("HostRows")) for r in rows), "end": end.timestamp(), "hours": _hours(td, end) if by_hour(td) else None, "seen": seen, "known": known,
            })
        return facts

    def _limitations(self, query: str, td: timedelta) -> list[str]:
        out: list[str] = []
        if td > self.MAX_LOOKBACK:
            out.append(f"Defender hunting data goes back 30 days; the older part of the requested {td.days} days may not have been searched.")
        # Defender applies the shorter of the API window and a time filter in the query.
        units = {"d": 86400, "h": 3600, "m": 60, "s": 1}
        for m in re.finditer(r"\bago\(\s*(\d+)\s*([dhms])\s*\)", query, re.IGNORECASE):
            if int(m.group(1)) * units[m.group(2).lower()] < td.total_seconds():
                out.append(f"The query itself contains the time filter {m.group(0)}, which is shorter than the requested window.")
                break
        else:
            # Other ways to set a time cannot be compared safely, so say that instead of guessing.
            bare = re.sub(r"\bago\(\s*\d+\s*[dhms]\s*\)", "", re.sub(r"//[^\n]*", "", query))
            if m := re.search(r"\b(?:ago|datetime|todatetime|now|startof(?:day|week|month|year)|endof(?:day|week|month|year)|make_datetime)\s*\(", bare, re.IGNORECASE):
                out.append(f"The query sets its own time with {m.group(0)}...), so Volk cannot confirm that the whole requested window was searched.")
        return out


class ElasticConnector(BaseConnector):
    kind = "elastic"
    query_language = "elastic_query_string"
    shape_language = "lucene"

    def _headers(self) -> dict[str, str]:
        headers = {"accept": "application/json", "content-type": "application/json"}
        api_key = self.secret.get("api_key")
        if api_key:
            headers["authorization"] = f"ApiKey {api_key}"
        elif self.secret.get("username") and self.secret.get("password"):
            import base64
            raw = f"{self.secret['username']}:{self.secret['password']}".encode()
            headers["authorization"] = "Basic " + base64.b64encode(raw).decode()
        return headers

    def _verify(self) -> bool:
        v = self.config.get("verify_tls", True)
        return str(v).lower() not in ("false", "0", "no")

    def test(self) -> dict[str, Any]:
        """Search the configured index; restricted API keys often cannot read the cluster address itself."""
        index = self.config.get("index") or "logs-*"
        try:
            res = self.run_query("*", time_range="24h", limit=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}
        if res.row_count:
            note = f" {' '.join(res.limitations)}" if res.limitations else ""
            return {"ok": True, "message": f"Connected. '{index}' holds {res.row_count:,} events from the last 24 hours.{note}"}
        return {"ok": False, "message": f"Connected, but '{index}' holds no events from the last 24 hours. "
                                        "Check the index pattern, the timestamp field and that data is arriving."}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        base = (self.config.get("base_url") or "http://127.0.0.1:9200").rstrip("/")
        index = self.config.get("index") or "logs-*"
        ts_field = self.config.get("timestamp_field") or "@timestamp"
        cap = int(limit or settings.max_query_rows)
        td = parse_time_range(time_range)
        window = _window(td)
        since = window["start"]
        body = {
            "size": cap,
            "track_total_hits": True,
            "sort": [{ts_field: "desc"}],
            "query": {
                "bool": {
                    "must": [{"query_string": {"query": query}}],
                    "filter": [{"range": {ts_field: {"gte": since, "lte": window["end"]}}}],
                }
            },
        }
        data = _call("POST", f"{base}/{index}/_search", "Elasticsearch", json=body, headers=self._headers(), verify=self._verify(), timeout=60)
        if not isinstance(data.get("hits"), dict):
            raise ConnectorError("Elasticsearch replied without a hits section, so this query cannot be counted as run.")
        limitations = self._limitations(data, index)
        if not (metadata or {}).get("source_check") and re.search(rf"(?<![\w.]){re.escape(ts_field)}\s*:", query):
            limitations.append(f"The query itself filters on {ts_field}, so Volk cannot confirm that the whole requested window was searched.")
        hits = data["hits"]
        total = hits.get("total", {})
        total_n = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
        rows = []
        for h in hits.get("hits", []):
            src = h.get("_source") if isinstance(h, dict) else None
            if isinstance(src, dict):
                row = {"_id": h.get("_id"), "_index": h.get("_index")}
                row.update(src)
                rows.append(row)
        return QueryResult(
            rows=rows, columns=_columns(rows), row_count=total_n, truncated=total_n > len(rows),
            metadata={"index": index, "since": since, "window": window, "shards": data.get("_shards"), "timed_out": data.get("timed_out")},
            complete=not limitations, limitations=limitations,
        )

    def source_facts(self, shape: Shape, *, time_range: str, hosts: list[str], probes: list[str]) -> list[dict[str, Any]]:
        td = parse_time_range(time_range)
        slot = slot_seconds(td)
        need = sorted(required_slots(td, datetime.now(timezone.utc), slot))
        known: list[str] = []
        if any(h.endswith("*") for h in hosts):
            known = list(self._counts("*", time_range, {}, hosts, probes)["hosts"])
        facts = []
        for value in shape.sources:
            source = f'{shape.selector}:"{value}"'
            # Elasticsearch does not index values above a certain length, and lists such fields in _ignored.
            whole = self._counts(source, time_range, {**shape.needs, **{f"too long: {n}": f"_ignored:{n}" for n in shape.fields}}, [], probes)
            missed = None
            if shape.any_case:
                # On its own: long patterns can be refused, and that must not take the other checks down.
                probes.append(f"{source} (events that match {shape.written}, and the same without regard to case: {shape.any_case})")
                try:
                    both = self._counts(source, time_range, {"VolkStrict": shape.written, "VolkLoose": shape.any_case}, [], probes)["fields"]
                    missed = _missed([both])
                except ConnectorError:
                    pass
            # The control query: this query without the hunted conditions.
            control = " AND ".join([source, *shape.control])
            seen = self._counts(control, time_range, shape.needs, hosts, probes)["hosts"] if hosts else {}
            facts.append({
                "source": value, "missed_case": missed, "daily": whole["daily"], "expected": need, "unit": slot_unit(slot), "last_age": _age(whole["last"]), "fields": {n: whole["fields"][n] for n in shape.needs},
                "ignored": [n for n in shape.fields if whole["fields"][f"too long: {n}"]], "records_hosts": bool(whole["named"]), "end": datetime.now(timezone.utc).timestamp(), "hours": _hours(td) if by_hour(td) else None,
                "seen": {h: {"days": len(set(need) & set(x["daily"])), "last_age": _age(x["last"]), "hours": x["hours"], "fields": x["fields"]} for h, x in seen.items()}, "known": known,
            })
        return facts

    def _counts(self, source: str, time_range: str, fields: dict[str, str], hosts: list[str], probes: list[str]) -> dict[str, Any]:
        """Events per day and field, in total or for each host in scope."""
        self._check_read_only()
        base = (self.config.get("base_url") or "http://127.0.0.1:9200").rstrip("/")
        index = self.config.get("index") or "logs-*"
        ts_field = self.config.get("timestamp_field") or "@timestamp"
        window, slot = _window(parse_time_range(time_range)), slot_seconds(parse_time_range(time_range))
        counts: dict[str, Any] = {"days": {"date_histogram": {"field": ts_field, "fixed_interval": "1d" if slot == DAY else f"{slot}s", "min_doc_count": 1}}, "last": {"max": {"field": ts_field}}, "named": {"filter": {"exists": {"field": "host.name"}}}}
        counts |= {f"f{i}": {"filter": {"query_string": {"query": need, "lenient": True}}} for i, need in enumerate(fields.values())}
        limits: list[dict[str, Any]] = [{"range": {ts_field: {"gte": window["start"], "lte": window["end"]}}}]
        aggs = counts
        if hosts:
            names = [n for h in hosts for n in ([h] if h.endswith("*") else [h, f"{h}.*"])]
            limits.append({"bool": {"should": [{"wildcard": {"host.name": {"value": n, "case_insensitive": True}}} for n in names], "minimum_should_match": 1}})
            hourly = {"hours": {"date_histogram": {"field": ts_field, "fixed_interval": "1h", "min_doc_count": 1}}} if by_hour(parse_time_range(time_range)) else {}
            aggs = {"hosts": {"terms": {"field": "host.name", "size": 5000}, "aggs": {**counts, **hourly}}}
        body = {"size": 0, "track_total_hits": True, "aggs": aggs, "query": {"bool": {"must": [{"query_string": {"query": source}}], "filter": limits}}}
        note = f"{source} (counts per day and field{', for each host in scope' if hosts else ''})"
        if note not in probes:
            probes.append(note)
        cache = self.__dict__.setdefault("_probe_cache", {})
        key = (source, time_range, tuple(fields.values()), tuple(hosts))
        if key not in cache:
            data = _call("POST", f"{base}/{index}/_search", "Elasticsearch", json=body, headers=self._headers(), verify=self._verify(), timeout=60)
            if missing := self._limitations(data, index):
                raise ConnectorError(" ".join(missing))
            found = data["aggregations"]

            def read(part: dict[str, Any]) -> dict[str, Any]:
                return {"daily": {slot_key(datetime.fromtimestamp(b["key"] / 1000, timezone.utc), slot): int(b["doc_count"]) for b in part["days"]["buckets"] if b.get("doc_count")},
                        "last": _int((part.get("last") or {}).get("value")), "hours": [int(b["key"]) // 3_600_000 for b in (part.get("hours") or {}).get("buckets") or [] if b.get("doc_count")], "named": int(part["named"]["doc_count"]), "fields": {f: int(part[f"f{i}"]["doc_count"]) for i, f in enumerate(fields)}}

            if hosts:
                if found["hosts"].get("sum_other_doc_count"):
                    raise ConnectorError("More hosts match the scope than Volk can check at once.")
                cache[key] = {"hosts": {str(b["key"]): read(b) for b in found["hosts"]["buckets"]}}
            else:
                cache[key] = read(found)
        return cache[key]

    @staticmethod
    def _limitations(data: dict[str, Any], index: str) -> list[str]:
        """Elasticsearch answers 200 with partial results by default; find out what is missing."""
        out: list[str] = []
        if data.get("timed_out"):
            out.append("The Elasticsearch search timed out; results are partial.")
        shards = data.get("_shards")
        if not isinstance(shards, dict) or "total" not in shards:
            out.append("Elasticsearch did not report shard status, so complete coverage is not confirmed.")
        else:
            total = int(shards.get("total") or 0)
            failed = int(shards.get("failed") or 0)
            if total == 0:
                raise ConnectorError(f"No Elasticsearch index matches '{index}'; nothing was searched.")
            # Unassigned shards count as neither successful nor failed.
            missing = max(failed, total - int(shards.get("successful") or 0))
            if missing > 0:
                out.append(f"{missing} of {total} Elasticsearch shards did not answer; their data was not searched.")
        clusters = data.get("_clusters")
        if isinstance(clusters, dict):
            bad = sum(int(clusters.get(k) or 0) for k in ("skipped", "partial", "failed", "running"))
            if bad:
                out.append(f"{bad} remote Elasticsearch cluster(s) were not fully searched.")
        return out


class SplunkConnector(BaseConnector):
    kind = "splunk"
    query_language = "splunk_spl"
    shape_language = ""
    no_checks = "Volk cannot verify the log source of a Splunk search."

    def _base(self) -> str:
        return (self.config.get("base_url") or "https://localhost:8089").strip().rstrip("/")

    def _verify(self) -> bool:
        return as_bool(self.config.get("verify_tls"), default=True)

    def _headers(self) -> dict[str, str]:
        headers = {"accept": "application/json"}
        token = str(self.secret.get("api_key") or "").strip()
        if token:
            headers["authorization"] = f"Bearer {token}"
            return headers
        username, password = str(self.secret.get("username") or ""), str(self.secret.get("password") or "")
        if username and password:
            import base64
            raw = f"{username}:{password}".encode()
            headers["authorization"] = "Basic " + base64.b64encode(raw).decode()
            return headers
        raise ConnectorError("Splunk bearer token or username/password are not configured.")

    @staticmethod
    def _parse_export(text: str) -> tuple[list[dict[str, Any]], list[str], list[str], list[str]]:
        """Parse Splunk's JSON export stream (a single object, a JSON array or JSON lines)."""
        rows: list[dict[str, Any]] = []
        columns: list[str] = []
        errors: list[str] = []
        warnings: list[str] = []

        final_result = False

        def warn_once(reason: str) -> None:
            if reason not in warnings:
                warnings.append(reason)

        def add(obj: Any) -> None:
            nonlocal final_result
            if not isinstance(obj, dict):
                warn_once("Splunk returned an unrecognized export record.")
                return
            fields = obj.get("fields")
            if isinstance(fields, list):
                names = [f.get("name") if isinstance(f, dict) else str(f) for f in fields]
                for name in names:
                    if isinstance(name, str) and name and name not in columns:
                        columns.append(name)
            for message in obj.get("messages") or []:
                if not isinstance(message, dict):
                    continue
                text = str(message.get("text") or message.get("message") or "").strip()[:300]
                if not text:
                    continue
                kind = str(message.get("type") or "").upper()
                if kind in ("ERROR", "FATAL"):
                    if text not in errors:
                        errors.append(text)
                elif f"Splunk {kind or 'message'}: {text}" not in warnings:
                    warnings.append(f"Splunk {kind or 'message'}: {text}")
            if str(obj.get("preview", False)).strip().lower() not in ("false", "0"):
                warn_once("Splunk returned preview data. Only final rows are shown.")
                return
            if isinstance(obj.get("results"), list):
                final_result = True
                for row in obj["results"]:
                    if isinstance(row, dict):
                        rows.append(row)
                    else:
                        warn_once("Splunk returned a malformed row.")
            elif isinstance(obj.get("result"), dict):
                final_result = True
                rows.append(obj["result"])
            elif "result" in obj or "results" in obj or not isinstance(fields, list):
                warn_once("Splunk returned an unrecognized export record.")

        stripped = text.strip()
        if not stripped:
            return rows, columns, errors, ["Splunk returned no final result envelope."]
        try:
            parsed = json.loads(stripped)
        except ValueError:
            for line in stripped.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    add(json.loads(line))
                except ValueError as exc:
                    raise ConnectorError("Splunk returned a non-JSON search response. Check the search mode and base URL.") from exc
        else:
            if isinstance(parsed, list):
                for item in parsed:
                    add(item)
            else:
                add(parsed)
        if not final_result:
            warn_once("Splunk returned no final result envelope.")
        return rows, columns, errors, warnings

    def test(self) -> dict[str, Any]:
        test_query = str(self.config.get("test_query") or "search index=* | head 1").strip()
        try:
            res = self.run_query(test_query, time_range="24h", limit=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}
        if res.rows:
            return {"ok": True, "message": f"Connected. The test search returned events from the last 24 hours.{(' ' + ' '.join(res.limitations)) if res.limitations else ''}"}
        return {"ok": True, "message": f"Connected. The test search ran but returned no rows from the last 24 hours; check the test query, indexes and data flow.{(' ' + ' '.join(res.limitations)) if res.limitations else ''}"}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        headers = self._headers()
        td = parse_time_range(time_range)
        window = _window(td)
        cap = max(1, int(limit or settings.max_query_rows))
        start = int(datetime.fromisoformat(window["start"].replace("Z", "+00:00")).timestamp())
        end = int(datetime.fromisoformat(window["end"].replace("Z", "+00:00")).timestamp())
        q = str(query or "").strip()
        if not q:
            raise ConnectorError("The Splunk search query is empty.")
        if not re.match(r"(?i)^(?:search\b|\|)", q):
            q = "search " + q
        try:
            timeout = max(1.0, min(float(self.config.get("timeout_seconds") or 120), 300.0))
        except (TypeError, ValueError) as exc:
            raise ConnectorError("Splunk timeout must be a number of seconds.") from exc
        url = f"{self._base()}/services/search/jobs/export"
        form = {"search": q, "earliest_time": str(start), "latest_time": str(end),
                "output_mode": "json", "preview": "false", "count": str(cap)}
        resp: httpx.Response | None = None
        for attempt in range(4):
            try:
                resp = httpx.post(url, data=form, headers=headers, timeout=timeout, verify=self._verify())
            except httpx.HTTPError as exc:
                raise ConnectorError(f"Splunk request failed ({type(exc).__name__}). Check the management URL and network.") from exc
            if resp.status_code != 429 or attempt == 3:
                break
            try:
                wait = float(resp.headers.get("retry-after") or 2 ** attempt)
            except ValueError:
                wait = 2.0 ** attempt
            time.sleep(max(0.5, min(wait, 15.0)))
        assert resp is not None
        if resp.status_code == 429:
            raise ConnectorError("Splunk rate limit reached (429); the query did not run. Try again later.")
        if resp.status_code in (401, 403):
            raise ConnectorError(f"Splunk rejected the credentials ({resp.status_code}). Check the bearer token or username/password and search permissions.")
        if 300 <= resp.status_code < 400:
            raise ConnectorError("Splunk redirected to another address. Check the base URL.")
        if resp.status_code >= 400:
            raise ConnectorError(f"Splunk error {resp.status_code}: {resp.text[:400]}")
        raw_rows, reported_columns, errors, limitations = self._parse_export(resp.text)
        if errors:
            raise ConnectorError(f"Splunk error: {'; '.join(errors)[:400]}")
        if re.search(r"\b(?:earliest|latest)\s*=", q, re.IGNORECASE):
            limitations.append("The query itself contains earliest/latest time settings, so Volk cannot confirm that the whole requested window was searched.")
        rows = raw_rows[:cap]
        total = len(raw_rows)
        truncated = total > len(rows)
        if total >= cap:
            truncated = True
            if f"Splunk returned the configured row limit ({cap}); results may be truncated." not in limitations:
                limitations.append(f"Splunk returned the configured row limit ({cap}); results may be truncated.")
        return QueryResult(
            rows=rows, columns=reported_columns or _columns(rows), row_count=max(total, len(rows)),
            truncated=truncated, metadata={"api": "splunk.search_jobs.export", "window": window, "since": window["start"], "row_limit": cap},
            complete=not limitations, limitations=limitations,
        )


class SentinelConnector(BaseConnector):
    kind = "sentinel"
    query_language = "sentinel_kql"
    shape_language = ""
    no_checks = "Volk cannot verify the log sources of a Sentinel / Log Analytics query."

    def _authority(self) -> str:
        return (self.config.get("authority_host") or "https://login.microsoftonline.com").rstrip("/")

    def _api(self) -> str:
        return (self.config.get("api_base_url") or "https://api.loganalytics.io/v1").rstrip("/")

    def _workspace(self) -> str:
        workspace = str(self.config.get("workspace_id") or "").strip()
        if not workspace:
            raise ConnectorError("Sentinel workspace_id is not configured.")
        return workspace

    def _token(self) -> str:
        tenant = self.secret.get("tenant_id")
        cid = self.secret.get("client_id")
        secret = self.secret.get("client_secret")
        if not tenant or not cid or not secret:
            raise ConnectorError("Sentinel tenant_id/client_id/client_secret are not configured.")
        data = _call(
            "POST", f"{self._authority()}/{tenant}/oauth2/v2.0/token", "Microsoft sign-in", timeout=30,
            data={"client_id": cid, "client_secret": secret, "grant_type": "client_credentials", "scope": "https://api.loganalytics.io/.default"},
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        token = data.get("access_token")
        if not token:
            raise ConnectorError("Microsoft identity response did not contain an access token.")
        return str(token)

    @staticmethod
    def _time_limitations(query: str) -> list[str]:
        out: list[str] = []
        bare = re.sub(r"//[^\n]*", "", query)
        if re.search(r"\b(?:ago|datetime|todatetime|now|startof(?:day|week|month|year)|endof(?:day|week|month|year)|make_datetime)\s*\(", bare, re.IGNORECASE):
            out.append("The query sets its own time filter, so Volk cannot confirm that the whole requested window was searched.")
        return out

    def test(self) -> dict[str, Any]:
        test_query = str(self.config.get("test_query") or "Heartbeat | take 1").strip()
        try:
            res = self.run_query(test_query, time_range="24h", limit=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}
        if res.rows:
            return {"ok": True, "message": f"Connected. The test query returned rows from the last 24 hours.{(' ' + ' '.join(res.limitations)) if res.limitations else ''}"}
        return {"ok": True, "message": f"Connected. The test query ran but returned no rows from the last 24 hours; check the workspace ID, test query and data flow.{(' ' + ' '.join(res.limitations)) if res.limitations else ''}"}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        token = self._token()
        workspace = self._workspace()
        td = parse_time_range(time_range)
        timespan = iso_duration(td)
        cap = max(1, int(limit or settings.max_query_rows))
        try:
            timeout = max(1.0, min(float(self.config.get("timeout_seconds") or 120), 300.0))
        except (TypeError, ValueError) as exc:
            raise ConnectorError("Sentinel timeout must be a number of seconds.") from exc
        headers = {"authorization": f"Bearer {token}", "content-type": "application/json", "accept": "application/json"}
        data = _call(
            "POST", f"{self._api()}/workspaces/{quote(workspace, safe='')}/query", "Sentinel", json={"query": query, "timespan": timespan},
            headers=headers, timeout=timeout, hint="(check the workspace ID, Log Analytics Query API permission and KQL syntax)",
        )
        tables = data.get("tables")
        if not isinstance(tables, list) or not tables:
            raise ConnectorError("Sentinel replied without a result table, so this query cannot be counted as run.")
        table = next((t for t in tables if isinstance(t, dict) and t.get("name") == "PrimaryResult"), tables[0])
        if not isinstance(table, dict):
            raise ConnectorError("Sentinel returned an unexpected table shape.")
        columns_raw = table.get("columns") if isinstance(table.get("columns"), list) else []
        columns = [str(c.get("name")) for c in columns_raw if isinstance(c, dict) and c.get("name")]
        raw_rows: list[dict[str, Any]] = []
        limitations = [] if (metadata or {}).get("source_check") else self._time_limitations(query)
        if data.get("error") is not None:
            # Log Analytics can return usable rows and a PartialError in HTTP 200.
            limitations.append("Sentinel reported an error alongside the results. Coverage is incomplete.")
        returned_rows = table.get("rows")
        if not isinstance(returned_rows, list):
            raise ConnectorError("Sentinel replied without a valid rows array.")
        malformed = False
        for item in returned_rows:
            if isinstance(item, dict):
                raw_rows.append(item)
            elif isinstance(item, list):
                if len(item) != len(columns) or len(set(columns)) != len(columns) or len(columns_raw) != len(columns):
                    malformed = True
                raw_rows.append({columns[i] if i < len(columns) else str(i): value for i, value in enumerate(item)})
            else:
                malformed = True
        if malformed:
            limitations.append("Some Sentinel rows did not match the result schema.")
        rows = raw_rows[:cap]
        truncated = len(raw_rows) > len(rows)
        if len(raw_rows) >= cap:
            truncated = True
            limitations.append(f"Sentinel returned the configured row limit ({cap}); results may be truncated.")
        return QueryResult(
            rows=rows, columns=columns or _columns(rows), row_count=max(len(raw_rows), len(rows)), truncated=truncated,
            metadata={"api": "loganalytics.query", "timespan": timespan, "window": _window(td), "workspace_id": workspace},
            complete=not limitations, limitations=limitations,
        )


class QRadarConnector(BaseConnector):
    kind = "qradar"
    query_language = "qradar_aql"
    shape_language = ""
    no_checks = "Volk cannot verify the log source of a QRadar AQL search."

    def _base(self) -> str:
        return (self.config.get("base_url") or "https://qradar.example.com/api").strip().rstrip("/")

    def _verify(self) -> bool:
        return as_bool(self.config.get("verify_tls"), default=True)

    def _headers(self) -> dict[str, str]:
        token = str(self.secret.get("api_key") or "").strip()
        if token:
            return {"accept": "application/json", "SEC": token}
        username, password = str(self.secret.get("username") or ""), str(self.secret.get("password") or "")
        if username and password:
            import base64
            raw = f"{username}:{password}".encode()
            return {"accept": "application/json", "authorization": "Basic " + base64.b64encode(raw).decode()}
        raise ConnectorError("QRadar SEC token or username/password are not configured.")

    def test(self) -> dict[str, Any]:
        test_query = str(self.config.get("test_query") or "SELECT * FROM events LIMIT 1").strip()
        try:
            res = self.run_query(test_query, time_range="24h", limit=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}
        if res.rows:
            return {"ok": True, "message": f"Connected. The test search returned events from the last 24 hours.{(' ' + ' '.join(res.limitations)) if res.limitations else ''}"}
        return {"ok": True, "message": f"Connected. The test search ran but returned no rows from the last 24 hours; check the test query, permissions and data flow.{(' ' + ' '.join(res.limitations)) if res.limitations else ''}"}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        headers = self._headers()
        base = self._base()
        td = parse_time_range(time_range)
        window = _window(td)
        cap = max(1, int(limit or settings.max_query_rows))
        start = int(datetime.fromisoformat(window["start"].replace("Z", "+00:00")).timestamp() * 1000)
        end = int(datetime.fromisoformat(window["end"].replace("Z", "+00:00")).timestamp() * 1000)
        try:
            timeout = max(1.0, min(float(self.config.get("timeout_seconds") or 120), 300.0))
            poll = max(0.2, min(float(self.config.get("poll_seconds") or 1), 10.0))
        except (TypeError, ValueError) as exc:
            raise ConnectorError("QRadar timeout and poll interval must be numbers of seconds.") from exc
        created = _call(
            "POST", f"{base}/ariel/searches", "QRadar", data={"query_expression": query, "start": start, "stop": end},
            headers=headers, verify=self._verify(), timeout=60,
            hint="(check the SEC token or username/password, AQL syntax and Ariel API permissions)",
        )
        search_id = created.get("search_id") or created.get("searchId")
        if not search_id:
            raise ConnectorError(f"QRadar did not return a search id: {str(created)[:300]}")
        deadline = time.time() + timeout
        status = ""
        while time.time() < deadline:
            info = _call("GET", f"{base}/ariel/searches/{quote(str(search_id), safe='')}", "QRadar",
                         headers=headers, verify=self._verify(), timeout=60)
            status = str(info.get("status") or "").upper()
            if status in ("COMPLETED", "COMPLETE"):
                break
            if status in ("ERROR", "FAILED", "CANCELED", "CANCELLED"):
                raise ConnectorError(f"QRadar search {status.lower()}: {str(info.get('messages') or info.get('message') or '')[:300]}")
            time.sleep(poll)
        if status not in ("COMPLETED", "COMPLETE"):
            raise ConnectorError(f"QRadar search did not finish within {timeout:.0f} seconds (last status: {status or 'unknown'}).")
        results = _call(
            "GET", f"{base}/ariel/searches/{quote(str(search_id), safe='')}/results", "QRadar",
            params={"range": f"0-{cap}"}, headers=headers, verify=self._verify(), timeout=120,
        )
        raw_list: list[Any] | None = None
        for key in ("events", "flows", "offenses", "results"):
            if isinstance(results.get(key), list):
                raw_list = results[key]
                break
        if raw_list is None:
            raise ConnectorError("QRadar results did not contain an event list, so this query cannot be counted as run.")
        raw_rows = [row if isinstance(row, dict) else {"value": row} for row in raw_list]
        rows = raw_rows[:cap]
        limitations: list[str] = []
        if not (metadata or {}).get("source_check") and re.search(r"\b(?:LAST\s+\d+\s+(?:MINUTES?|HOURS?|DAYS?|WEEKS?|MONTHS?)|START\s+'|STOP\s+')", query, re.IGNORECASE):
            limitations.append("The query itself contains a time range, so Volk cannot confirm that the whole requested window was searched.")
        total_raw = results.get("total")
        try:
            total = max(int(total_raw), len(raw_rows)) if total_raw is not None else len(raw_rows)
        except (TypeError, ValueError):
            total = len(raw_rows)
        truncated = len(raw_rows) > len(rows) or total > len(rows)
        if len(raw_rows) >= cap:
            truncated = True
            limitations.append(f"QRadar returned the configured row limit ({cap}); results may be truncated.")
        return QueryResult(
            rows=rows, columns=_columns(rows), row_count=max(total, len(rows)), truncated=truncated,
            metadata={"api": "ariel.searches", "search_id": str(search_id), "window": window, "since": window["start"], "status": status},
            complete=not limitations, limitations=limitations,
        )


class CustomHTTPConnector(BaseConnector):
    kind = "custom_http"
    query_language = "custom_query"
    shape_language = ""
    no_checks = "Volk cannot verify the log source of a custom HTTP connector."

    def __init__(self, cfg: dict[str, Any]) -> None:
        super().__init__(cfg)
        chosen = str(self.config.get("query_language") or "custom_query").strip()[:60]
        self.query_language = chosen or "custom_query"

    def _verify(self) -> bool:
        return as_bool(self.config.get("verify_tls"), default=True)

    def _headers(self, *, json_body: bool = False, params: dict[str, Any] | None = None,
                 body: dict[str, Any] | None = None) -> dict[str, str]:
        headers = {"accept": "application/json"}
        if json_body:
            headers["content-type"] = "application/json"
        api_key = str(self.secret.get("api_key") or "")
        if api_key:
            body_param = str(self.config.get("api_key_body_param") or "").strip()
            if json_body and body is not None and body_param:
                body[body_param[:80]] = api_key
            else:
                param = str(self.config.get("api_key_param") or "").strip()
                if param:
                    if params is not None:
                        params[param[:80]] = api_key
                else:
                    header = str(self.config.get("auth_header") or "Authorization").strip()
                    prefix = str(self.config.get("auth_prefix") if self.config.get("auth_prefix") is not None else "Bearer").strip()
                    if not header or any(c in header for c in "\r\n:"):
                        raise ConnectorError("The configured API key header name is invalid.")
                    value = (prefix + " " + api_key).strip() if prefix else api_key
                    if any(c in value for c in "\r\n"):
                        raise ConnectorError("The connector API key contains invalid header characters.")
                    headers[header[:100]] = value
        elif self.secret.get("username") and self.secret.get("password"):
            import base64
            raw = f"{self.secret['username']}:{self.secret['password']}".encode()
            headers["authorization"] = "Basic " + base64.b64encode(raw).decode()
        raw = self.secret.get("headers_json")
        if not raw:
            raw = self.config.get("headers_json")  # legacy plaintext config; migrated on store startup
        if raw:
            try:
                headers.update(parse_headers(raw))
            except ValueError as exc:
                raise ConnectorError(str(exc)) from exc
        return headers

    def _json_request(self, method: str, url: str, *, headers: dict[str, str], params: dict[str, Any] | None,
                      body: dict[str, Any] | None, timeout: float) -> Any:
        who = self.name or "Custom connector"
        for attempt in range(4):
            try:
                resp = httpx.request(method, url, headers=headers, params=params or None,
                                     json=body if method == "POST" else None, timeout=timeout, verify=self._verify())
            except httpx.HTTPError as exc:
                raise ConnectorError(f"{who} request failed ({type(exc).__name__}). Check the endpoint and network.") from exc
            if resp.status_code != 429 or attempt == 3:
                break
            try:
                wait = float(resp.headers.get("retry-after") or 2 ** attempt)
            except ValueError:
                wait = 2.0 ** attempt
            time.sleep(max(0.5, min(wait, 15.0)))
        if resp.status_code == 429:
            raise ConnectorError(f"{who} rate limit reached (429); the query did not run. Try again later.")
        if 300 <= resp.status_code < 400:
            raise ConnectorError(f"{who} redirected to another address. Check the base URL and search path.")
        if resp.status_code >= 400:
            raise ConnectorError(f"{who} error {resp.status_code}: {resp.text[:400]}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise ConnectorError(f"{who} sent a reply that is not JSON. Check the endpoint.") from exc
        if not isinstance(data, (dict, list)):
            raise ConnectorError(f"{who} sent an unexpected reply.")
        return data

    def test(self) -> dict[str, Any]:
        test_query = str(self.config.get("test_query") or "*").strip() or "*"
        try:
            res = self.run_query(test_query, time_range="24h", limit=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}
        if res.row_count:
            note = f" {' '.join(res.limitations)}" if res.limitations else ""
            return {"ok": True, "message": f"Connected. Test query returned {res.row_count:,} matching row(s) in the last 24 hours.{note}"}
        note = f" {' '.join(res.limitations)}" if res.limitations else ""
        return {"ok": True, "message": f"Connected. The test query returned no rows in the last 24 hours; check the query, field names and data flow.{note}"}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None,
                  metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        base = str(self.config.get("base_url") or "").strip().rstrip("/")
        if not base:
            raise ConnectorError("Base URL is not configured for this custom connector.")
        path = str(self.config.get("search_path") or "/search").strip()
        if path and not path.startswith("/") and not path.startswith("http://") and not path.startswith("https://"):
            path = "/" + path
        url = path if path.startswith(("http://", "https://")) else base + path
        method = str(self.config.get("method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            raise ConnectorError("Custom connector method must be GET or POST.")
        cap = max(1, int(limit or settings.max_query_rows))
        td = parse_time_range(time_range)
        window = _window(td)
        try:
            timeout = max(1.0, min(float(self.config.get("timeout_seconds") or 60), 300.0))
        except (TypeError, ValueError) as exc:
            raise ConnectorError("Query timeout must be a number of seconds.") from exc
        extra = _extra_params(self.config)
        params: dict[str, Any] = dict(extra) if method == "GET" else {}
        body: dict[str, Any] = {} if method == "GET" else dict(extra)
        target = params if method == "GET" else body
        query_param = str(self.config.get("query_param") if self.config.get("query_param") is not None else "query").strip()
        if query_param:
            target[query_param[:80]] = query
        names = {key: str(self.config.get(key) if self.config.get(key) is not None else "").strip()
                 for key in ("time_range_param", "start_param", "end_param", "limit_param")}
        for key, value in (("time_range_param", time_range), ("start_param", window["start"]),
                           ("end_param", window["end"]), ("limit_param", cap)):
            name = names.get(key, "")
            if name:
                target[name[:80]] = value
        limitations: list[str] = []
        # Distinguish the window Volk asked for, what it actually transmitted, and what the
        # endpoint confirmed (custom endpoints cannot confirm a window, so that stays None).
        transmitted_window: dict[str, Any] | None = None
        if names["start_param"] and names["end_param"]:
            transmitted_window = {"mode": "absolute", "start": window["start"], "end": window["end"],
                                  "fields": [names["start_param"], names["end_param"]]}
            if names["time_range_param"]:
                transmitted_window["relative_field"] = names["time_range_param"]
        elif names["time_range_param"]:
            transmitted_window = {"mode": "relative", "time_range": time_range, "field": names["time_range_param"]}
        elif names["start_param"] or names["end_param"]:
            limitations.append("Only one of the start/end time parameters is configured, so the requested window was not transmitted as a complete window; coverage is unknown.")
        else:
            limitations.append("The requested time window was not transmitted to the custom endpoint because no time parameter is configured; coverage is unknown.")
        headers = self._headers(json_body=method == "POST", params=params, body=body if method == "POST" else None)
        data = self._json_request(method, url, headers=headers,
                                  params=params, body=body if method == "POST" else None, timeout=timeout)
        rows_path = str(self.config.get("response_rows_path") if self.config.get("response_rows_path") is not None else "rows").strip()
        raw_rows = dig(data, rows_path) if rows_path else data
        if not isinstance(raw_rows, list):
            raise ConnectorError(f"{self.name or 'Custom connector'} response did not contain a list at '{rows_path or 'root'}', so the query cannot be counted as run.")
        rows = [item if isinstance(item, dict) else {"value": item} for item in raw_rows[:cap]]

        # Totals: when a total path is configured, a missing, non-numeric, negative or
        # contradictory value leaves coverage unknown rather than silently treating it as absent.
        total_path = str(self.config.get("response_total_path") or "").strip()
        total: int | None = None
        total_status = "not_configured"
        if total_path:
            total_raw = dig(data, total_path)
            if total_raw is None or total_raw == "":
                total_status = "missing"
                limitations.append(f"The custom connector response did not include the configured total at '{total_path}'.")
            else:
                try:
                    if isinstance(total_raw, bool):
                        raise ValueError
                    parsed_total = int(float(total_raw))
                except (TypeError, ValueError):
                    parsed_total = -1
                if parsed_total < 0:
                    total_status = "invalid"
                    limitations.append(f"The custom connector returned an unusable total at '{total_path}'.")
                else:
                    total = parsed_total
                    if total < len(raw_rows):
                        total_status = "contradictory"
                        limitations.append(f"The custom connector's total ({total}) is smaller than the {len(raw_rows)} row(s) returned.")
                    else:
                        total_status = "ok"
        row_count = max(total, len(raw_rows)) if total is not None else len(raw_rows)
        truncated = row_count > len(rows) or len(raw_rows) > len(rows)
        if truncated:
            limitations.append(f"The custom connector response was cut to {len(rows)} of {row_count} matching row(s); some results were not returned.")

        # Completion: only a clearly positive completion flag (or an explicit matching,
        # non-truncated total) can confirm that a search finished. Missing, null and
        # unrecognized values are unknown, never "complete".
        complete_path = str(self.config.get("response_complete_path") or "").strip()
        completion_status = "unknown"
        if complete_path:
            flag = dig(data, complete_path)
            if isinstance(flag, bool):
                flag_text = "true" if flag else "false"
            elif isinstance(flag, (int, float)) and flag in (0, 1):
                flag_text = "true" if int(flag) == 1 else "false"
            elif isinstance(flag, str):
                flag_text = flag.strip().lower()
            elif flag is None:
                flag_text = ""
            else:
                flag_text = "__unrecognized__"
            if flag_text in ("true", "1", "yes", "on", "complete", "completed", "done", "ok", "success"):
                completion_status = "complete"
            elif flag_text in ("false", "0", "no", "off", "incomplete", "partial", "pending", "running", "failed", "error"):
                completion_status = "incomplete"
                limitations.append(f"The custom connector response reported an incomplete result (completion field '{complete_path}' was {flag!r}).")
            elif flag_text == "":
                limitations.append(f"The custom connector response did not contain (or had a null) configured completion field '{complete_path}', so Volk cannot confirm that the search was complete.")
            else:
                limitations.append(f"The custom connector returned an unrecognized completion value at '{complete_path}', so Volk cannot confirm that the search was complete.")
        elif total_path and total is not None and total_status == "ok":
            if total == len(raw_rows) and not truncated:
                completion_status = "complete"
            else:
                completion_status = "incomplete"
                limitations.append("The custom connector's total did not show a complete result page; coverage is unknown.")
        else:
            limitations.append("No completion flag or total is configured for this custom connector, so Volk cannot confirm that the search was complete.")
        # An explicitly configured total that is missing, invalid or contradictory overrides
        # any claim of completion from the completion flag.
        if total_path and total_status not in ("ok",):
            completion_status = "unknown"
        if total_status == "contradictory":
            completion_status = "incomplete"
        if truncated and completion_status == "complete":
            completion_status = "incomplete"
        if completion_status == "complete" and transmitted_window is None:
            # Response completion cannot make an unsent time window complete.
            complete = False
        else:
            complete = completion_status == "complete"
        columns_path = str(self.config.get("response_columns_path") if self.config.get("response_columns_path") is not None else "columns").strip()
        columns_raw = dig(data, columns_path) if columns_path else None
        columns = [str(c) for c in columns_raw if isinstance(c, str)] if isinstance(columns_raw, list) else _columns(rows)
        meta: dict[str, Any] = {
            "since": transmitted_window.get("start") if transmitted_window and transmitted_window.get("start") else None,
            "requested_window": window,
            "transmitted_window": transmitted_window,
            "confirmed_window": None,
            "time_window_status": "transmitted_not_confirmed" if transmitted_window else "not_transmitted",
            "completion_status": completion_status,
            "response_total": total if total_status == "ok" else None,
            "total_status": total_status,
            "method": method, "rows_path": rows_path, "custom": True,
        }
        if transmitted_window is not None and transmitted_window.get("mode") == "absolute":
            meta["window"] = {"start": transmitted_window["start"], "end": transmitted_window["end"]}
        if not limitations:
            limitations = []
        return QueryResult(rows=rows, columns=columns, row_count=row_count, truncated=truncated,
                           metadata=meta, complete=complete, limitations=limitations)


CONNECTORS: dict[str, type[BaseConnector]] = {c.kind: c for c in (
    CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector,
    SplunkConnector, SentinelConnector, QRadarConnector, CustomHTTPConnector,
)}


def build_connector(cfg: dict[str, Any]) -> BaseConnector:
    kind = str(cfg.get("kind"))
    if kind not in CONNECTORS:
        raise ConnectorError(f"Unsupported connector kind: {kind}")
    return CONNECTORS[kind](cfg)


def test_connector(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        return build_connector(cfg).test()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": str(exc)}
