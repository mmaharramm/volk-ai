"""SQLite storage for Volk.

Deliberately simple and local: SQLite + JSON documents. Every case is a JSON
document whose invariants are enforced by the service layer, while runs,
evidence, detection proposals and audit records are separate relational rows.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import settings
from .connectors import CONNECTOR_KINDS
from .entities import extract_entities_from_rows
from . import team_secrets
from .hiding import hide
from .json_fields import parse_headers
from .injection import scan_evidence
from .words import key_words
from .assurance import scan_rows, source_key, unaccepted_doubts
from .mcp_client import tool_hash
from .attack import current as current_technique
from .errors import case_closed
from .source_checks import full_user
from .security import SecretBox, hash_value, new_id, parse_ts, private_file, secret_box, utcnow
from .ti_policy import get_ti_policy_from_store

SCHEMA = """
CREATE TABLE IF NOT EXISTS sign_in_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY,
    role TEXT NOT NULL DEFAULT 'analyst',
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    epoch TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    base_url TEXT,
    model TEXT,
    api_key_enc TEXT,
    ca_cert_enc TEXT,
    config_json TEXT NOT NULL DEFAULT '{}',
    is_default INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connectors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    secret_enc TEXT,
    ca_cert_enc TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    read_only INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'unverified',
    last_checked_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ti_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    api_key_enc TEXT,
    username_enc TEXT,
    password_enc TEXT,
    headers_enc TEXT,
    ca_cert_enc TEXT,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'unverified',
    last_checked_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    transport TEXT NOT NULL DEFAULT 'stdio',
    command TEXT,
    args_json TEXT NOT NULL DEFAULT '[]',
    url TEXT,
    env_enc TEXT,
    headers_enc TEXT,
    ca_cert_enc TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'unverified',
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_tools (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    input_schema_json TEXT NOT NULL DEFAULT '{}',
    annotations_json TEXT NOT NULL DEFAULT '{}',
    read_only INTEGER NOT NULL DEFAULT 0,
    allowed INTEGER NOT NULL DEFAULT 0,
    discovered_at TEXT NOT NULL,
    UNIQUE(server_id, name)
);

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('hunt','incident')),
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    phase TEXT NOT NULL,
    severity TEXT,
    priority_score INTEGER,
    outcome TEXT,
    owner TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    data_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    provider_id INTEGER,
    provider_name TEXT,
    model TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    usage_json TEXT NOT NULL DEFAULT '{}',
    error TEXT,
    data_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    run_id TEXT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    source TEXT NOT NULL,
    query_text TEXT,
    query_language TEXT,
    params_json TEXT NOT NULL DEFAULT '{}',
    summary TEXT,
    rows_json TEXT NOT NULL DEFAULT '[]',
    row_count INTEGER NOT NULL DEFAULT 0,
    result_hash TEXT,
    executed_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    has_injection_warnings INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS injection_reviews (
    evidence_id TEXT PRIMARY KEY REFERENCES evidence(id) ON DELETE CASCADE,
    reviewed_by TEXT NOT NULL,
    reviewed_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS detections (
    id TEXT PRIMARY KEY,
    case_id TEXT,
    type TEXT NOT NULL,
    target_platform TEXT,
    title TEXT NOT NULL,
    language TEXT,
    rule_text TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    summary TEXT,
    validation_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    case_id TEXT,
    kind TEXT NOT NULL,
    requested_by TEXT,
    decided_by TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    note TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS intel_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    indicator TEXT NOT NULL,
    result_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    UNIQUE(provider, indicator)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object_type TEXT,
    object_id TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    case_id TEXT,
    run_id TEXT,
    provider_id INTEGER,
    provider_name TEXT,
    model TEXT,
    stage TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    estimated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    value_norm TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(type, value_norm)
);

CREATE TABLE IF NOT EXISTS case_entities (
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    evidence_id TEXT REFERENCES evidence(id) ON DELETE CASCADE,
    context_json TEXT NOT NULL DEFAULT '{}',
    seen_at TEXT NOT NULL,
    PRIMARY KEY (case_id, entity_id, evidence_id)
);

CREATE TABLE IF NOT EXISTS run_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    stage TEXT NOT NULL,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'info',
    evidence_id TEXT,
    error TEXT,
    data_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(run_id, seq)
);

CREATE TABLE IF NOT EXISTS run_cancellations (
    run_id TEXT PRIMARY KEY,
    requested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    run_id TEXT,
    local_id TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    confidence TEXT NOT NULL DEFAULT 'low',
    ai_status TEXT NOT NULL DEFAULT 'inconclusive',
    summary TEXT NOT NULL DEFAULT '',
    technique_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    entities_json TEXT NOT NULL DEFAULT '[]',
    iocs_json TEXT NOT NULL DEFAULT '[]',
    counter_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    confidence_rationale TEXT NOT NULL DEFAULT '',
    alternative_explanations_json TEXT NOT NULL DEFAULT '[]',
    evidence_quotes_json TEXT NOT NULL DEFAULT '[]',
    previous_triage_json TEXT NOT NULL DEFAULT '{}',
    not_reproduced_in TEXT NOT NULL DEFAULT '',
    handed_to TEXT NOT NULL DEFAULT '',
    decided_in TEXT NOT NULL DEFAULT '',
    human_disposition TEXT,
    triage_reason TEXT,
    triaged_by TEXT,
    triaged_at TEXT,
    source TEXT NOT NULL DEFAULT 'model',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS late_results (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    by TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_rechecks (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT,
    time_range TEXT,
    verdict TEXT NOT NULL,
    query_count INTEGER NOT NULL DEFAULT 0,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    results_json TEXT NOT NULL DEFAULT '[]',
    recurrence_json TEXT NOT NULL DEFAULT '{}',
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS llm_records (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    case_id TEXT,
    run_id TEXT,
    stage TEXT NOT NULL DEFAULT '',
    provider_name TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    privacy_mode TEXT NOT NULL DEFAULT 'raw',
    request_enc TEXT,
    response_enc TEXT,
    request_chars INTEGER NOT NULL DEFAULT 0,
    response_chars INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS templates (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'hunt',
    description TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    builtin INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skills (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skill_versions (
    skill_id TEXT NOT NULL REFERENCES skills(id),
    version INTEGER NOT NULL,
    hash TEXT NOT NULL,
    content_json TEXT NOT NULL,
    by TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (skill_id, version)
);

CREATE TABLE IF NOT EXISTS skill_runs (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    skill_id TEXT NOT NULL REFERENCES skills(id),
    version INTEGER NOT NULL,
    PRIMARY KEY (run_id, skill_id)
);

CREATE TABLE IF NOT EXISTS notify_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    url_enc TEXT,
    secret_enc TEXT,
    events_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notify_deliveries (
    id TEXT PRIMARY KEY,
    channel_id INTEGER,
    channel_name TEXT,
    event TEXT NOT NULL,
    case_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    http_status INTEGER,
    error TEXT,
    attempts INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL DEFAULT '{}',
    destination_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    delivered_at TEXT
);

CREATE TABLE IF NOT EXISTS run_pauses (
    run_id TEXT PRIMARY KEY,
    requested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, object_id);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_runs_case ON runs(case_id);
CREATE INDEX IF NOT EXISTS idx_runs_case_started ON runs(case_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_cases_status_phase ON cases(status, phase);
CREATE INDEX IF NOT EXISTS idx_detections_status ON detections(status);
CREATE INDEX IF NOT EXISTS idx_llm_usage_ts ON llm_usage(ts);
CREATE INDEX IF NOT EXISTS idx_llm_usage_case ON llm_usage(case_id);
CREATE INDEX IF NOT EXISTS idx_case_entities_case ON case_entities(case_id);
CREATE INDEX IF NOT EXISTS idx_case_entities_entity ON case_entities(entity_id);
CREATE INDEX IF NOT EXISTS idx_run_events_run ON run_events(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_ai_status ON findings(ai_status);
CREATE INDEX IF NOT EXISTS idx_findings_disposition ON findings(human_disposition);
CREATE INDEX IF NOT EXISTS idx_finding_rechecks_finding ON finding_rechecks(finding_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts DESC);
CREATE INDEX IF NOT EXISTS idx_llm_records_case ON llm_records(case_id);
CREATE INDEX IF NOT EXISTS idx_notify_deliveries_ts ON notify_deliveries(created_at DESC);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
    title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft',
    source_name TEXT NOT NULL DEFAULT '',
    source_kind TEXT NOT NULL DEFAULT 'text',
    source_sha256 TEXT NOT NULL DEFAULT '',
    report_text TEXT NOT NULL DEFAULT '',
    report_sha256 TEXT NOT NULL DEFAULT '',
    time_range TEXT NOT NULL DEFAULT '7d',
    connector_id INTEGER,
    items_json TEXT NOT NULL DEFAULT '[]',
    answers_json TEXT NOT NULL DEFAULT '{}',
    skill_json TEXT NOT NULL DEFAULT '{}',
    skill_hash TEXT NOT NULL DEFAULT '',
    approved_skill_hash TEXT NOT NULL DEFAULT '',
    report_warnings_json TEXT NOT NULL DEFAULT '[]',
    injection_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT,
    last_query_errors_json TEXT NOT NULL DEFAULT '[]',
    saved_skills_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_reports_case ON reports(case_id);
CREATE INDEX IF NOT EXISTS idx_reports_updated ON reports(updated_at DESC);

CREATE TABLE IF NOT EXISTS report_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    case_id TEXT,
    item_key TEXT NOT NULL,
    item_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    reason_code TEXT NOT NULL DEFAULT '',
    reason_text TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL DEFAULT '{}',
    period_json TEXT NOT NULL DEFAULT '{}',
    checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_report_checks_key ON report_checks(item_key, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_report_checks_report ON report_checks(report_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS tell_threads (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','reported')),
    hunt_id TEXT,
    provider_id INTEGER,
    data_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tell_threads_owner ON tell_threads(owner, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tell_threads_hunt ON tell_threads(hunt_id);

CREATE TABLE IF NOT EXISTS tell_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id TEXT NOT NULL REFERENCES tell_threads(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('user','assistant')),
    text TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tell_messages_thread ON tell_messages(thread_id, id);
"""


def _row_to_provider(row: sqlite3.Row, include_secret: bool = False, box: SecretBox = secret_box) -> dict[str, Any]:
    d = dict(row)
    d["config"] = json.loads(d.pop("config_json") or "{}")
    enc = d.pop("api_key_enc", None)
    ca_enc = d.pop("ca_cert_enc", None)
    key = box.decrypt(enc)
    ca_cert = box.decrypt(ca_enc)
    d["has_api_key"] = bool(key)
    d["api_key_masked"] = box.mask(key)
    d["has_ca_cert"] = bool(ca_cert)
    if include_secret:
        d["api_key"] = key
        d["ca_cert"] = ca_cert or ""
    d["is_default"] = bool(d["is_default"])
    d["failover_enabled"] = bool(d.get("failover_enabled") or 0)
    d["failover_priority"] = int(d.get("failover_priority") if d.get("failover_priority") is not None else 100)
    d["last_ok_at"] = d.get("last_ok_at") or ""
    d["last_error_at"] = d.get("last_error_at") or ""
    d["last_error"] = d.get("last_error") or ""
    d["last_latency_ms"] = d.get("last_latency_ms")
    # Health is derived from the last recorded result (success clears last_error).
    if d["last_error"] and d["last_error_at"] and (not d["last_ok_at"] or d["last_error_at"] >= d["last_ok_at"]):
        d["health"] = "error"
    elif d["last_ok_at"]:
        d["health"] = "healthy"
    else:
        d["health"] = "untested"
    return d


def _row_to_connector(row: sqlite3.Row, include_secret: bool = False, box: SecretBox = secret_box) -> dict[str, Any]:
    d = dict(row)
    d["config"] = json.loads(d.pop("config_json") or "{}")
    enc = d.pop("secret_enc", None)
    ca_enc = d.pop("ca_cert_enc", None)
    secret = box.decrypt_json(enc, default={}) or {}
    if not isinstance(secret, dict):
        secret = {}
    legacy_headers = d["config"].pop("headers_json", None)
    if legacy_headers and not secret.get("headers_json"):
        secret["headers_json"] = legacy_headers if isinstance(legacy_headers, str) else json.dumps(legacy_headers)
    ca_cert = box.decrypt(ca_enc)
    d["has_secret"] = bool(secret)
    d["has_ca_cert"] = bool(ca_cert)
    d["enabled"] = bool(d["enabled"])
    d["read_only"] = bool(d["read_only"])
    # The planner is told this. Without it, a model may write CrowdStrike queries for Defender.
    d["query_language"] = (d["config"].get("query_language") if d["kind"] == "custom_http" else "") or CONNECTOR_KINDS.get(d["kind"], {}).get("query_language", "")
    if include_secret:
        d["secret"] = secret
        d["ca_cert"] = ca_cert or ""
    return d


def _row_to_mcp(row: sqlite3.Row, include_secret: bool = False, box: SecretBox = secret_box) -> dict[str, Any]:
    d = dict(row)
    d["args"] = json.loads(d.pop("args_json") or "[]")
    env_enc = d.pop("env_enc", None)
    headers_enc = d.pop("headers_enc", None)
    ca_enc = d.pop("ca_cert_enc", None)
    env = box.decrypt_json(env_enc, default={}) or {}
    headers = box.decrypt_json(headers_enc, default={}) or {}
    ca_cert = box.decrypt(ca_enc)
    d["has_env"] = bool(env)
    d["has_headers"] = bool(headers)
    d["has_ca_cert"] = bool(ca_cert)
    d["enabled"] = bool(d["enabled"])
    if include_secret:
        d["env"] = env
        d["headers"] = headers
        d["ca_cert"] = ca_cert or ""
    return d


def _row_to_ti(row: sqlite3.Row, include_secret: bool = False, box: SecretBox = secret_box) -> dict[str, Any]:
    d = dict(row)
    d["config"] = json.loads(d.pop("config_json") or "{}")
    enc = d.pop("api_key_enc", None)
    username_enc = d.pop("username_enc", None)
    password_enc = d.pop("password_enc", None)
    headers_enc = d.pop("headers_enc", None)
    ca_enc = d.pop("ca_cert_enc", None)
    key = box.decrypt(enc)
    username = box.decrypt(username_enc)
    password = box.decrypt(password_enc)
    ca_cert = box.decrypt(ca_enc)
    d["has_api_key"] = bool(key)
    d["api_key_masked"] = box.mask(key)
    d["has_basic_auth"] = bool(username or password)
    legacy_headers = d["config"].pop("headers_json", None)
    raw_headers = box.decrypt(headers_enc)
    if not raw_headers and legacy_headers:
        raw_headers = legacy_headers if isinstance(legacy_headers, str) else json.dumps(legacy_headers)
    headers: dict[str, str] = {}
    if raw_headers:
        try:
            headers = parse_headers(raw_headers)
        except ValueError:
            headers = {}
    d["has_headers"] = bool(raw_headers)
    d["has_ca_cert"] = bool(ca_cert)
    d["enabled"] = bool(d["enabled"])
    if include_secret:
        d["api_key"] = key
        d["username"] = username
        d["password"] = password
        d["headers"] = headers
        d["ca_cert"] = ca_cert or ""
    return d

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_STATUS_RANK = {"ruled_out": 0, "inconclusive": 1, "suspected": 2, "confirmed": 3}


def _finding_facts(title: Any, techniques: Any, entities: Any, iocs: Any) -> tuple[str, frozenset, frozenset]:
    """What a person judges when triaging: the title, techniques, and hosts/users/indicators."""
    def norm(v: Any) -> str:
        return " ".join(str(v or "").split()).casefold()
    things = {norm(e.get("value")) for e in [*(entities or []), *(iocs or [])] if isinstance(e, dict) and e.get("value")}
    return norm(title), frozenset(norm(t) for t in techniques or []), frozenset(things)


def _stored_facts(row: dict[str, Any]) -> tuple[str, frozenset, frozenset]:
    """Facts of a finding, as a raw database row or in its decoded form."""
    def field(name: str) -> Any:
        return json.loads(row.get(f"{name}_json") or "[]") if f"{name}_json" in row else row.get(name) or []
    return _finding_facts(row.get("title"), field("technique_ids"), field("entities"), field("iocs"))


def finding_hosts(row: dict[str, Any]) -> set[str]:
    entities = json.loads(row.get("entities_json") or "[]") if "entities_json" in row else row.get("entities") or []
    kinds = ("host", "hostname", "device", "computer", "server", "workstation", "endpoint", "machine")
    return {str(e["value"]).strip().casefold() for e in entities if isinstance(e, dict) and e.get("value") and str(e.get("type") or "").lower() in kinds}


def finding_users(row: dict[str, Any]) -> set[tuple[str, str]]:
    return {u for e in row.get("entities") or [] if isinstance(e, dict) and str(e.get("type") or "").lower() in ("user", "username", "account", "identity", "email", "upn") and (u := full_user(e.get("value")))[0]}


def share_host(a: set[str], b: set[str]) -> bool:
    """FIN-1 and fin-1.corp.local are the same machine; web.prod.corp and web.dev.corp are not."""
    return any(x == y or ("." not in x and y.split(".")[0] == x) or ("." not in y and x.split(".")[0] == y) for x in a for y in b)


def pair_findings(existing: list[dict[str, Any]], findings: list[dict[str, Any]]) -> list[dict[str, Any] | None]:
    """For each new finding, the stored finding it repeats.

    That is the same title about an overlapping set of hosts, users or indicators, or the same
    facts under a new title. The same title on another host is another finding, even for the same user.
    """
    def repeats(old: dict[str, Any], i: int) -> bool:
        a, b = _stored_facts(old), facts[i]
        hosts, others = finding_hosts(old), finding_hosts(findings[i])
        return a[0] == b[0] and (not hosts or not others or share_host(hosts, others)) and bool(not a[2] or not b[2] or a[2] & b[2] or share_host(hosts, others))

    left = list(existing)
    pairs: list[dict[str, Any] | None] = [None] * len(findings)
    facts = [_stored_facts(f) for f in findings]
    for same in (lambda old, i: _stored_facts(old) == facts[i], repeats):
        for i in range(len(facts)):
            if pairs[i] is None and (hit := next((r for r in left if same(r, i)), None)):
                pairs[i] = hit
                left.remove(hit)
    for i, new in enumerate(facts):
        # A person judged the finding under its title, so a new title never takes over a triaged one.
        if pairs[i] is None and new[2] and (hit := next((r for r in left if not r.get("human_disposition") and _stored_facts(r)[1:] == new[1:]), None)):
            pairs[i] = hit
            left.remove(hit)
    return pairs


_EVIDENCE_PARTS = ("id", "case_id", "run_id", "kind", "title", "source", "query_text", "query_language", "params",
                   "summary", "rows", "row_count", "executed_at", "metadata")


def evidence_hash(record: dict[str, Any], version: int = 2) -> str:
    """Version 2 covers the whole record. Version 1, used by older records, covers rows, query and parameters."""
    if version == 1:
        return hash_value({"rows": record.get("rows") or [], "query": record.get("query_text"), "params": record.get("params") or {}})
    # Through JSON and back, because that is the form in which the record is read again.
    return hash_value(json.loads(json.dumps({k: record.get(k) for k in _EVIDENCE_PARTS}, default=str)))


_VOLATILE_KEYS = {"pid", "tid", "time", "timestamp", "date", "at", "offset", "seq", "sequence", "duration", "uptime", "ttl"}
_ID_WORDS = {"id", "guid", "uuid"}
# IDs that are new for every process, session or record. Other IDs (UserId, AppId, DeviceId) say who or what acted.
_PASSING_IDS = {"process", "thread", "logon", "session", "record", "correlation", "request", "activity", "event", "trace", "span",
                "report", "alert", "operation", "transaction", "flow", "connection", "log", "message", "unique", "parent", "result", "hit"}
_AMOUNT_WORDS = {"bytes", "size", "count", "total", "length", "sent", "received", "sum", "number", "packets"}
_TIME_VALUE = re.compile(r"\d{4}-\d\d-\d\d[T ].*", re.IGNORECASE)
_GUID_VALUE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
RowFacts = tuple[set[tuple[str, str]], dict[str, float]]


def _row_facts(kind: str, row: Any, key: str = "", path: str = "") -> RowFacts:
    """What one evidence row says, without the times and IDs that differ on every search: values, and amounts."""
    if isinstance(row, (dict, list)):
        values: set[tuple[str, str]] = set()
        amounts: dict[str, float] = {}
        for name, item in row.items() if isinstance(row, dict) else ((key, x) for x in row):
            more, sizes = _row_facts(kind, item, name, f"{path}.{name}" if path and isinstance(row, dict) else path or name)
            values |= more
            for k, n in sizes.items():
                amounts[k] = max(n, amounts.get(k, n))
        return values, amounts
    nothing: RowFacts = (set(), {})
    words = key_words(path or key)  # the whole path: source.ip and destination.ip are different facts
    text = " ".join(str(row).split()).casefold() if row is not None else ""
    if not text or _TIME_VALUE.fullmatch(text) or (kind == "intel" and key not in ("indicator", "verdict")):
        return nothing
    name = (path or key).casefold()
    try:
        number = float(text)
    except ValueError:
        number = None
    last = words[-1] if words else ""
    if last in _VOLATILE_KEYS:
        return nothing
    if last in _ID_WORDS:
        event_type = words[-2:] == ["event", "id"] and number is not None and number < 100_000
        # The word before "id" says whose ID it is: InitiatingProcessAccountObjectId is about an account.
        owner = next((w for w in reversed(words[:-1]) if w != "entity"), "")
        if not event_type and (not owner or owner in _PASSING_IDS):
            return nothing
    elif _GUID_VALUE.fullmatch(text) and last in _PASSING_IDS:
        return nothing
    if last == "port" and not {"remote", "destination", "dest", "dst", "server"} & set(words):
        return nothing
    if number is not None and _AMOUNT_WORDS & set(key_words(key)):
        return set(), {name: number}
    return {(name, text)}, {}


def _much_more(new: float, old: float) -> bool:
    return new > max(3 * old, old + 10)


def _says_nothing_new(new: list[RowFacts], old: list[RowFacts]) -> bool:
    """Every new row repeats a whole earlier row, with amounts of a similar size.

    Known values in a new combination are new.
    """
    return all(any(values <= seen and all(k in sizes and not _much_more(n, sizes[k]) for k, n in amounts.items())
                   for seen, sizes in old) for values, amounts in new)


def merge_data(base: dict[str, Any], new: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Put the changes between ``base`` and ``new`` on top of ``current``, so edits made meanwhile survive."""
    def ident(item: Any) -> str:
        if isinstance(item, dict) and (named := item.get("finding_id") or item.get("id") or item.get("evidence_id")):
            return str(named)
        return json.dumps(item, sort_keys=True, default=str)

    def merge_list(was: list[Any], now: list[Any], there: list[Any]) -> list[Any]:
        old, mine = {ident(x): x for x in was}, {ident(x): x for x in now}
        out = []
        for item in there:
            key = ident(item)
            if key in old and key not in mine:
                continue
            if key in mine and mine[key] != old.get(key):
                item = merge_data(old.get(key) or {}, mine[key], item) if isinstance(item, dict) and isinstance(mine[key], dict) else mine[key]
            out.append(item)
        have = {ident(x) for x in there}
        return out + [x for k, x in mine.items() if k not in old and k not in have]

    out = dict(current)
    for key in {**base, **new}:
        if key not in new:
            out.pop(key, None)
        elif key not in base or new[key] != base[key]:
            both = isinstance(base.get(key), list) and isinstance(new[key], list) and isinstance(current.get(key), list)
            out[key] = merge_list(base[key], new[key], current[key]) if both and current[key] != base[key] else new[key]
    return out


# What may still change on a closed case: how a stopped run ended, results that came too late, and questions to the AI about it.
_WHILE_CLOSED = {"last_run_outcome", "late_results", "qa"}
_shared = threading.local()
MAX_NAMES = 500  # computers, users, indicators or evidence records of one finding, and names of one case
# A finding that went to an incident is decided there. If that incident is gone, it is open here again.
NOT_HANDED_OVER = "(f.handed_to = '' OR NOT EXISTS (SELECT 1 FROM cases h WHERE h.id = f.handed_to))"


def _loads(raw: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return None  # damaged


class _Joined:
    """The connection of a surrounding ``transaction``. A method that starts its own transaction then takes part in that one."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def execute(self, sql: str, *args: Any) -> Any:
        return self._conn.execute("SELECT 1" if sql.startswith("BEGIN") else sql, *args)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


class Store:
    def __init__(self, path: Path | None = None, box: SecretBox | None = None) -> None:
        self.path = Path(path or settings.db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # SQLite gives its -wal and -shm files the mode of the database file.
        for name in (self.path, *(p for end in ("-wal", "-shm") if (p := self.path.with_name(self.path.name + end)).exists())):
            private_file(name)
        self.box = box or secret_box
        self.init_schema()
        team_secrets.load(self)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Everything this thread writes in the block is stored together or not at all. Nobody else writes meanwhile, so keep slow work outside."""
        if getattr(_shared, "conn", None) is not None:
            yield
            return
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            _shared.conn, _shared.path = conn, self.path
            try:
                yield
            finally:
                _shared.conn = None

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        """Everything this thread reads in the block is from one moment. Others can go on writing. Nothing may be written here."""
        if getattr(_shared, "conn", None) is not None:
            yield
            return
        with self.connect() as conn:
            conn.execute("BEGIN")
            conn.execute("SELECT 1 FROM cases LIMIT 1").fetchall()  # the moment is fixed by the first read
            _shared.conn, _shared.path = conn, self.path
            try:
                yield
            finally:
                _shared.conn = None

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        outer = getattr(_shared, "conn", None)
        if outer is not None and _shared.path == self.path:
            outer.execute("SAVEPOINT part")
            try:
                yield _Joined(outer)  # type: ignore[misc]
            except BaseException:
                outer.execute("ROLLBACK TO part")
                raise
            finally:
                outer.execute("RELEASE part")
            return
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            # Migrations for databases created before newer columns existed.
            self._ensure_column(conn, "findings", "counter_evidence_ids_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "findings", "confidence_rationale", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "findings", "alternative_explanations_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "findings", "evidence_quotes_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "findings", "previous_triage_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(conn, "findings", "not_reproduced_in", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "findings", "triage_evidence_ids_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "findings", "handed_to", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "findings", "decided_in", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "finding_rechecks", "recurrence_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(conn, "mcp_tools", "definition_hash", "TEXT NOT NULL DEFAULT ''")
            if self._ensure_column(conn, "mcp_tools", "approved_hash", "TEXT NOT NULL DEFAULT ''"):
                # Tools approved before hashes existed were approved as they are stored now.
                servers = {r["id"]: _row_to_mcp(r, box=self.box) for r in conn.execute("SELECT * FROM mcp_servers").fetchall()}
                for t in conn.execute("SELECT * FROM mcp_tools").fetchall():
                    current = tool_hash({"name": t["name"], "description": t["description"], "inputSchema": json.loads(t["input_schema_json"] or "{}"), "annotations": json.loads(t["annotations_json"] or "{}")}, servers.get(t["server_id"]))
                    conn.execute("UPDATE mcp_tools SET definition_hash = ?, approved_hash = ? WHERE id = ?", (current, current if t["allowed"] else "", t["id"]))
            self._ensure_column(conn, "evidence", "hash_version", "INTEGER NOT NULL DEFAULT 1")
            if self._ensure_column(conn, "evidence", "has_injection_warnings", "INTEGER NOT NULL DEFAULT 0"):
                conn.execute(
                    """UPDATE evidence SET has_injection_warnings = CASE WHEN json_valid(metadata_json)
                           AND json_type(metadata_json, '$.injection_warnings') = 'array'
                           AND json_array_length(metadata_json, '$.injection_warnings') > 0 THEN 1 ELSE 0 END"""
                )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_injection_warnings ON evidence(has_injection_warnings)")
            self._ensure_column(conn, "audit_log", "prev_hash", "TEXT")
            new_chain = self._ensure_column(conn, "audit_log", "entry_hash", "TEXT")
            self._ensure_column(conn, "mcp_servers", "last_checked_at", "TEXT")
            self._ensure_column(conn, "providers", "failover_enabled", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "providers", "failover_priority", "INTEGER NOT NULL DEFAULT 100")
            self._ensure_column(conn, "providers", "last_ok_at", "TEXT")
            self._ensure_column(conn, "providers", "last_error_at", "TEXT")
            self._ensure_column(conn, "providers", "last_error", "TEXT")
            self._ensure_column(conn, "providers", "last_latency_ms", "INTEGER")
            self._ensure_column(conn, "providers", "ca_cert_enc", "TEXT")
            self._ensure_column(conn, "connectors", "ca_cert_enc", "TEXT")
            self._ensure_column(conn, "ti_providers", "ca_cert_enc", "TEXT")
            self._ensure_column(conn, "mcp_servers", "ca_cert_enc", "TEXT")
            self._ensure_column(conn, "ti_providers", "headers_enc", "TEXT")
            self._ensure_column(conn, "ti_providers", "username_enc", "TEXT")
            self._ensure_column(conn, "ti_providers", "password_enc", "TEXT")
            self._migrate_plaintext_headers(conn)
            self._ensure_column(conn, "notify_channels", "url_enc", "TEXT")
            self._ensure_column(conn, "notify_deliveries", "destination_hash", "TEXT NOT NULL DEFAULT ''")
            self._migrate_plaintext_notify_urls(conn)
            # An older Volk does not know these columns and still works, because they have a default.
            self._ensure_column(conn, "users", "must_change", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "users", "one_time_until", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "users", "one_time_hash", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "skills", "origin", "TEXT NOT NULL DEFAULT 'team'")
            self._ensure_column(conn, "skills", "default_key", "TEXT")
            self._ensure_column(conn, "skills", "default_hash", "TEXT")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_skills_default_key ON skills(default_key)")
            # The chain starts once. Losing its column later is tampering, not an old database.
            started = conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES ('audit_chain_started', ?)", (json.dumps(utcnow()),)).rowcount
            if new_chain and started:
                self._start_audit_chain(conn)
            conn.commit()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.DatabaseError:
                pass

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> bool:
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            return True
        return False

    def _migrate_plaintext_headers(self, conn: sqlite3.Connection) -> None:
        """Move legacy extra-header JSON out of plaintext config into encrypted storage."""
        for row in conn.execute("SELECT id, config_json, secret_enc FROM connectors").fetchall():
            try:
                config = json.loads(row["config_json"] or "{}")
            except ValueError:
                continue
            if not isinstance(config, dict) or "headers_json" not in config:
                continue
            raw = config.pop("headers_json")
            secret = self.box.decrypt_json(row["secret_enc"], default={}) or {}
            if not isinstance(secret, dict):
                secret = {}
            if raw and not secret.get("headers_json"):
                try:
                    raw = json.dumps(parse_headers(raw), separators=(",", ":"), ensure_ascii=False)
                except ValueError:
                    raw = raw if isinstance(raw, str) else json.dumps(raw, default=str)
                secret["headers_json"] = str(raw)
            enc = self.box.encrypt(secret) if secret else None
            conn.execute("UPDATE connectors SET config_json=?, secret_enc=? WHERE id=?", (json.dumps(config), enc, row["id"]))
        for row in conn.execute("SELECT id, config_json, headers_enc FROM ti_providers").fetchall():
            try:
                config = json.loads(row["config_json"] or "{}")
            except ValueError:
                continue
            if not isinstance(config, dict) or "headers_json" not in config:
                continue
            raw = config.pop("headers_json")
            enc = row["headers_enc"]
            if raw and not enc:
                try:
                    raw = json.dumps(parse_headers(raw), separators=(",", ":"), ensure_ascii=False)
                except ValueError:
                    raw = raw if isinstance(raw, str) else json.dumps(raw, default=str)
                enc = self.box.encrypt(raw)
            conn.execute("UPDATE ti_providers SET config_json=?, headers_enc=? WHERE id=?", (json.dumps(config), enc, row["id"]))

    def _migrate_plaintext_notify_urls(self, conn: sqlite3.Connection) -> None:
        """Webhook URLs often contain bearer tokens; encrypt them at rest and clear the plaintext column."""
        for row in conn.execute("SELECT id, url, url_enc FROM notify_channels").fetchall():
            if row["url_enc"] or not row["url"]:
                continue
            enc = self.box.encrypt(row["url"])
            conn.execute("UPDATE notify_channels SET url='', url_enc=? WHERE id=?", (enc, row["id"]))

    # ------------------------------------------------------------------ audit
    # Each entry's hash covers the entry and the hash before it, so a changed, removed or inserted
    # entry breaks the chain. Somebody who can write the database file can rebuild the whole chain
    # or cut off its end; only a latest hash kept outside Volk reveals that.
    @staticmethod
    def _audit_hash(prev: str, row: Any) -> str:
        return hash_value([prev, *(row[k] for k in ("ts", "actor", "action", "object_type", "object_id", "detail_json"))])

    def _append_audit(self, conn: sqlite3.Connection, actor: str, action: str, object_type: str, object_id: str, detail: Any) -> None:
        """Add one entry. The caller holds the write lock, so two entries never share a predecessor."""
        last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = (last["entry_hash"] or "") if last else ""
        row = {"ts": utcnow(), "actor": actor, "action": action, "object_type": object_type, "object_id": object_id,
               "detail_json": json.dumps(hide(detail or {}), default=str)}  # an entry can never be changed later, so a password must not get in
        conn.execute(
            """INSERT INTO audit_log(ts, actor, action, object_type, object_id, detail_json, prev_hash, entry_hash)
               VALUES (?,?,?,?,?,?,?,?)""", (*row.values(), prev, self._audit_hash(prev, row)))

    def _start_audit_chain(self, conn: sqlite3.Connection) -> None:
        """Chain the entries of a database made before the chain existed."""
        prev, count = "", 0
        for row in conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall():
            entry = self._audit_hash(prev, row)
            conn.execute("UPDATE audit_log SET prev_hash = ?, entry_hash = ? WHERE id = ?", (prev, entry, row["id"]))
            prev, count = entry, count + 1
        evidence = conn.execute("SELECT id, case_id, result_hash FROM evidence ORDER BY id").fetchall()
        cases = [r["id"] for r in conn.execute("SELECT id FROM cases ORDER BY id")]
        if count or evidence or cases:
            self._append_audit(conn, "volk", "audit.chain_started", "audit", "", {"entries_before_chain": count})
        # What exists now is recorded as it is, so that anything added or changed later stands out.
        for ev in evidence:
            self._append_audit(conn, "volk", "evidence.recorded", "evidence", ev["id"], {"case_id": ev["case_id"], "hash": ev["result_hash"], "existed_before_chain": True})
        for cid in cases:
            self._seal_case(conn, cid)

    @staticmethod
    def _case_hash(conn: sqlite3.Connection, case_id: str) -> str:
        """Everything a reader concludes from: the case document, its outcome and status, and every finding with its triage."""
        case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        findings = conn.execute("SELECT * FROM findings WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
        return hash_value({
            "case": [case[k] for k in ("id", "kind", "title", "status", "phase", "severity", "outcome", "created_at")] if case else None,
            "data": json.loads(case["data_json"] or "{}") if case else None,
            "findings": [[f[k] for k in ("id", "run_id", "local_id", "title", "severity", "confidence", "ai_status", "summary", "technique_ids_json", "evidence_ids_json",
                                         "entities_json", "iocs_json", "counter_evidence_ids_json", "confidence_rationale", "alternative_explanations_json",
                                         "evidence_quotes_json", "previous_triage_json", "not_reproduced_in", "human_disposition", "triage_reason", "triaged_by",
                                         "triaged_at", "source", "created_at")] + ([f["handed_to"], f["decided_in"]] if f["handed_to"] or f["decided_in"] else []) for f in findings],
        })

    @staticmethod
    def _last_seal(conn: sqlite3.Connection, case_id: str) -> str | None:
        row = conn.execute("SELECT detail_json FROM audit_log WHERE action = 'case.sealed' AND object_id = ? ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
        try:
            return json.loads(row["detail_json"]).get("hash") if row else None
        except ValueError:
            return None

    @staticmethod
    def _refuse_closed(conn: sqlite3.Connection, case_id: str) -> None:
        """Asked in the transaction that writes: the case may have been closed while a search was running."""
        row = conn.execute("SELECT status FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row and row["status"] == "closed":
            raise case_closed()

    def _check_seal(self, conn: sqlite3.Connection, case_id: str) -> None:
        """Before a change: if the case is no longer as Volk left it, say so for good.

        Otherwise the next ordinary save would seal somebody's forgery as if it were Volk's own.
        """
        sealed, current = self._last_seal(conn, case_id), self._case_hash(conn, case_id)
        if sealed != current:
            self._append_audit(conn, "volk", "case.seal_broken", "case", case_id, {"expected": sealed, "found": current})

    def _seal_case(self, conn: sqlite3.Connection, case_id: str) -> None:
        """Write the hash of the case to the audit log. Called in the transaction that changed it."""
        current = self._case_hash(conn, case_id)
        if current != self._last_seal(conn, case_id):
            self._append_audit(conn, "volk", "case.sealed", "case", case_id, {"hash": current})

    def case_matches_seal(self, case_id: str) -> bool:
        with self.connect() as conn:
            conn.execute("BEGIN")  # one consistent view
            broken = conn.execute("SELECT 1 FROM audit_log WHERE action = 'case.seal_broken' AND object_id = ?", (case_id,)).fetchone()
            return not broken and self._case_hash(conn, case_id) == self._last_seal(conn, case_id)

    def audit_head(self) -> str:
        with self.connect() as conn:
            row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        return (row["entry_hash"] or "") if row else ""

    def audit(self, actor: str, action: str, object_type: str = "", object_id: str = "", detail: Any = None) -> None:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._append_audit(conn, actor, action, object_type, object_id, detail)

    def verify_audit(self, known_head: str | None = None) -> dict[str, Any]:
        """Recompute the chain. ``known_head`` is a latest hash saved earlier; it must still be in the chain."""
        prev, count, before, seen, problem = "", 0, 0, not known_head, None
        with self.connect() as conn:
            for row in conn.execute("SELECT * FROM audit_log ORDER BY id"):
                count += 1
                if (row["prev_hash"] or "") != prev or row["entry_hash"] != self._audit_hash(prev, row):
                    problem = {"entry_id": row["id"], "reason": "This entry was changed, or an entry before it was changed, removed or added."}
                    break
                if row["action"] == "audit.chain_started" and not before:
                    before = int(json.loads(row["detail_json"]).get("entries_before_chain") or 0)
                prev = row["entry_hash"]
                seen = seen or prev == known_head
        if not problem and not seen:
            problem = {"entry_id": None, "reason": "The given hash is not in the log: entries were removed or rewritten after it was saved."}
        return {"ok": not problem, "entries": count, "head": prev, "first_problem": problem, "entries_before_chain": before, "verified_at": utcnow()}

    def recorded_evidence(self, case_id: str) -> dict[str, str]:
        """Evidence ID and hash as written to the audit log when the evidence was stored."""
        with self.connect() as conn:
            rows = conn.execute("SELECT object_id, detail_json FROM audit_log WHERE action = 'evidence.recorded' ORDER BY id").fetchall()
        found: dict[str, str] = {}
        for row in rows:
            try:
                detail = json.loads(row["detail_json"])
            except ValueError:
                continue  # a damaged entry already breaks the chain
            if detail.get("case_id") == case_id:
                found.setdefault(row["object_id"], str(detail.get("hash") or ""))
        return found

    @staticmethod
    def _audit_case_clause() -> str:
        return ("(object_id = ? OR CASE WHEN json_valid(detail_json) THEN json_extract(detail_json, '$.case_id') END = ? "
                "OR (object_type = 'detection' AND object_id IN (SELECT id FROM detections WHERE case_id = ?)))")

    def _audit_where(self, *, actor: str = "", action: str = "", case_id: str = "", object_id: str | None = None,
                     q: str = "", skip_records: bool = False) -> tuple[str, list[Any]]:
        conds: list[str] = []
        params: list[Any] = []
        if object_id:
            conds.append("object_id = ?")
            params.append(object_id)
        if case_id:
            conds.append(self._audit_case_clause())
            params.extend([case_id, case_id, case_id])
        if actor:
            conds.append("lower(COALESCE(actor, '')) LIKE ? ESCAPE '\\'")
            params.append(f"%{self._like_escape(str(actor).lower())}%")
        if action:
            conds.append("lower(COALESCE(action, '')) LIKE ? ESCAPE '\\'")
            params.append(f"%{self._like_escape(str(action).lower())}%")
        if q:
            like = f"%{self._like_escape(str(q).lower())}%"
            conds.append("(lower(COALESCE(actor, '')) LIKE ? ESCAPE '\\' OR lower(COALESCE(action, '')) LIKE ? ESCAPE '\\' "
                         "OR lower(COALESCE(object_type, '')) LIKE ? ESCAPE '\\' OR lower(COALESCE(object_id, '')) LIKE ? ESCAPE '\\' "
                         "OR lower(COALESCE(detail_json, '')) LIKE ? ESCAPE '\\')")
            params.extend([like, like, like, like, like])
        if skip_records:
            conds.append("action NOT IN ('evidence.recorded', 'case.sealed')")
        return (" WHERE " + " AND ".join(conds)) if conds else "", params

    @staticmethod
    def _audit_row_to_dict(row: Any) -> dict[str, Any]:
        d = dict(row)
        d["detail"] = json.loads(d.pop("detail_json") or "{}")
        return d

    def list_audit(self, limit: int = 200, object_id: str | None = None, *, skip_records: bool = False,
                   actor: str = "", action: str = "", case_id: str = "", q: str = "",
                   before_id: int | None = None, after_id: int | None = None) -> list[dict[str, Any]]:
        """Latest entries matching the filters, applied in SQL before the limit."""
        page = self.query_audit(limit=limit, object_id=object_id, skip_records=skip_records, actor=actor, action=action,
                                case_id=case_id, q=q, before_id=before_id, after_id=after_id)
        return page["entries"]

    def query_audit(self, limit: int = 200, *, object_id: str | None = None, skip_records: bool = False,
                    actor: str = "", action: str = "", case_id: str = "", q: str = "",
                    before_id: int | None = None, after_id: int | None = None) -> dict[str, Any]:
        base_where, base_params = self._audit_where(actor=actor, action=action, case_id=case_id, object_id=object_id, q=q, skip_records=skip_records)
        limit = max(1, int(limit or 200))
        where, params = base_where, list(base_params)
        if before_id is not None:
            where += (" AND " if where else " WHERE ") + "id < ?"
            params.append(int(before_id))
        if after_id is not None:
            where += (" AND " if where else " WHERE ") + "id > ?"
            params.append(int(after_id))
        with self.connect() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) AS n FROM audit_log{base_where}", base_params).fetchone()["n"])
            bound = conn.execute(f"SELECT MIN(id) AS first_id, MAX(id) AS last_id FROM audit_log{base_where}", base_params).fetchone()
            rows = conn.execute(f"SELECT * FROM audit_log{where} ORDER BY id DESC LIMIT ?", [*params, limit + 1]).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        entries = [self._audit_row_to_dict(r) for r in rows]
        return {
            "entries": entries,
            "count": len(entries),
            "total": total,
            "first_id": entries[-1]["id"] if entries else None,
            "last_id": entries[0]["id"] if entries else None,
            "scope_first_id": bound["first_id"] if bound else None,
            "scope_last_id": bound["last_id"] if bound else None,
            "has_more": has_more,
            "next_before_id": entries[-1]["id"] if has_more and entries else None,
            "truncated": has_more,
        }

    def case_audit(self, case_id: str) -> list[dict[str, Any]]:
        """Every entry about a case, its evidence, its findings and its detections, oldest first."""
        with self.connect() as conn:
            rows = conn.execute(
                f"""SELECT * FROM audit_log WHERE {self._audit_case_clause()} ORDER BY id""", (case_id,) * 3).fetchall()
        return [self._audit_row_to_dict(r) for r in rows]

    def audit_high_water(self) -> int:
        with self.connect() as conn:
            return int(conn.execute("SELECT COALESCE(MAX(id), 0) AS n FROM audit_log").fetchone()["n"] or 0)

    def audit_export_scope(self, *, actor: str = "", action: str = "", case_id: str = "", q: str = "",
                           skip_records: bool = False, from_id: int = 0, limit: int | None = None,
                           high_water: int | None = None) -> dict[str, Any]:
        """Capture a stable export range up to one high-water mark; appended entries belong to a later export."""
        high_water = self.audit_high_water() if high_water is None else int(high_water)
        base_where, base_params = self._audit_where(actor=actor, action=action, case_id=case_id, q=q, skip_records=skip_records)
        where = (base_where + (" AND " if base_where else " WHERE ") + "id > ? AND id <= ?")
        params = [*base_params, int(from_id), high_water]
        with self.connect() as conn:
            row = conn.execute(f"SELECT COUNT(*) AS n, MIN(id) AS first_id, MAX(id) AS last_id FROM audit_log{where}", params).fetchone()
            total = int(row["n"] or 0)
            truncated = bool(limit is not None and total > max(0, int(limit)))
            last_id = row["last_id"]
            if truncated:
                last_id = conn.execute(f"SELECT id FROM audit_log{where} ORDER BY id ASC LIMIT 1 OFFSET ?",
                                       [*params, max(0, int(limit)) - 1]).fetchone()["id"]
        return {
            "high_water": high_water, "total": total, "first_id": row["first_id"], "last_id": last_id,
            "truncated": truncated, "from_id": int(from_id), "limit": limit,
            "exported_total": min(total, int(limit)) if truncated else total,
        }

    def iter_audit(self, *, actor: str = "", action: str = "", case_id: str = "", q: str = "",
                   skip_records: bool = False, from_id: int = 0, to_id: int | None = None,
                   limit: int | None = None) -> Any:
        """Yield matching entries in stable id order, captured up to ``to_id`` (or a fresh high-water mark)."""
        high_water = self.audit_high_water() if to_id is None else int(to_id)
        base_where, base_params = self._audit_where(actor=actor, action=action, case_id=case_id, q=q, skip_records=skip_records)
        base_where = (base_where + (" AND " if base_where else " WHERE ") + "id > ? AND id <= ?")
        base_params = [*base_params, int(from_id), high_water]
        last_id, yielded = int(from_id), 0
        while True:
            batch_size = 1000 if limit is None else max(1, min(1000, int(limit) - yielded))
            page_where = base_where + " AND id > ?"
            with self.connect() as conn:
                rows = conn.execute(f"SELECT * FROM audit_log{page_where} ORDER BY id ASC LIMIT ?",
                                    [*base_params, last_id, batch_size]).fetchall()
            if not rows:
                break
            for row in rows:
                yield self._audit_row_to_dict(row)
                last_id = row["id"]
                yielded += 1
                if limit is not None and yielded >= int(limit):
                    return
            if len(rows) < batch_size:
                break

    # --------------------------------------------------------------- settings
    def get_setting(self, key: str, default: Any = None) -> Any:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return row["value"]

    def set_setting(self, key: str, value: Any) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )

    # -------------------------------------------------------------- providers
    def list_providers(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM providers ORDER BY is_default DESC, id").fetchall()
        return [_row_to_provider(r, include_secret, self.box) for r in rows]

    def get_provider(self, provider_id: int | None = None, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            if provider_id is None:
                # Never the first of several: log data would go to a provider that nobody chose for it.
                row = conn.execute("SELECT * FROM providers WHERE is_default = 1 OR (SELECT COUNT(*) FROM providers) = 1 ORDER BY is_default DESC LIMIT 1").fetchone()
            else:
                row = conn.execute("SELECT * FROM providers WHERE id = ?", (int(provider_id),)).fetchone()
        return _row_to_provider(row, include_secret, self.box) if row else None

    def add_provider(self, data: dict[str, Any]) -> int:
        now = utcnow()
        is_default = 1 if data.get("is_default") else 0
        api_key = data.get("api_key")
        with self.connect() as conn:
            if is_default:
                conn.execute("UPDATE providers SET is_default = 0")
            cur = conn.execute(
                """INSERT INTO providers(name, kind, base_url, model, api_key_enc, ca_cert_enc, config_json, is_default,
                       failover_enabled, failover_priority, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    data["name"], data["kind"], data.get("base_url") or None, data.get("model") or None,
                    self.box.encrypt(api_key) if api_key else None,
                    self.box.encrypt(data.get("ca_cert")) if data.get("ca_cert") else None,
                    json.dumps(data.get("config") or {}), is_default,
                    1 if data.get("failover_enabled") else 0,
                    int(data.get("failover_priority") if data.get("failover_priority") is not None else 100),
                    now, now,
                ),
            )
            return int(cur.lastrowid)

    def update_provider(self, provider_id: int, data: dict[str, Any]) -> None:
        existing = self.get_provider(provider_id, include_secret=True)
        if not existing:
            raise KeyError("provider not found")
        now = utcnow()
        is_default = 1 if data.get("is_default", existing.get("is_default")) else 0
        api_key = data.get("api_key")
        enc = existing.get("api_key") and self.box.encrypt(existing["api_key"]) or None
        if api_key not in (None, ""):
            enc = self.box.encrypt(api_key)
        if data.get("clear_api_key"):
            enc = None
        cfg = data.get("config", existing.get("config") or {})
        ca_enc = self.box.encrypt(existing.get("ca_cert")) if existing.get("ca_cert") else None
        if data.get("ca_cert") not in (None, ""):
            ca_enc = self.box.encrypt(data["ca_cert"])
        if data.get("clear_ca_cert"):
            ca_enc = None
        failover_enabled = 1 if data.get("failover_enabled", existing.get("failover_enabled")) else 0
        try:
            failover_priority = int(data.get("failover_priority", existing.get("failover_priority")) if data.get("failover_priority", existing.get("failover_priority")) is not None else 100)
        except (TypeError, ValueError):
            failover_priority = 100
        with self.connect() as conn:
            if is_default:
                conn.execute("UPDATE providers SET is_default = 0")
            conn.execute(
                """UPDATE providers SET name=?, kind=?, base_url=?, model=?, api_key_enc=?, ca_cert_enc=?, config_json=?, is_default=?,
                       failover_enabled=?, failover_priority=?, updated_at=?
                   WHERE id=?""",
                (
                    data.get("name", existing["name"]), data.get("kind", existing["kind"]),
                    data.get("base_url", existing.get("base_url")), data.get("model", existing.get("model")),
                    enc, ca_enc, json.dumps(cfg), is_default, failover_enabled, failover_priority, now, int(provider_id),
                ),
            )

            if any(new != existing.get(k) for k, new in (("kind", data.get("kind", existing["kind"])), ("base_url", data.get("base_url", existing.get("base_url"))), ("model", data.get("model", existing.get("model"))))) or api_key or data.get("clear_api_key") or data.get("ca_cert") or data.get("clear_ca_cert"):
                conn.execute("UPDATE providers SET last_ok_at=NULL, last_error_at=NULL, last_error=NULL, last_latency_ms=NULL WHERE id=?", (int(provider_id),))  # tested with other settings

    def set_provider_health(self, provider_id: int, *, ok: bool, error: str | None = None, latency_ms: int | None = None) -> None:
        if not provider_id:
            return
        now = utcnow()
        with self.connect() as conn:
            if ok:
                conn.execute(
                    "UPDATE providers SET last_ok_at=?, last_latency_ms=?, last_error=NULL, updated_at=? WHERE id=?",
                    (now, latency_ms, now, int(provider_id)),
                )
            else:
                conn.execute(
                    "UPDATE providers SET last_error_at=?, last_error=?, last_latency_ms=?, updated_at=? WHERE id=?",
                    (now, (error or "Provider call failed")[:500], latency_ms, now, int(provider_id)),
                )

    def delete_provider(self, provider_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM providers WHERE id = ?", (int(provider_id),))

    # ------------------------------------------------------------- connectors
    def list_connectors(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM connectors ORDER BY id").fetchall()
        return [_row_to_connector(r, include_secret, self.box) for r in rows]

    def get_connector(self, connector_id: int | None = None, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            if connector_id is None:
                row = conn.execute("SELECT * FROM connectors WHERE enabled = 1 ORDER BY id LIMIT 1").fetchone()
            else:
                row = conn.execute("SELECT * FROM connectors WHERE id = ?", (int(connector_id),)).fetchone()
        return _row_to_connector(row, include_secret, self.box) if row else None

    def add_connector(self, data: dict[str, Any]) -> int:
        now = utcnow()
        secret = data.get("secret")
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO connectors(name, kind, config_json, secret_enc, ca_cert_enc, enabled, read_only, status, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    data["name"], data["kind"], json.dumps(data.get("config") or {}),
                    self.box.encrypt(secret) if secret else None,
                    self.box.encrypt(data.get("ca_cert")) if data.get("ca_cert") else None,
                    1 if data.get("enabled", True) else 0, 1, "unverified", now, now,
                ),
            )
            return int(cur.lastrowid)

    def update_connector(self, connector_id: int, data: dict[str, Any]) -> None:
        existing = self.get_connector(connector_id, include_secret=True)
        if not existing:
            raise KeyError("connector not found")
        now = utcnow()
        enc = existing.get("secret") and self.box.encrypt(existing["secret"]) or None
        if data.get("secret") not in (None, ""):
            enc = self.box.encrypt(data["secret"])
        if data.get("clear_secret"):
            enc = None
        ca_enc = self.box.encrypt(existing.get("ca_cert")) if existing.get("ca_cert") else None
        if data.get("ca_cert") not in (None, ""):
            ca_enc = self.box.encrypt(data["ca_cert"])
        if data.get("clear_ca_cert"):
            ca_enc = None
        with self.connect() as conn:
            conn.execute(
                """UPDATE connectors SET name=?, kind=?, config_json=?, secret_enc=?, ca_cert_enc=?, enabled=?, read_only=1, status=?, updated_at=?
                   WHERE id=?""",
                (
                    data.get("name", existing["name"]), data.get("kind", existing["kind"]),
                    json.dumps(data.get("config", existing.get("config") or {})), enc, ca_enc,
                    1 if data.get("enabled", existing.get("enabled", True)) else 0,
                    data.get("status", existing.get("status", "unverified")), now, int(connector_id),
                ),
            )
            if any(data.get(k) is not None and data[k] != existing.get(k) for k in ("kind", "config", "secret")) or data.get("clear_secret") or data.get("ca_cert") or data.get("clear_ca_cert"):
                conn.execute("UPDATE connectors SET status='unverified', last_error=NULL, last_checked_at=NULL WHERE id=?", (int(connector_id),))

    def set_connector_status(self, connector_id: int, status: str, error: str | None = None) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE connectors SET status=?, last_error=?, last_checked_at=?, updated_at=? WHERE id=?",
                (status, error, utcnow(), utcnow(), int(connector_id)),
            )

    def delete_connector(self, connector_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM connectors WHERE id = ?", (int(connector_id),))

    # ---------------------------------------------------------- TI providers
    def _ti_policy_fields(self) -> dict[str, Any]:
        owned, auto = get_ti_policy_from_store(self)
        return {"_owned_domains": owned, "_ti_auto_domains": auto}

    def list_ti_providers(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM ti_providers ORDER BY id").fetchall()
        policy = self._ti_policy_fields()
        out = []
        for r in rows:
            d = _row_to_ti(r, include_secret, self.box)
            d.update(policy)
            out.append(d)
        return out

    def get_ti_provider(self, ti_id: int, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM ti_providers WHERE id = ?", (int(ti_id),)).fetchone()
        if not row:
            return None
        d = _row_to_ti(row, include_secret, self.box)
        d.update(self._ti_policy_fields())
        return d

    def add_ti_provider(self, data: dict[str, Any]) -> int:
        now = utcnow()
        api_key = data.get("api_key")
        username = data.get("username")
        password = data.get("password")
        headers = data.get("headers") if isinstance(data.get("headers"), dict) and data.get("headers") else None
        headers_enc = self.box.encrypt(json.dumps(headers, separators=(",", ":"), ensure_ascii=False)) if headers else None
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO ti_providers(name, kind, api_key_enc, username_enc, password_enc, headers_enc, ca_cert_enc, config_json, enabled, status, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    data["name"], data["kind"], self.box.encrypt(api_key) if api_key else None,
                    self.box.encrypt(username) if username else None,
                    self.box.encrypt(password) if password else None,
                    headers_enc,
                    self.box.encrypt(data.get("ca_cert")) if data.get("ca_cert") else None,
                    json.dumps(data.get("config") or {}), 1 if data.get("enabled", True) else 0,
                    "unverified", now, now,
                ),
            )
            return int(cur.lastrowid)

    def update_ti_provider(self, ti_id: int, data: dict[str, Any]) -> None:
        existing = self.get_ti_provider(ti_id, include_secret=True)
        if not existing:
            raise KeyError("threat intel provider not found")
        enc = existing.get("api_key") and self.box.encrypt(existing["api_key"]) or None
        if data.get("api_key") not in (None, ""):
            enc = self.box.encrypt(data["api_key"])
        if data.get("clear_api_key"):
            enc = None
        username_enc = existing.get("username") and self.box.encrypt(existing["username"]) or None
        if data.get("username") not in (None, ""):
            username_enc = self.box.encrypt(data["username"])
        password_enc = existing.get("password") and self.box.encrypt(existing["password"]) or None
        if data.get("password") not in (None, ""):
            password_enc = self.box.encrypt(data["password"])
        if data.get("clear_basic_auth"):
            username_enc = None
            password_enc = None
        existing_headers = existing.get("headers") if isinstance(existing.get("headers"), dict) and existing.get("headers") else None
        headers_enc = self.box.encrypt(json.dumps(existing_headers, separators=(",", ":"), ensure_ascii=False)) if existing_headers else None
        if data.get("headers") is not None:
            new_headers = data.get("headers") if isinstance(data.get("headers"), dict) and data.get("headers") else None
            headers_enc = self.box.encrypt(json.dumps(new_headers, separators=(",", ":"), ensure_ascii=False)) if new_headers else None
        if data.get("clear_headers"):
            headers_enc = None
        ca_enc = self.box.encrypt(existing.get("ca_cert")) if existing.get("ca_cert") else None
        if data.get("ca_cert") not in (None, ""):
            ca_enc = self.box.encrypt(data["ca_cert"])
        if data.get("clear_ca_cert"):
            ca_enc = None
        with self.connect() as conn:
            conn.execute(
                """UPDATE ti_providers SET name=?, kind=?, api_key_enc=?, username_enc=?, password_enc=?, headers_enc=?, ca_cert_enc=?, config_json=?, enabled=?, updated_at=? WHERE id=?""",
                (
                    data.get("name", existing["name"]), data.get("kind", existing["kind"]), enc,
                    username_enc, password_enc, headers_enc, ca_enc,
                    json.dumps(data.get("config", existing.get("config") or {})),
                    1 if data.get("enabled", existing.get("enabled", True)) else 0,
                    utcnow(), int(ti_id),
                ),
            )
            if any(data.get(k) is not None and data[k] != existing.get(k) for k in ("kind", "config", "api_key", "username", "password", "headers")) or data.get("clear_api_key") or data.get("clear_headers") or data.get("clear_basic_auth") or data.get("ca_cert") or data.get("clear_ca_cert"):
                conn.execute("UPDATE ti_providers SET status='unverified', last_error=NULL, last_checked_at=NULL WHERE id=?", (int(ti_id),))

    def set_ti_status(self, ti_id: int, status: str, error: str | None = None) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE ti_providers SET status=?, last_error=?, last_checked_at=?, updated_at=? WHERE id=?",
                (status, error, utcnow(), utcnow(), int(ti_id)),
            )

    def delete_ti_provider(self, ti_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM ti_providers WHERE id = ?", (int(ti_id),))

    # ------------------------------------------------------------- MCP server
    def list_mcp_servers(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM mcp_servers ORDER BY id").fetchall()
        return [_row_to_mcp(r, include_secret, self.box) for r in rows]

    def get_mcp_server(self, server_id: int, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (int(server_id),)).fetchone()
        return _row_to_mcp(row, include_secret, self.box) if row else None

    def add_mcp_server(self, data: dict[str, Any]) -> int:
        now = utcnow()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO mcp_servers(name, transport, command, args_json, url, env_enc, headers_enc, ca_cert_enc, enabled, status, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    data["name"], data.get("transport", "stdio"), data.get("command"), json.dumps(data.get("args") or []),
                    data.get("url"), self.box.encrypt(data.get("env")) if data.get("env") else None,
                    self.box.encrypt(data.get("headers")) if data.get("headers") else None,
                    self.box.encrypt(data.get("ca_cert")) if data.get("ca_cert") else None,
                    1 if data.get("enabled", True) else 0, "unverified", now, now,
                ),
            )
            return int(cur.lastrowid)

    def update_mcp_server(self, server_id: int, data: dict[str, Any]) -> None:
        existing = self.get_mcp_server(server_id, include_secret=True)
        if not existing:
            raise KeyError("MCP server not found")
        env_enc = self.box.encrypt(existing.get("env")) if existing.get("env") else None
        headers_enc = self.box.encrypt(existing.get("headers")) if existing.get("headers") else None
        if data.get("env") is not None:
            env_enc = self.box.encrypt(data["env"]) if data["env"] else None
        if data.get("headers") is not None:
            headers_enc = self.box.encrypt(data["headers"]) if data["headers"] else None
        ca_enc = self.box.encrypt(existing.get("ca_cert")) if existing.get("ca_cert") else None
        if data.get("ca_cert") not in (None, ""):
            ca_enc = self.box.encrypt(data["ca_cert"])
        if data.get("clear_ca_cert"):
            ca_enc = None
        with self.connect() as conn:
            conn.execute(
                """UPDATE mcp_servers SET name=?, transport=?, command=?, args_json=?, url=?, env_enc=?, headers_enc=?, ca_cert_enc=?, enabled=?, status=?, updated_at=?
                   WHERE id=?""",
                (
                    data.get("name", existing["name"]), data.get("transport", existing["transport"]),
                    data.get("command", existing.get("command")), json.dumps(data.get("args", existing.get("args") or [])),
                    data.get("url", existing.get("url")), env_enc, headers_enc, ca_enc,
                    1 if data.get("enabled", existing.get("enabled", True)) else 0,
                    data.get("status", "unverified"), utcnow(), int(server_id),
                ),
            )
            moved = any(data.get(k, existing.get(k)) != existing.get(k) for k in ("transport", "command", "args", "url"))
            if moved or any(data.get(k) is not None and data[k] != (existing.get(k) or {}) for k in ("env", "headers")):
                # Another program, address, account or tenant answers: the approvals were for the old one.
                conn.execute("UPDATE mcp_tools SET allowed = 0 WHERE server_id = ?", (int(server_id),))

    def set_mcp_status(self, server_id: int, status: str, error: str | None = None) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE mcp_servers SET status=?, last_error=?, last_checked_at=?, updated_at=? WHERE id=?",
                (status, error, utcnow(), utcnow(), int(server_id)),
            )

    def delete_mcp_server(self, server_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM mcp_servers WHERE id = ?", (int(server_id),))

    def replace_mcp_tools(self, server_id: int, tools: list[dict[str, Any]]) -> None:
        now, server = utcnow(), self.get_mcp_server(server_id)
        with self.connect() as conn:
            existing = {
                r["name"]: dict(r)
                for r in conn.execute("SELECT * FROM mcp_tools WHERE server_id = ?", (int(server_id),)).fetchall()
            }
            conn.execute("DELETE FROM mcp_tools WHERE server_id = ?", (int(server_id),))
            for t in tools:
                name = t.get("name")
                if not name:
                    continue
                ann = t.get("annotations") or {}
                read_only = bool(ann.get("readOnlyHint", False))
                prev = existing.get(name)
                # An approval covers one exact definition. New and changed tools start denied.
                current, approved = tool_hash(t, server), prev["approved_hash"] if prev else ""
                allowed = bool(prev and prev["allowed"] and read_only and approved == current)
                conn.execute(
                    """INSERT INTO mcp_tools(server_id, name, description, input_schema_json, annotations_json, read_only, allowed, discovered_at, definition_hash, approved_hash)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (
                        int(server_id), name, t.get("description") or "", json.dumps(t.get("inputSchema") or {}),
                        json.dumps(ann), 1 if read_only else 0, 1 if allowed else 0, now, current, approved,
                    ),
                )

    def list_mcp_tools(self, server_id: int | None = None, allowed_only: bool = False) -> list[dict[str, Any]]:
        q = """SELECT t.*, s.name AS server_name, s.enabled AS server_enabled, s.transport AS server_transport
               FROM mcp_tools t JOIN mcp_servers s ON s.id = t.server_id"""
        conds: list[str] = []
        params: list[Any] = []
        if server_id is not None:
            conds.append("t.server_id = ?")
            params.append(int(server_id))
        if allowed_only:
            conds.append("t.allowed = 1 AND t.read_only = 1 AND s.enabled = 1")
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY s.id, t.name"
        with self.connect() as conn:
            rows = conn.execute(q, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["input_schema"] = json.loads(d.pop("input_schema_json") or "{}")
            d["annotations"] = json.loads(d.pop("annotations_json") or "{}")
            d["read_only"] = bool(d["read_only"])
            d["allowed"] = bool(d["allowed"])
            d["server_enabled"] = bool(d.get("server_enabled"))
            d["changed"] = bool(d["approved_hash"]) and not d["allowed"]
            out.append(d)
        return out

    def set_mcp_tool_policy(self, server_id: int, name: str, allowed: bool, read_only: bool | None = None) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM mcp_tools WHERE server_id = ? AND name = ?", (int(server_id), name)
            ).fetchone()
            if not row:
                return False
            ro = row["read_only"] if read_only is None else (1 if read_only else 0)
            # A person who refuses a tool has seen it, so it no longer counts as changed.
            conn.execute(
                "UPDATE mcp_tools SET allowed=?, read_only=?, approved_hash=? WHERE server_id=? AND name=?",
                (1 if allowed else 0, ro, row["definition_hash"] if allowed else "", int(server_id), name),
            )
            return True

    def withdraw_mcp_tool(self, server_id: int, name: str) -> None:
        """The server changed this tool. It stays denied until a person approves it again."""
        with self.connect() as conn:
            conn.execute("UPDATE mcp_tools SET allowed = 0 WHERE server_id = ? AND name = ?", (int(server_id), name))

    # -------------------------------------------------------------- intel cache
    def get_intel_cache(self, provider: str, indicator: str, max_age_seconds: int = 3600) -> dict[str, Any] | None:
        from datetime import datetime, timezone
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM intel_cache WHERE provider = ? AND indicator = ?", (provider, indicator.lower())
            ).fetchone()
        if not row:
            return None
        try:
            fetched = datetime.fromisoformat(row["fetched_at"].replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - fetched).total_seconds()
        except Exception:
            age = max_age_seconds + 1
        if age > max_age_seconds:
            return None
        try:
            return json.loads(row["result_json"])
        except json.JSONDecodeError:
            return None

    def set_intel_cache(self, provider: str, indicator: str, result: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO intel_cache(provider, indicator, result_json, fetched_at) VALUES (?,?,?,?)
                   ON CONFLICT(provider, indicator) DO UPDATE SET result_json=excluded.result_json, fetched_at=excluded.fetched_at""",
                (provider, indicator.lower(), json.dumps(result, default=str), utcnow()),
            )

    # -------------------------------------------------------------------- cases
    def _case_row(self, row: sqlite3.Row, include_data: bool = True) -> dict[str, Any]:
        d = dict(row)
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        data = d.pop("data_json") or "{}"
        if include_data:
            d["data"] = json.loads(data)
        return d

    def create_case(self, kind: str, title: str, data: dict[str, Any], *, phase: str | None = None,
                    status: str = "open", severity: str | None = None, priority_score: int | None = None,
                    outcome: str | None = None, owner: str | None = None, tags: list[str] | None = None,
                    case_id: str | None = None) -> dict[str, Any]:
        if kind not in ("hunt", "incident"):
            raise ValueError("kind must be 'hunt' or 'incident'")
        cid = case_id or new_id("HUNT" if kind == "hunt" else "INC", 6)
        now = utcnow()
        phase = phase or ("intake" if kind == "hunt" else "triage")
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """INSERT INTO cases(id, kind, title, status, phase, severity, priority_score, outcome, owner, tags_json, data_json, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    cid, kind, title, status, phase, severity, priority_score, outcome, owner or "unassigned",
                    json.dumps(tags or []), json.dumps(data, default=str), now, now,
                ),
            )
            self._seal_case(conn, cid)
        return self.get_case(cid)  # type: ignore[return-value]

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return self._case_row(row) if row else None

    def case_names(self) -> dict[str, tuple[str, str]]:
        """Title and kind of every case, without their data."""
        with self.connect() as conn:
            return {r["id"]: (r["title"], r["kind"]) for r in conn.execute("SELECT id, title, kind FROM cases")}

    def list_cases(self, kind: str | None = None, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q = "SELECT * FROM cases"
        conds: list[str] = []
        params: list[Any] = []
        if kind:
            conds.append("kind = ?")
            params.append(kind)
        if status:
            conds.append("status = ?")
            params.append(status)
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY updated_at DESC LIMIT ?"
        params.append(int(limit))
        with self.connect() as conn:
            rows = conn.execute(q, params).fetchall()
        return [self._case_row(r, include_data=True) for r in rows]

    def case_index(self, *, kind: str | None = None, status: str = "", phase: str = "", owner: str = "", texts: bool = False) -> list[dict[str, Any]]:
        """All cases with what a list needs for sorting, newest change first. ``texts`` adds the words that people search in."""
        fields = "id, title, status, owner, priority_score, created_at, updated_at"
        words = ("hypothesis", "alert_source", "description", "summary", "reported_text", "technique_ids")
        found = ", tags_json, json_extract(data_json, " + ", ".join(f"'$.{w}'" for w in words) + ") AS words" if texts else ""
        conds: list[str] = []
        params: list[Any] = []
        for col, value in (("kind", kind), ("status", status), ("phase", phase)):
            if value:
                conds.append(f"{col} = ?")
                params.append(value)
        if owner:
            conds.append("lower(COALESCE(owner, '')) = lower(?)")
            params.append(owner)
        with self.connect() as conn:
            rows = conn.execute(f"SELECT {fields}{found} FROM cases" + (" WHERE " + " AND ".join(conds) if conds else "") + " ORDER BY updated_at DESC", params).fetchall()
        out = [dict(r) for r in rows]
        for r in out if texts else []:
            listed = lambda x: " ".join(map(str, x)) if isinstance(x, list) else x  # noqa: E731
            r["texts"] = [r["id"], r["title"], r["owner"], listed(json.loads(r.pop("tags_json") or "[]")), *map(listed, json.loads(r.pop("words") or "[]"))]
        return out

    def update_case(self, case_id: str, *, title: str | None = None, status: str | None = None,
                    phase: str | None = None, severity: str | None = None, priority_score: int | None = None,
                    outcome: str | None = None, owner: str | None = None, tags: list[str] | None = None,
                    data: dict[str, Any] | None = None, data_patch: dict[str, Any] | None = None,
                    base: dict[str, Any] | None = None) -> dict[str, Any]:
        """Change a case. With ``data``, pass the ``base`` it was made from to keep edits made meanwhile."""
        def change(existing: dict[str, Any]) -> dict[str, Any]:
            document = existing["data"] if data is None else data if base is None else merge_data(base, data, existing["data"])
            return {
                "title": title, "status": status, "phase": phase, "severity": severity,
                "priority_score": priority_score, "outcome": outcome, "owner": owner, "tags": tags,
                "data": {**document, **(data_patch or {})},
            }
        return self.mutate_case(case_id, change)

    def mutate_case(self, case_id: str, change: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        """Read, change and write a case in one transaction, so nobody else's edit gets lost.

        ``change`` receives the case as stored right now and returns the columns to set.
        """
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            if not row:
                raise KeyError("case not found")
            self._check_seal(conn, case_id)
            before = self._case_row(row)
            changes = change(self._case_row(row))
            if before["status"] == "closed" and changes.get("status") != "open":
                new = changes.get("data") if changes.get("data") is not None else before["data"]
                other = {k for k in {*new, *before["data"]} if new.get(k) != before["data"].get(k)} - _WHILE_CLOSED
                if other or any(changes.get(k) is not None and changes[k] != before.get(k) for k in ("title", "status", "phase", "severity", "priority_score", "outcome", "owner", "tags")):
                    raise case_closed()
            withdrawn = self._withdraw_benign(before, changes, changes.pop("withdraw_benign", ""))
            sets: list[str] = ["updated_at = ?"]
            if withdrawn:
                sets.append("outcome = NULL")
            params: list[Any] = [utcnow()]
            for col in ("title", "status", "phase", "severity", "priority_score", "outcome", "owner"):
                if changes.get(col) is not None:
                    sets.append(f"{col} = ?")
                    params.append(changes[col])
            if changes.get("tags") is not None:
                sets.append("tags_json = ?")
                params.append(json.dumps(changes["tags"]))
            if changes.get("data") is not None:
                sets.append("data_json = ?")
                params.append(json.dumps(changes["data"], default=str))
            conn.execute(f"UPDATE cases SET {', '.join(sets)} WHERE id = ?", [*params, case_id])
            self._seal_case(conn, case_id)
            if withdrawn:
                self._append_audit(conn, "volk", "outcome.withdrawn", "case", case_id, withdrawn)
        return self.get_case(case_id)  # type: ignore[return-value]

    @staticmethod
    def _withdraw_benign(before: dict[str, Any], changes: dict[str, Any], why: str = "") -> dict[str, Any] | None:
        """Take back "benign" when something new speaks against it. A person has to decide again."""
        if before["kind"] != "hunt" or before["outcome"] != "benign_explained" or changes.get("outcome") is not None or changes.get("data") is None:
            return None
        doubts = [why] if why else unaccepted_doubts(changes["data"], before["data"])
        if not doubts:
            return None
        withdrawn = {"outcome": before["outcome"], "at": utcnow(), "reason": " ".join(doubts)}
        changes["data"] = {**changes["data"], "outcome": None, "outcome_withdrawn": withdrawn}
        return withdrawn

    @staticmethod
    def _delete_case_rows(conn: sqlite3.Connection, case_id: str) -> None:
        """Remove a case and every record that belongs to it, leaving the audit log as it is."""
        run_ids = [row["id"] for row in conn.execute("SELECT id FROM runs WHERE case_id = ?", (case_id,)).fetchall()]
        if run_ids:
            marks = ",".join("?" * len(run_ids))
            conn.execute(f"DELETE FROM run_cancellations WHERE run_id IN ({marks})", run_ids)
            conn.execute(f"DELETE FROM run_pauses WHERE run_id IN ({marks})", run_ids)
        for table in ("finding_rechecks", "llm_records", "llm_usage", "detections", "approvals", "notify_deliveries"):
            conn.execute(f"DELETE FROM {table} WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM report_checks WHERE report_id IN (SELECT id FROM reports WHERE case_id = ?)", (case_id,))
        conn.execute("DELETE FROM reports WHERE case_id = ?", (case_id,))
        # A submitted conversation duplicates the case intake. Drafts have no hunt_id.
        conn.execute("DELETE FROM tell_threads WHERE hunt_id = ? AND status = 'reported'", (case_id,))
        conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        # case_entities/evidence/runs/findings/late_results cascade; drop entities no longer referenced anywhere.
        conn.execute("DELETE FROM entities WHERE id NOT IN (SELECT DISTINCT entity_id FROM case_entities)")

    def delete_case(self, case_id: str) -> None:
        with self.transaction():
            with self.connect() as conn:
                self._delete_case_rows(conn, case_id)

    def purge_closed_cases(self, retention_days: int, *, actor: str = "volk", now: datetime | None = None) -> list[dict[str, Any]]:
        """Remove closed cases whose closure is older than the workspace's chosen number of days. Open cases stay."""
        try:
            days = int(retention_days or 0)
        except (TypeError, ValueError):
            return []
        if days <= 0:
            return []
        moment = now or datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        cutoff = moment - timedelta(days=days)
        removed: list[dict[str, Any]] = []
        with self.transaction():
            with self.connect() as conn:
                rows = conn.execute("SELECT id, kind, title, data_json, updated_at FROM cases WHERE status = 'closed'").fetchall()
                for row in rows:
                    try:
                        data = json.loads(row["data_json"] or "{}")
                    except json.JSONDecodeError:
                        data = {}
                    closed_at = parse_ts((data.get("closure") or {}).get("at")) if isinstance(data, dict) else None
                    closed_at = closed_at or parse_ts(row["updated_at"])
                    if closed_at is None:
                        continue
                    if closed_at.tzinfo is None:
                        closed_at = closed_at.replace(tzinfo=timezone.utc)
                    if closed_at > cutoff:
                        continue
                    if conn.execute("SELECT 1 FROM runs WHERE case_id = ? AND status = 'running' LIMIT 1", (row["id"],)).fetchone():
                        continue
                    detail = {"id": row["id"], "kind": row["kind"], "title": row["title"], "closed_at": closed_at.isoformat(), "retention_days": days}
                    self._append_audit(conn, actor, "case.retention_deleted", "case", row["id"], detail)
                    self._delete_case_rows(conn, row["id"])
                    removed.append(detail)
        return removed

    # --------------------------------------------------------------------- runs
    def create_run(self, case_id: str, provider: dict[str, Any] | None, *, run_id: str | None = None) -> dict[str, Any]:
        rid = run_id or new_id("RUN", 8)
        now = utcnow()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._refuse_closed(conn, case_id)
            conn.execute(
                """INSERT INTO runs(id, case_id, provider_id, provider_name, model, status, started_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    rid, case_id, provider.get("id") if provider else None,
                    provider.get("name") if provider else None, provider.get("model") if provider else None,
                    "running", now,
                ),
            )
        return self.get_run(rid)  # type: ignore[return-value]

    def finish_run(self, run_id: str, status: str, data: dict[str, Any] | None = None,
                   usage: dict[str, Any] | None = None, error: str | None = None) -> None:
        existing = self.get_run(run_id)
        if not existing:
            return
        merged_data = dict(existing.get("data") or {})
        if data is not None:
            merged_data = data
        merged_usage = dict(existing.get("usage") or {})
        if usage:
            merged_usage.update(usage)
        with self.connect() as conn:
            conn.execute(
                "UPDATE runs SET status=?, finished_at=?, usage_json=?, error=?, data_json=? WHERE id=?",
                (status, utcnow(), json.dumps(merged_usage), error, json.dumps(merged_data, default=str), run_id),
            )
            conn.execute("DELETE FROM run_pauses WHERE run_id = ?", (run_id,))
            conn.execute("DELETE FROM run_cancellations WHERE run_id = ?", (run_id,))

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["usage"] = json.loads(d.pop("usage_json") or "{}")
        d["data"] = json.loads(d.pop("data_json") or "{}")
        return d

    def list_runs(self, case_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        q = "SELECT * FROM runs"
        params: list[Any] = []
        if case_id:
            q += " WHERE case_id = ?"
            params.append(case_id)
        q += " ORDER BY started_at DESC LIMIT ?"
        params.append(int(limit))
        with self.connect() as conn:
            rows = conn.execute(q, params).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["usage"] = json.loads(d.pop("usage_json") or "{}")
            d["data"] = json.loads(d.pop("data_json") or "{}")
            out.append(d)
        return out

    # -------------------------------------------------------------- run events
    def add_run_event(self, run_id: str, *, stage: str, type: str, title: str, status: str = "info",
                      evidence_id: str | None = None, error: str | None = None,
                      data: dict[str, Any] | None = None) -> dict[str, Any]:
        now = utcnow()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # two threads must not read the same last number
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM run_events WHERE run_id = ?", (run_id,)).fetchone()
            seq = int(row["s"] or 0) + 1
            conn.execute(
                """INSERT INTO run_events(run_id, seq, ts, stage, type, title, status, evidence_id, error, data_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (run_id, seq, now, stage, type, title[:500], status, evidence_id, (error or "")[:2000] or None,
                 json.dumps(data or {}, default=str)),
            )
        return {
            "seq": seq, "ts": now, "stage": stage, "type": type, "title": title[:500],
            "status": status, "evidence_id": evidence_id, "error": error,
        }

    def list_run_events(self, run_id: str, after: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM run_events WHERE run_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                (run_id, max(0, int(after or 0)), max(1, min(int(limit or 1000), 5000))),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d.pop("data_json") or "{}")
            d.pop("id", None)
            d.pop("run_id", None)
            out.append(d)
        return out

    def latest_run_event_seq(self, run_id: str) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM run_events WHERE run_id = ?", (run_id,)).fetchone()
        return int(row["s"] or 0)

    def request_run_cancel(self, run_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO run_cancellations(run_id, requested_at) VALUES (?, ?) ON CONFLICT(run_id) DO NOTHING",
                (run_id, utcnow()),
            )

    def is_run_cancel_requested(self, run_id: str) -> bool:
        with self.connect() as conn:
            row = conn.execute("SELECT 1 FROM run_cancellations WHERE run_id = ?", (run_id,)).fetchone()
        return bool(row)

    def update_run_data(self, run_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_run(run_id)
        if not existing:
            return None
        merged = {**(existing.get("data") or {}), **patch}
        with self.connect() as conn:
            conn.execute("UPDATE runs SET data_json = ? WHERE id = ?", (json.dumps(merged, default=str), run_id))
        return self.get_run(run_id)

    def resumable_running_runs(self) -> list[str]:
        with self.connect() as conn:
            rows = conn.execute("SELECT id, data_json FROM runs WHERE status = 'running'").fetchall()
        out = []
        for row in rows:
            try:
                data = json.loads(row["data_json"] or "{}")
            except ValueError:
                continue
            checkpoint = data.get("checkpoint") if isinstance(data, dict) else None
            if isinstance(data, dict) and isinstance(data.get("run_input"), dict) and isinstance(checkpoint, dict) and checkpoint.get("stage"):
                out.append(row["id"])
        return out

    def mark_interrupted_runs(self, exclude: set[str] | None = None) -> list[str]:
        """Mark runs left in 'running' by a previous process as interrupted. Resumable runs are kept for recovery."""
        exclude = exclude or set()
        now = utcnow()
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM runs WHERE status = 'running'").fetchall()
            ids: list[str] = []
            cases: list[str] = []
            for r in rows:
                rid = r["id"]
                if rid in exclude:
                    continue
                ids.append(rid)
                data = json.loads(r["data_json"] or "{}")
                data["run_outcome"] = "interrupted"
                warnings = list(data.get("warnings") or [])
                warnings.append("Server restarted while the run was in progress; run marked interrupted.")
                data["warnings"] = warnings
                conn.execute(
                    "UPDATE runs SET status = 'interrupted', finished_at = ?, error = ?, data_json = ? WHERE id = ?",
                    (now, "Server restarted while run was in progress", json.dumps(data, default=str), rid),
                )
                seq_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM run_events WHERE run_id = ?", (rid,)).fetchone()
                seq = int(seq_row["s"] or 0) + 1
                conn.execute(
                    """INSERT OR IGNORE INTO run_events(run_id, seq, ts, stage, type, title, status, error, data_json)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (rid, seq, now, "run", "run_interrupted", "Run interrupted by server restart", "failed",
                     "Server restarted while run was in progress", "{}"),
                )
                cases.append(r["case_id"])
        for case_id in dict.fromkeys(cases):
            if (case := self.get_case(case_id)) and case["status"] != "closed":
                self.update_case(case_id, data_patch={"last_run_outcome": "interrupted"})
        return ids

    # ----------------------------------------------------------------- evidence
    def add_evidence(self, case_id: str, *, kind: str, title: str, source: str,
                     query_text: str | None = None, query_language: str | None = None,
                     params: dict[str, Any] | None = None, summary: str | None = None,
                     rows: list[Any] | None = None, row_count: int | None = None,
                     executed_at: str | None = None, metadata: dict[str, Any] | None = None,
                     run_id: str | None = None, evidence_id: str | None = None, copy_of: str | None = None) -> dict[str, Any]:
        """``copy_of`` names the record whose unchanged rows these are: what Volk found in them is taken over instead of searched again."""
        eid = evidence_id or new_id("EV", 8)
        now = executed_at or utcnow()
        rows = rows if rows is not None else []
        row_count = row_count if row_count is not None else len(rows)
        meta = dict(metadata or {})
        if copy_of is None or "injection_warnings" not in meta:
            meta["injection_warnings"] = scan_evidence(title, summary, rows, meta)
        rhash = evidence_hash({
            "id": eid, "case_id": case_id, "run_id": run_id, "kind": kind, "title": title, "source": source,
            "query_text": query_text, "query_language": query_language, "params": params or {}, "summary": summary,
            "rows": rows, "row_count": int(row_count), "executed_at": now, "metadata": meta,
        })
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._refuse_closed(conn, case_id)
            conn.execute(
                """INSERT INTO evidence(id, case_id, run_id, kind, title, source, query_text, query_language, params_json,
                       summary, rows_json, row_count, result_hash, executed_at, metadata_json, hash_version, has_injection_warnings)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    eid, case_id, run_id, kind, title, source, query_text, query_language,
                    json.dumps(params or {}, default=str), summary, json.dumps(rows, default=str),
                    int(row_count), rhash, now, json.dumps(meta, default=str), 2, 1 if meta.get("injection_warnings") else 0,
                ),
            )
            if copy_of is None:
                self._index_entities(conn, case_id, eid, rows, now)
            else:
                conn.execute("INSERT OR IGNORE INTO case_entities(case_id, entity_id, evidence_id, context_json, seen_at) SELECT ?, entity_id, ?, context_json, seen_at FROM case_entities WHERE evidence_id = ?", (case_id, eid, copy_of))
            self._append_audit(conn, "volk", "evidence.recorded", "evidence", eid, {"case_id": case_id, "hash": rhash})
        return self.get_evidence(eid)  # type: ignore[return-value]

    def keep_late_result(self, case_id: str, payload: dict[str, Any], actor: str) -> str:
        """A result that arrived after the case was closed. It stays outside the case until somebody reopens it."""
        lid, raw = new_id("LATE", 8), json.dumps(payload, default=str)
        with self.connect() as conn:
            conn.execute("INSERT INTO late_results(id, case_id, at, by, payload_json) VALUES (?,?,?,?,?)", (lid, case_id, utcnow(), actor, raw))
        self.audit(actor, "result.late", "case", case_id, {"id": lid, "hash": hash_value(json.loads(raw))})
        return lid

    def get_injection_review(self, evidence_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM injection_reviews WHERE evidence_id = ?", (evidence_id,)).fetchone()
        return dict(row) if row else None

    def review_injection_warning(self, evidence_id: str, actor: str, note: str = "") -> dict[str, Any] | None:
        now = utcnow()
        with self.connect() as conn:
            if not conn.execute("SELECT 1 FROM evidence WHERE id = ?", (evidence_id,)).fetchone():
                return None
            conn.execute(
                "INSERT OR IGNORE INTO injection_reviews(evidence_id, reviewed_by, reviewed_at, note) VALUES (?,?,?,?)",
                (evidence_id, actor, now, note[:500]),
            )
            row = conn.execute("SELECT * FROM injection_reviews WHERE evidence_id = ?", (evidence_id,)).fetchone()
        return dict(row) if row else None

    def late_result_hashes(self, case_id: str) -> dict[str, str]:
        with self.connect() as conn:
            rows = conn.execute("SELECT id, payload_json FROM late_results WHERE case_id = ?", (case_id,)).fetchall()
        out = {}
        for r in rows:
            try:
                out[r["id"]] = hash_value(json.loads(r["payload_json"]))
            except ValueError:
                out[r["id"]] = "damaged"
        return out

    def take_late_results(self, case_id: str) -> list[dict[str, Any]]:
        """Hand them over and forget them. Call it in the transaction that adds them to the case."""
        with self.connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM late_results WHERE case_id = ? ORDER BY at, rowid", (case_id,)).fetchall()]
            conn.execute("DELETE FROM late_results WHERE case_id = ?", (case_id,))
        return [{"id": r["id"], "at": r["at"], "by": r["by"], "payload": _loads(r["payload_json"])} for r in rows]

    def _index_entities(self, conn: sqlite3.Connection, case_id: str, evidence_id: str, rows: list[Any], seen_at: str) -> None:
        """Upsert extracted entities and link them to this case/evidence row (same transaction)."""
        for ent in extract_entities_from_rows(rows):
            row = conn.execute(
                "SELECT id FROM entities WHERE type = ? AND value_norm = ?", (ent["type"], ent["value_norm"])
            ).fetchone()
            if row:
                entity_id = int(row["id"])
                conn.execute("UPDATE entities SET value = ?, last_seen = ? WHERE id = ?", (ent["value"], seen_at, entity_id))
            else:
                cur = conn.execute(
                    "INSERT INTO entities(type, value, value_norm, first_seen, last_seen) VALUES (?,?,?,?,?)",
                    (ent["type"], ent["value"], ent["value_norm"], seen_at, seen_at),
                )
                entity_id = int(cur.lastrowid)
            conn.execute(
                """INSERT INTO case_entities(case_id, entity_id, evidence_id, context_json, seen_at)
                   VALUES (?,?,?,?,?) ON CONFLICT(case_id, entity_id, evidence_id) DO UPDATE SET seen_at = excluded.seen_at""",
                (case_id, entity_id, evidence_id, "{}", seen_at),
            )

    def _evidence_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["params"] = json.loads(d.pop("params_json") or "{}")
        d["rows"] = json.loads(d.pop("rows_json") or "[]")
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        return d

    def get_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        return self._evidence_row(row) if row else None

    def find_run_evidence(self, run_id: str, run_key: str) -> dict[str, Any] | None:
        """Evidence already stored for one idempotency key of a run (used when a run is resumed after a restart)."""
        with self.connect() as conn:
            row = conn.execute(
                """SELECT * FROM evidence WHERE run_id = ? AND CASE WHEN json_valid(params_json)
                       THEN json_extract(params_json, '$._run_key') END = ? ORDER BY rowid LIMIT 1""",
                (run_id, run_key),
            ).fetchone()
        return self._evidence_row(row) if row else None

    def list_run_evidence(self, run_id: str) -> list[dict[str, Any]]:
        """Evidence this run stored, in insertion order (for durable run resume)."""
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM evidence WHERE run_id = ? ORDER BY rowid", (run_id,)).fetchall()
        return [self._evidence_row(r) for r in rows]

    def evidence_ids(self, case_id: str) -> list[str]:
        with self.connect() as conn:
            return [r["id"] for r in conn.execute("SELECT id FROM evidence WHERE case_id = ? ORDER BY executed_at, id", (case_id,))]

    def list_evidence(self, case_id: str, include_rows: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? ORDER BY executed_at, id", (case_id,)
            ).fetchall()
        out = [self._evidence_row(r) for r in rows]
        if not include_rows:
            for e in out:
                e["known_bad"], e["bad_rows"] = scan_rows(e["rows"], source_key(e))  # a page without the rows must still show this
                e["rows"] = []
        return out

    def cases_with_active_run(self) -> set[str]:
        with self.connect() as conn:
            return {r["case_id"] for r in conn.execute("SELECT DISTINCT case_id FROM runs WHERE status = 'running'").fetchall()}

    def count_evidence(self, case_id: str) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM evidence WHERE case_id = ?", (case_id,)).fetchone()
        return int(row["n"])

    # --------------------------------------------------------------- detections
    def add_detection(self, data: dict[str, Any], detection_id: str | None = None) -> dict[str, Any]:
        did = detection_id or new_id("DET", 8)
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO detections(id, case_id, type, target_platform, title, language, rule_text, status, summary, validation_json, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    did, data.get("case_id"), data["type"], data.get("target_platform") or "", data["title"],
                    data.get("language") or "", data.get("rule_text") or "", data.get("status") or "draft",
                    data.get("summary") or "", json.dumps(data.get("validation") or {}), now, now,
                ),
            )
        return self.get_detection(did)  # type: ignore[return-value]

    def _detection_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["validation"] = json.loads(d.pop("validation_json") or "{}")
        return d

    def get_detection(self, detection_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM detections WHERE id = ?", (detection_id,)).fetchone()
        return self._detection_row(row) if row else None

    def list_detections(self, case_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM detections"
        conds: list[str] = []
        params: list[Any] = []
        if case_id:
            conds.append("case_id = ?")
            params.append(case_id)
        if status:
            conds.append("status = ?")
            params.append(status)
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY updated_at DESC"
        with self.connect() as conn:
            rows = conn.execute(q, params).fetchall()
        return [self._detection_row(r) for r in rows]

    def page_detections(self, *, status: str = "", kind: str = "", q: str = "", case_id: str = "", page: int = 1, page_size: int = 50, rules: bool = False) -> dict[str, Any]:
        """Detections of all cases, newest change first. The rule text comes only when asked for, because it is long."""
        page, page_size = max(1, page), max(1, min(page_size, 200))
        conds: list[str] = []
        params: list[Any] = []
        if status == "awaiting_review":
            conds.append("d.status IN ('draft', 'in_review')")
        elif status:
            conds.append("d.status = ?")
            params.append(status)
        for sql, value in (("d.type = ?", kind), ("d.case_id = ?", case_id)):
            if value:
                conds.append(sql)
                params.append(value)
        if q:
            like = f"%{self._like_escape(q.lower())}%"
            conds.append("(lower(d.title) LIKE ? ESCAPE '\\' OR lower(COALESCE(d.summary, '')) LIKE ? ESCAPE '\\' OR lower(COALESCE(c.title, '')) LIKE ? ESCAPE '\\')")
            params += [like] * 3
        source = "FROM detections d LEFT JOIN cases c ON c.id = d.case_id" + (f" WHERE {' AND '.join(conds)}" if conds else "")
        columns = "d.id, d.case_id, d.type, d.target_platform, d.title, d.language, d.status, d.summary, d.validation_json, d.created_at, d.updated_at" + (", d.rule_text" if rules else "")
        with self.connect() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) AS n {source}", params).fetchone()["n"])
            rows = conn.execute(f"SELECT {columns}, COALESCE(c.title, '') AS case_title, COALESCE(c.kind, '') AS case_kind {source} ORDER BY d.updated_at DESC, d.id LIMIT ? OFFSET ?",
                                [*params, page_size, (page - 1) * page_size]).fetchall()
        return {"detections": [self._detection_row(r) for r in rows], "total": total, "page": page, "page_size": page_size, "pages": max(1, (total + page_size - 1) // page_size)}

    def update_detection(self, detection_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        existing = self.get_detection(detection_id)
        if not existing:
            raise KeyError("detection not found")
        fields = {"type", "target_platform", "title", "language", "rule_text", "status", "summary"}
        sets: list[str] = ["updated_at = ?"]
        params: list[Any] = [utcnow()]
        for k in fields:
            if k in patch:
                sets.append(f"{k} = ?")
                params.append(patch[k])
        if "validation" in patch:
            sets.append("validation_json = ?")
            params.append(json.dumps(patch["validation"]))
        params.append(detection_id)
        with self.connect() as conn:
            conn.execute(f"UPDATE detections SET {', '.join(sets)} WHERE id = ?", params)
        return self.get_detection(detection_id)  # type: ignore[return-value]

    # ----------------------------------------------------------------- findings
    @staticmethod
    def _finding_from_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        d["technique_ids"] = json.loads(d.pop("technique_ids_json", None) or "[]")
        d["evidence_ids"] = json.loads(d.pop("evidence_ids_json", None) or "[]")
        d["entities"] = json.loads(d.pop("entities_json", None) or "[]")
        d["iocs"] = json.loads(d.pop("iocs_json", None) or "[]")
        d["counter_evidence_ids"] = json.loads(d.pop("counter_evidence_ids_json", None) or "[]")
        d["confidence_rationale"] = d.get("confidence_rationale") or ""
        d["alternative_explanations"] = json.loads(d.pop("alternative_explanations_json", None) or "[]")
        d["evidence_quotes"] = json.loads(d.pop("evidence_quotes_json", None) or "[]")
        d["previous_triage"] = json.loads(d.pop("previous_triage_json", None) or "{}")
        d["not_reproduced_in"] = d.get("not_reproduced_in") or ""
        d["human_disposition"] = d.get("human_disposition") or ""
        d["triage_reason"] = d.get("triage_reason") or ""
        d["triaged_by"] = d.get("triaged_by") or ""
        d["triaged_at"] = d.get("triaged_at") or ""
        return d

    def replace_case_findings(self, case_id: str, run_id: str | None, findings: list[dict[str, Any]],
                              source: str = "model") -> list[dict[str, Any]]:
        """Store a run's findings without losing earlier ones.

        Models number findings afresh on every run, so ``local_id`` says nothing about
        identity; see ``pair_findings``. A finding keeps its triage only if the facts the
        person judged are unchanged and the cited evidence says nothing new. Findings missing
        from this run stay stored if a person triaged them, or if they were confirmed,
        suspected or of high severity: silence in a later run does not resolve them.
        """
        now = utcnow()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # a triage saved meanwhile must not be lost
            self._refuse_closed(conn, case_id)
            self._check_seal(conn, case_id)
            # What a person recorded is not the run's to change, pair or remove.
            existing = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE case_id = ? AND source != 'analyst'", (case_id,)).fetchall()]
            unmatched = list(existing)
            out: list[dict[str, Any]] = []
            findings = [f for f in findings or [] if isinstance(f, dict)]

            def observed(ids: list[str]) -> tuple[list[set[tuple[str, str]]], int]:
                facts_seen: list[set[tuple[str, str]]] = []
                volume = 0
                for eid in ids:
                    ev = conn.execute("SELECT kind, rows_json, row_count FROM evidence WHERE id = ?", (eid,)).fetchone()
                    if ev:
                        rows = json.loads(ev["rows_json"] or "[]")
                        facts_seen += [_row_facts(ev["kind"], r) for r in rows]
                        volume += max(len(rows), int(ev["row_count"] or 0))
                return facts_seen, volume

            for i, (f, prev) in enumerate(zip(findings, pair_findings(existing, findings))):
                local_id = str(f.get("id") or f"F{i + 1}")
                facts = _finding_facts(f.get("title"), f.get("technique_ids"), f.get("entities"), f.get("iocs"))
                keep_triage = False
                earlier: dict[str, Any] = {}
                handed_to = ""
                if prev:
                    unmatched.remove(prev)
                    conn.execute("DELETE FROM findings WHERE id = ?", (prev["id"],))
                    same_facts = _stored_facts(prev) == facts
                    same_risk = _SEVERITY_RANK.get(str(f.get("severity") or "medium").lower(), 2) <= _SEVERITY_RANK.get(prev["severity"], 2)
                    rated_up = _STATUS_RANK.get(str(f.get("status") or "").lower(), 0) > _STATUS_RANK.get(prev["ai_status"], 0)
                    unchanged = same_facts and same_risk and not rated_up
                    more = False
                    judged = json.loads(prev.get("triage_evidence_ids_json") or "[]") or json.loads(prev.get("evidence_ids_json") or "[]")
                    if unchanged and (prev.get("human_disposition") or prev["handed_to"]):
                        # Compared with what the person saw, so slow growth over many runs still counts.
                        known = {*judged, *json.loads(prev.get("evidence_ids_json") or "[]")}
                        new_ids = [str(x) for x in (f.get("evidence_ids") or []) if str(x) not in known]
                        (new_rows, new_volume), (old_rows, old_volume) = observed(new_ids), observed(judged)
                        more = _much_more(new_volume, old_volume)
                        unchanged = not more and _says_nothing_new(new_rows, old_rows)
                    # Only a person can take back a confirmation. What the incident does not have yet waits in the hunt again.
                    keep_triage, handed_to = unchanged or prev.get("human_disposition") == "true_positive", prev["handed_to"] if unchanged else ""
                    earlier = json.loads(prev.get("previous_triage_json") or "{}")
                    if prev.get("human_disposition") and not keep_triage:
                        why = "its title, techniques, hosts or indicators changed" if not same_facts else "its severity went up" if not same_risk else f"the AI now rates it {f.get('status')}" if rated_up else "there are far more events than before" if more else "the new evidence shows something the earlier evidence did not"
                        earlier = {"disposition": prev["human_disposition"], "reason": prev.get("triage_reason") or "", "by": prev.get("triaged_by") or "",
                                   "at": prev.get("triaged_at") or "", "reopened_because": why, "run_id": run_id or ""}
                triage = prev if prev and keep_triage else {}
                fid = (prev or {}).get("id") or new_id("FND", 8)
                technique_ids = [str(x) for x in (f.get("technique_ids") or [])][:20]
                evidence_ids = [str(x) for x in (f.get("evidence_ids") or [])][:MAX_NAMES]
                entities = [e for e in (f.get("entities") or []) if isinstance(e, dict)][:MAX_NAMES]
                iocs = [x for x in (f.get("iocs") or []) if isinstance(x, dict)][:MAX_NAMES]
                counter_ids = [str(x) for x in (f.get("counter_evidence_ids") or [])][:MAX_NAMES]
                confidence_rationale = str(f.get("confidence_rationale") or "")[:2000]
                alternatives = [str(x)[:500] for x in (f.get("alternative_explanations") or [])][:10]
                quotes = [q for q in (f.get("evidence_quotes") or []) if isinstance(q, dict)][:40]
                row = {
                    "id": fid, "case_id": case_id, "run_id": run_id, "local_id": local_id,
                    "title": str(f.get("title") or "Untitled finding")[:500],
                    "severity": str(f.get("severity") or "medium").lower(),
                    "confidence": str(f.get("confidence") or "low").lower(),
                    "ai_status": str(f.get("status") or "inconclusive").lower(),
                    "summary": str(f.get("summary") or ""),
                    "technique_ids_json": json.dumps(technique_ids),
                    "evidence_ids_json": json.dumps(evidence_ids),
                    "entities_json": json.dumps(entities, default=str),
                    "iocs_json": json.dumps(iocs, default=str),
                    "counter_evidence_ids_json": json.dumps(counter_ids),
                    "confidence_rationale": confidence_rationale,
                    "alternative_explanations_json": json.dumps(alternatives, default=str),
                    "evidence_quotes_json": json.dumps(quotes, default=str),
                    "previous_triage_json": json.dumps(earlier), "not_reproduced_in": "",
                    "human_disposition": triage.get("human_disposition") or "",
                    "triage_reason": triage.get("triage_reason") or "",
                    "triaged_by": triage.get("triaged_by") or "",
                    "triaged_at": triage.get("triaged_at") or "",
                    "triage_evidence_ids_json": json.dumps(judged) if triage.get("human_disposition") or handed_to else "[]",
                    "handed_to": handed_to, "decided_in": triage.get("decided_in") or "",
                    "source": "analyst" if run_id is None and f.get("source") == "analyst" else str(f.get("_generator") or source or "model")[:40],
                    "created_at": (prev or {}).get("created_at") or now,
                    "updated_at": now,
                }
                conn.execute(
                    """INSERT INTO findings(id, case_id, run_id, local_id, title, severity, confidence, ai_status, summary,
                           technique_ids_json, evidence_ids_json, entities_json, iocs_json, counter_evidence_ids_json,
                           confidence_rationale, alternative_explanations_json, evidence_quotes_json, human_disposition,
                           triage_reason, triaged_by, triaged_at, source, created_at, updated_at, previous_triage_json, not_reproduced_in, triage_evidence_ids_json, handed_to, decided_in)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (row["id"], row["case_id"], row["run_id"], row["local_id"], row["title"], row["severity"],
                     row["confidence"], row["ai_status"], row["summary"], row["technique_ids_json"],
                     row["evidence_ids_json"], row["entities_json"], row["iocs_json"], row["counter_evidence_ids_json"],
                     row["confidence_rationale"], row["alternative_explanations_json"], row["evidence_quotes_json"],
                     row["human_disposition"], row["triage_reason"], row["triaged_by"], row["triaged_at"], row["source"],
                     row["created_at"], row["updated_at"], row["previous_triage_json"], row["not_reproduced_in"], row["triage_evidence_ids_json"], row["handed_to"], row["decided_in"]),
                )
                out.append(row)
            for r in unmatched:
                if r.get("human_disposition") or (r.get("ai_status") != "ruled_out" and (r.get("ai_status") in ("confirmed", "suspected") or r.get("severity") in ("critical", "high"))):
                    # Free the F-number for this run; the stable ID is what identifies it.
                    conn.execute("UPDATE findings SET local_id = ?, not_reproduced_in = ? WHERE id = ?", (f"K-{r['id'][-4:]}", run_id or "", r["id"]))
                else:
                    conn.execute("DELETE FROM findings WHERE id = ?", (r["id"],))
            self._seal_case(conn, case_id)
        return [self._finding_from_row(r) for r in out]

    def add_case_finding(self, case_id: str, finding: dict[str, Any]) -> dict[str, Any]:
        """Store one finding that a person recorded."""
        now, fid = utcnow(), new_id("FND", 8)
        row = {
            "id": fid, "case_id": case_id, "local_id": f"A-{fid[-4:]}", "title": finding["title"], "severity": finding["severity"], "confidence": finding["confidence"],
            "ai_status": finding["status"], "summary": finding["summary"], "evidence_ids_json": json.dumps(finding["evidence_ids"]), "entities_json": json.dumps(finding["entities"]),
            "evidence_quotes_json": json.dumps(finding["evidence_quotes"], ensure_ascii=False), "confidence_rationale": finding["confidence_rationale"], "source": "analyst", "created_at": now, "updated_at": now,
        }
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._refuse_closed(conn, case_id)
            self._check_seal(conn, case_id)
            conn.execute(f"INSERT INTO findings({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
            self._seal_case(conn, case_id)
        return self.get_finding(fid)  # type: ignore[return-value]

    def list_case_findings(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM findings WHERE case_id = ? ORDER BY created_at, id", (case_id,)).fetchall()
        return [self._finding_from_row(r) for r in rows]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """SELECT f.*, c.title AS case_title, c.kind AS case_kind
                   FROM findings f LEFT JOIN cases c ON c.id = f.case_id WHERE f.id = ?""",
                (finding_id,),
            ).fetchone()
        return self._finding_from_row(row) if row else None

    def list_findings(self, *, severity: str | None = None, ai_status: str | None = None,
                      disposition: str | None = None, technique: str | None = None,
                      entity: str | None = None, case_id: str | None = None, q: str = "",
                      page: int = 1, page_size: int = 50, sort: str = "") -> dict[str, Any]:
        page = max(1, int(page or 1))
        page_size = max(1, min(int(page_size or 50), 500))
        conds: list[str] = []
        params: list[Any] = []
        if severity:
            conds.append("f.severity = ?")
            params.append(severity.lower())
        if ai_status:
            conds.append("f.ai_status = ?")
            params.append(ai_status.lower())
        if disposition:
            if disposition.lower() == "untriaged":
                conds.append(f"COALESCE(f.human_disposition, '') = '' AND {NOT_HANDED_OVER} AND EXISTS (SELECT 1 FROM cases o WHERE o.id = f.case_id AND o.status = 'open')")
            else:
                conds.append("COALESCE(f.human_disposition, '') = ?")
                params.append(disposition.lower())
        if technique:
            conds.append("EXISTS (SELECT 1 FROM json_each(f.technique_ids_json) WHERE value IN (?, ?) COLLATE NOCASE)")
            params.extend([technique.strip().upper(), current_technique(technique)])
        if entity:
            conds.append("(EXISTS (SELECT 1 FROM json_each(f.entities_json) je WHERE json_extract(je.value, '$.value') = ? COLLATE NOCASE) "
                         "OR EXISTS (SELECT 1 FROM json_each(f.iocs_json) ji WHERE json_extract(ji.value, '$.value') = ? COLLATE NOCASE))")
            params.extend([entity, entity])
        if case_id:
            conds.append("f.case_id = ?")
            params.append(case_id)
        if q:
            like = f"%{self._like_escape(q.lower())}%"
            conds.append("(lower(f.title) LIKE ? ESCAPE '\\' OR lower(f.summary) LIKE ? ESCAPE '\\' "
                         "OR lower(f.technique_ids_json) LIKE ? ESCAPE '\\' OR lower(f.technique_ids_json) LIKE ? ESCAPE '\\' OR lower(f.entities_json) LIKE ? ESCAPE '\\' "
                         "OR lower(COALESCE(f.human_disposition,'')) LIKE ? ESCAPE '\\')")
            params.extend([like, like, like, f"%{self._like_escape(current_technique(q).lower())}%", like, like])
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        with self.connect() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) AS n FROM findings f{where}", params).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT f.*, c.title AS case_title, c.kind AS case_kind, c.status AS case_status
                    FROM findings f LEFT JOIN cases c ON c.id = f.case_id{where}
                    ORDER BY {"CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, " if sort == "severity" else ""}f.updated_at DESC, f.id LIMIT ? OFFSET ?""",
                params + [page_size, (page - 1) * page_size],
            ).fetchall()
        findings = [self._finding_from_row(r) for r in rows]
        return {
            "findings": findings, "total": total, "page": page, "page_size": page_size,
            "pages": max(1, (total + page_size - 1) // page_size),
        }

    def triage_finding(self, finding_id: str, *, disposition: str, reason: str, actor: str) -> dict[str, Any] | None:
        now = utcnow()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if owner := conn.execute("SELECT case_id FROM findings WHERE id = ?", (finding_id,)).fetchone():
                self._refuse_closed(conn, owner["case_id"])
                self._check_seal(conn, owner["case_id"])
            cur = conn.execute(
                "UPDATE findings SET decided_in = '', triage_evidence_ids_json = evidence_ids_json, human_disposition = ?, triage_reason = ?, triaged_by = ?, triaged_at = ?, updated_at = ? WHERE id = ?",
                (disposition, reason, actor, now, now, finding_id),
            )
            if cur.rowcount == 0:
                return None
            self._seal_case(conn, conn.execute("SELECT case_id FROM findings WHERE id = ?", (finding_id,)).fetchone()["case_id"])
        return self.get_finding(finding_id)

    def hand_over_finding(self, old: dict[str, Any], new_id_: str, hunt_id: str, incident_id: str) -> None:
        """Link the finding of a hunt with its copy in the incident. A decision goes along, so nobody has to make it twice."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._check_seal(conn, hunt_id)
            conn.execute("UPDATE findings SET handed_to = ?, triage_evidence_ids_json = evidence_ids_json WHERE id = ? AND case_id = ?", (incident_id, old.get("finding_id") or "", hunt_id))
            if old.get("human_disposition"):
                conn.execute("UPDATE findings SET triage_evidence_ids_json = evidence_ids_json, human_disposition = ?, triage_reason = ?, triaged_by = ?, triaged_at = ?, decided_in = ? WHERE id = ?",
                             (old["human_disposition"], old.get("triage_reason") or "", old.get("triaged_by") or "", old.get("triaged_at") or "", hunt_id, new_id_))
            for case_id in (hunt_id, incident_id):
                self._seal_case(conn, case_id)

    # ------------------------------------------------------- finding rechecks
    @staticmethod
    def _recheck_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        d["evidence_ids"] = json.loads(d.pop("evidence_ids_json", None) or "[]")
        d["results"] = json.loads(d.pop("results_json", None) or "[]")
        d["recurrence"] = json.loads(d.pop("recurrence_json", None) or "{}")
        return d

    def add_finding_recheck(self, finding_id: str, case_id: str, *, verdict: str, time_range: str,
                            query_count: int, evidence_ids: list[str], results: list[dict[str, Any]],
                            actor: str, note: str = "", recurrence: dict[str, Any] | None = None) -> dict[str, Any]:
        rid = new_id("RCK", 8)
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO finding_rechecks(id, finding_id, case_id, ts, actor, time_range, verdict, query_count,
                       evidence_ids_json, results_json, recurrence_json, note)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (rid, finding_id, case_id, now, actor, time_range, verdict, int(query_count),
                 json.dumps(evidence_ids), json.dumps(results, default=str), json.dumps(recurrence or {}, default=str), note[:1000]),
            )
            row = conn.execute("SELECT * FROM finding_rechecks WHERE id = ?", (rid,)).fetchone()
        return self._recheck_row(row)

    def list_finding_rechecks(self, finding_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM finding_rechecks WHERE finding_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
                (finding_id, max(1, min(int(limit or 50), 200))),
            ).fetchall()
        return [self._recheck_row(r) for r in rows]

    def list_all_finding_rechecks(self, finding_id: str) -> list[dict[str, Any]]:
        """Every recheck of one finding, for a complete archive read. The page still uses the bounded list above."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM finding_rechecks WHERE finding_id = ? ORDER BY ts DESC, id DESC",
                (finding_id,),
            ).fetchall()
        return [self._recheck_row(r) for r in rows]

    # ---------------------------------------------------------------- approvals
    def add_approval(self, data: dict[str, Any], approval_id: str | None = None) -> dict[str, Any]:
        aid = approval_id or new_id("APR", 8)
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO approvals(id, case_id, kind, requested_by, decided_by, status, note, created_at, decided_at, metadata_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    aid, data.get("case_id"), data["kind"], data.get("requested_by"), data.get("decided_by"),
                    data.get("status") or "pending", data.get("note") or "", utcnow(), data.get("decided_at"),
                    json.dumps(data.get("metadata") or {}),
                ),
            )
        return self.get_approval(aid)  # type: ignore[return-value]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        return d

    def list_approvals(self, case_id: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if case_id:
                rows = conn.execute("SELECT * FROM approvals WHERE case_id = ? ORDER BY created_at DESC", (case_id,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM approvals ORDER BY created_at DESC LIMIT 100").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
            out.append(d)
        return out

    # --------------------------------------------------------------- LLM usage
    def add_llm_usage(self, *, case_id: str, run_id: str | None, provider: dict[str, Any] | None,
                      stage: str, usage: dict[str, Any]) -> dict[str, Any]:
        """Record one model call's token usage in the local ledger."""
        def _int(value: Any) -> int:
            try:
                return max(0, int(value or 0))
            except (TypeError, ValueError):
                return 0

        input_tokens = _int(usage.get("input_tokens"))
        output_tokens = _int(usage.get("output_tokens"))
        total_tokens = input_tokens + output_tokens
        estimated = bool(usage.get("estimated"))
        model = str(usage.get("model") or (provider or {}).get("model") or "")
        provider_name = str(usage.get("provider_name") or (provider or {}).get("name") or (provider or {}).get("kind") or "")
        provider_id = usage.get("provider_id") if usage.get("provider_id") is not None else (provider or {}).get("id")
        now = utcnow()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO llm_usage(ts, case_id, run_id, provider_id, provider_name, model, stage,
                       input_tokens, output_tokens, total_tokens, estimated)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (now, case_id, run_id, provider_id, provider_name, model, stage,
                 input_tokens, output_tokens, total_tokens, 1 if estimated else 0),
            )
            rid = int(cur.lastrowid)
        return {
            "id": rid, "ts": now, "case_id": case_id, "run_id": run_id, "provider_id": provider_id,
            "provider_name": provider_name, "model": model, "stage": stage,
            "input_tokens": input_tokens, "output_tokens": output_tokens,
            "total_tokens": total_tokens, "estimated": estimated,
        }

    @staticmethod
    def _usage_agg(rows: list[dict[str, Any]]) -> dict[str, int]:
        return {
            "calls": len(rows),
            "input_tokens": sum(int(r.get("input_tokens") or 0) for r in rows),
            "output_tokens": sum(int(r.get("output_tokens") or 0) for r in rows),
            "total_tokens": sum(int(r.get("total_tokens") or 0) for r in rows),
            "estimated_calls": sum(1 for r in rows if r.get("estimated")),
            "estimated_tokens": sum(int(r.get("total_tokens") or 0) for r in rows if r.get("estimated")),
        }

    def usage_summary(self, days: int = 30) -> dict[str, Any]:
        """Aggregate the token ledger all-time, today and over the last ``days``."""
        days = max(1, min(int(days or 30), 366))
        today = utcnow()[:10]
        cutoff = (datetime.now(timezone.utc).date() - timedelta(days=days - 1)).isoformat()
        with self.connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM llm_usage ORDER BY ts, id").fetchall()]
            titles = {r["id"]: r["title"] for r in conn.execute("SELECT id, title FROM cases").fetchall()}

        def bucket(key_fn) -> list[dict[str, Any]]:
            groups: dict[Any, list[dict[str, Any]]] = {}
            for r in rows:
                groups.setdefault(key_fn(r), []).append(r)
            return groups

        recent = [r for r in rows if str(r.get("ts") or "")[:10] >= cutoff]
        by_day = []
        for day in sorted({str(r["ts"])[:10] for r in recent}):
            agg = self._usage_agg([r for r in recent if str(r["ts"])[:10] == day])
            by_day.append({"day": day, **agg})
        by_model = [
            {"provider_name": k[0], "model": k[1], **self._usage_agg(v)}
            for k, v in bucket(lambda r: (r.get("provider_name") or "", r.get("model") or "")).items()
        ]
        by_provider = [
            {"provider_name": k, **self._usage_agg(v)}
            for k, v in bucket(lambda r: r.get("provider_name") or "").items()
        ]
        by_case_rows = bucket(lambda r: r.get("case_id") or "")
        by_case = [
            {"case_id": k, "case_title": titles.get(k, ""), **self._usage_agg(v)}
            for k, v in by_case_rows.items()
        ]
        by_stage = [
            {"stage": k, **self._usage_agg(v)}
            for k, v in bucket(lambda r: r.get("stage") or "").items()
        ]
        by_model.sort(key=lambda x: -x["total_tokens"])
        by_provider.sort(key=lambda x: -x["total_tokens"])
        by_case.sort(key=lambda x: -x["total_tokens"])
        by_stage.sort(key=lambda x: x["stage"])
        return {
            "days": days,
            "totals": self._usage_agg(rows),
            "today": self._usage_agg([r for r in rows if str(r.get("ts") or "")[:10] == today]),
            "by_day": by_day,
            "by_model": by_model,
            "by_provider": by_provider,
            "by_case": by_case[:50],
            "by_stage": by_stage,
        }

    def usage_for_case(self, case_id: str) -> dict[str, Any]:
        with self.connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM llm_usage WHERE case_id = ? ORDER BY ts, id", (case_id,)).fetchall()]
        by_stage: dict[str, list[dict[str, Any]]] = {}
        by_model: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            by_stage.setdefault(r.get("stage") or "", []).append(r)
            by_model.setdefault(r.get("model") or "", []).append(r)
        return {
            "case_id": case_id,
            "totals": self._usage_agg(rows),
            "by_stage": [{"stage": k, **self._usage_agg(v)} for k, v in sorted(by_stage.items())],
            "by_model": [{"model": k, **self._usage_agg(v)} for k, v in by_model.items()],
            "recent": rows[-20:],
        }

    # ---------------------------------------------------------------- entities
    @staticmethod
    def _like_escape(value: str) -> str:
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def _entity_filters(self, entity_type: str | None, q: str) -> tuple[str, list[Any]]:
        conds: list[str] = []
        params: list[Any] = []
        if entity_type:
            conds.append("e.type = ?")
            params.append(entity_type)
        if q:
            conds.append("e.value_norm LIKE ? ESCAPE '\\'")
            params.append(f"%{self._like_escape(q.lower())}%")
        return ((" WHERE " + " AND ".join(conds)) if conds else ""), params

    def count_entities(self, *, entity_type: str | None = None, q: str = "") -> int:
        where, params = self._entity_filters(entity_type, q)
        with self.connect() as conn:
            row = conn.execute(f"SELECT COUNT(*) AS n FROM entities e{where}", params).fetchone()
        return int(row["n"])

    def list_entities(self, *, entity_type: str | None = None, q: str = "", limit: int = 100,
                      page: int | None = None, page_size: int | None = None, sort: str = "case_count") -> list[dict[str, Any]]:
        sort_map = {
            "case_count": "case_count DESC, e.last_seen DESC, e.value COLLATE NOCASE",
            "last_seen": "e.last_seen DESC, case_count DESC, e.value COLLATE NOCASE",
            "first_seen": "e.first_seen DESC, e.value COLLATE NOCASE",
            "value": "e.value COLLATE NOCASE, e.type",
        }
        order = sort_map.get(sort or "case_count", sort_map["case_count"])
        if page is not None or page_size is not None:
            ps = max(1, min(int(page_size or 50), 500))
            pg = max(1, int(page or 1))
            offset = (pg - 1) * ps
        else:
            ps = max(1, min(int(limit or 100), 500))
            offset = 0
        where, params = self._entity_filters(entity_type, q)
        sql = f"""SELECT e.id, e.type, e.value, e.value_norm, e.first_seen, e.last_seen,
                         COUNT(DISTINCT ce.case_id) AS case_count,
                         COUNT(DISTINCT ce.evidence_id) AS evidence_count
                  FROM entities e JOIN case_entities ce ON ce.entity_id = e.id{where}
                  GROUP BY e.id ORDER BY {order} LIMIT ? OFFSET ?"""
        with self.connect() as conn:
            rows = [dict(r) for r in conn.execute(sql, params + [ps, offset]).fetchall()]
            if rows:
                ids = [int(r["id"]) for r in rows]
                marks = ",".join("?" for _ in ids)
                links = conn.execute(
                    f"""SELECT DISTINCT ce.entity_id, c.id AS case_id, c.title, c.kind, c.status
                        FROM case_entities ce JOIN cases c ON c.id = ce.case_id
                        WHERE ce.entity_id IN ({marks}) ORDER BY c.updated_at DESC, c.id""",
                    ids,
                ).fetchall()
                by_entity: dict[int, list[dict[str, Any]]] = {}
                for l in links:
                    by_entity.setdefault(int(l["entity_id"]), []).append({
                        "case_id": l["case_id"], "title": l["title"], "kind": l["kind"], "status": l["status"],
                    })
                for r in rows:
                    r["cases"] = by_entity.get(int(r["id"]), [])
            else:
                rows = []
        return rows

    def get_entity(self, entity_type: str, value: str) -> dict[str, Any] | None:
        norm = (value or "").strip().lower()
        if not norm:
            return None
        with self.connect() as conn:
            base = conn.execute(
                "SELECT id, type, value, value_norm, first_seen, last_seen FROM entities WHERE type = ? AND value_norm = ?",
                (entity_type, norm),
            ).fetchone()
            if not base:
                return None
            links = conn.execute(
                """SELECT ce.case_id, c.title AS case_title, c.kind AS case_kind, c.status AS case_status,
                          ce.evidence_id, ev.title AS evidence_title, ev.kind AS evidence_kind,
                          ev.executed_at, ev.source, ce.seen_at
                   FROM case_entities ce
                   JOIN cases c ON c.id = ce.case_id
                   LEFT JOIN evidence ev ON ev.id = ce.evidence_id
                   WHERE ce.entity_id = ?
                   ORDER BY ce.seen_at DESC, ce.case_id""",
                (int(base["id"]),),
            ).fetchall()
        entity = dict(base)
        cases: dict[str, dict[str, Any]] = {}
        for link in links:
            cid = link["case_id"]
            entry = cases.setdefault(cid, {
                "case_id": cid, "title": link["case_title"], "kind": link["case_kind"],
                "status": link["case_status"], "evidence": [],
            })
            if link["evidence_id"]:
                entry["evidence"].append({
                    "evidence_id": link["evidence_id"], "title": link["evidence_title"],
                    "kind": link["evidence_kind"], "executed_at": link["executed_at"],
                    "source": link["source"], "seen_at": link["seen_at"],
                })
        case_list = list(cases.values())
        return {
            "entity": entity,
            "cases": case_list,
            "case_count": len(case_list),
            "evidence_count": sum(len(c["evidence"]) for c in case_list),
        }

    def known_identifiers(self, limit: int = 20000) -> list[tuple[str, str]]:
        """Hosts, users and mail addresses seen in any stored evidence, newest first."""
        with self.connect() as conn:
            rows = conn.execute("SELECT type, value FROM entities WHERE type IN ('host', 'user', 'email') ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        return [(r["type"], r["value"]) for r in rows]

    def list_case_entities(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """SELECT e.type, e.value, e.value_norm, COUNT(DISTINCT ce.evidence_id) AS evidence_count,
                          MAX(ce.seen_at) AS last_seen
                   FROM case_entities ce JOIN entities e ON e.id = ce.entity_id
                   WHERE ce.case_id = ?
                   GROUP BY e.id ORDER BY e.type, e.value COLLATE NOCASE""",
                (case_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------------- search
    def search(self, q: str, limit: int = 8) -> dict[str, Any]:
        """Workspace-wide substring search over IDs, titles and entity values."""
        limit = max(1, min(int(limit or 8), 25))
        query = (q or "").strip()
        out: dict[str, Any] = {
            "q": query, "cases": [], "findings": [], "evidence": [], "entities": [], "detections": [],
        }
        if not query:
            return out
        like = f"%{self._like_escape(query.lower())}%"
        with self.connect() as conn:
            out["cases"] = [dict(r) for r in conn.execute(
                """SELECT id, title, kind, status FROM cases
                   WHERE lower(id) LIKE ? ESCAPE '\\' OR lower(title) LIKE ? ESCAPE '\\'
                   ORDER BY updated_at DESC LIMIT ?""",
                (like, like, limit),
            ).fetchall()]
            out["findings"] = [dict(r) for r in conn.execute(
                """SELECT f.id, f.title, f.severity, f.case_id, c.kind AS case_kind
                   FROM findings f LEFT JOIN cases c ON c.id = f.case_id
                   WHERE lower(f.id) LIKE ? ESCAPE '\\' OR lower(f.local_id) LIKE ? ESCAPE '\\'
                      OR lower(f.title) LIKE ? ESCAPE '\\'
                   ORDER BY f.updated_at DESC LIMIT ?""",
                (like, like, like, limit),
            ).fetchall()]
            out["evidence"] = [dict(r) for r in conn.execute(
                """SELECT e.id, e.title, e.case_id, c.kind AS case_kind
                   FROM evidence e LEFT JOIN cases c ON c.id = e.case_id
                   WHERE lower(e.id) LIKE ? ESCAPE '\\' OR lower(e.title) LIKE ? ESCAPE '\\'
                   ORDER BY e.executed_at DESC LIMIT ?""",
                (like, like, limit),
            ).fetchall()]
            out["entities"] = [dict(r) for r in conn.execute(
                """SELECT e.type, e.value, COUNT(DISTINCT ce.case_id) AS case_count
                   FROM entities e JOIN case_entities ce ON ce.entity_id = e.id
                   WHERE e.value_norm LIKE ? ESCAPE '\\'
                   GROUP BY e.id ORDER BY case_count DESC, e.last_seen DESC, e.value COLLATE NOCASE LIMIT ?""",
                (like, limit),
            ).fetchall()]
            out["detections"] = [dict(r) for r in conn.execute(
                """SELECT id, title, case_id FROM detections
                   WHERE lower(id) LIKE ? ESCAPE '\\' OR lower(title) LIKE ? ESCAPE '\\'
                   ORDER BY updated_at DESC LIMIT ?""",
                (like, like, limit),
            ).fetchall()]
        return out

    # ------------------------------------------------------------- LLM records
    def add_llm_record(self, *, case_id: str | None, run_id: str | None, stage: str, provider_name: str,
                       model: str, request_text: str, response_text: str,
                       input_tokens: int = 0, output_tokens: int = 0, duration_ms: int = 0) -> dict[str, Any]:
        """Store an encrypted copy of a model request/response when recording is enabled."""
        rid = new_id("LLM", 10)
        now = utcnow()
        req_enc = self.box.encrypt(request_text)
        resp_enc = self.box.encrypt(response_text)
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO llm_records(id, ts, case_id, run_id, stage, provider_name, model, privacy_mode,
                       request_enc, response_enc, request_chars, response_chars, input_tokens, output_tokens, duration_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (rid, now, case_id, run_id, stage[:40], provider_name[:120], model[:160], "raw",
                 req_enc, resp_enc, len(request_text or ""), len(response_text or ""),
                 int(input_tokens or 0), int(output_tokens or 0), int(duration_ms or 0)),
            )
        return self.get_llm_record(rid, decrypt=False)  # type: ignore[return-value]

    @staticmethod
    def _llm_record_meta(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        d.pop("request_enc", None)
        d.pop("response_enc", None)
        return d

    def get_llm_record(self, record_id: str, *, decrypt: bool = True) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM llm_records WHERE id = ?", (record_id,)).fetchone()
        if not row:
            return None
        out = self._llm_record_meta(row)
        if decrypt:
            out["request"] = self.box.decrypt(row["request_enc"]) or ""
            out["response"] = self.box.decrypt(row["response_enc"]) or ""
        return out

    def list_llm_records(self, *, case_id: str | None = None, run_id: str | None = None,
                         stage: str | None = None, page: int = 1, page_size: int = 20) -> dict[str, Any]:
        page = max(1, int(page or 1))
        page_size = max(1, min(int(page_size or 20), 100))
        conds: list[str] = []
        params: list[Any] = []
        if case_id:
            conds.append("case_id = ?")
            params.append(case_id)
        if run_id:
            conds.append("run_id = ?")
            params.append(run_id)
        if stage:
            conds.append("stage = ?")
            params.append(stage)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        with self.connect() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) AS n FROM llm_records{where}", params).fetchone()["n"])
            rows = conn.execute(
                f"SELECT * FROM llm_records{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                params + [page_size, (page - 1) * page_size],
            ).fetchall()
        return {
            "records": [self._llm_record_meta(r) for r in rows], "total": total, "page": page,
            "page_size": page_size, "pages": max(1, (total + page_size - 1) // page_size),
        }

    def delete_llm_record(self, record_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM llm_records WHERE id = ?", (record_id,))
        return cur.rowcount > 0

    def purge_llm_records(self, retention_days: int) -> int:
        days = int(retention_days or 0)
        if days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM llm_records WHERE ts < ?", (cutoff,))
        return int(cur.rowcount or 0)

    # --------------------------------------------------------------- templates
    @staticmethod
    def _template_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        d["data"] = json.loads(d.pop("data_json", None) or "{}")
        d["builtin"] = bool(d.get("builtin") or 0)
        return d

    def list_templates(self, kind: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM templates"
        params: list[Any] = []
        if kind:
            q += " WHERE kind = ?"
            params.append(kind)
        q += " ORDER BY builtin DESC, name COLLATE NOCASE, id"
        with self.connect() as conn:
            rows = conn.execute(q, params).fetchall()
        return [self._template_row(r) for r in rows]

    def get_template(self, template_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM templates WHERE id = ?", (template_id,)).fetchone()
        return self._template_row(row) if row else None

    def add_template(self, data: dict[str, Any], *, template_id: str | None = None, builtin: bool = False) -> dict[str, Any]:
        tid = template_id or new_id("TPL", 8)
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO templates(id, name, kind, description, data_json, builtin, created_by, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (tid, str(data["name"])[:120], data.get("kind") or "hunt", str(data.get("description") or "")[:1000],
                 json.dumps(data.get("data") or {}, default=str), 1 if builtin else 0,
                 data.get("created_by") or "", now, now),
            )
        return self.get_template(tid)  # type: ignore[return-value]

    def update_template(self, template_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_template(template_id)
        if not existing:
            return None
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """UPDATE templates SET name=?, kind=?, description=?, data_json=?, updated_at=? WHERE id=?""",
                (
                    str(patch.get("name", existing["name"]))[:120],
                    patch.get("kind", existing["kind"]) or "hunt",
                    str(patch.get("description", existing.get("description") or ""))[:1000],
                    json.dumps(patch.get("data", existing.get("data") or {}), default=str),
                    now, template_id,
                ),
            )
        return self.get_template(template_id)

    def delete_template(self, template_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM templates WHERE id = ? AND builtin = 0", (template_id,))
        return cur.rowcount > 0

    # ------------------------------------------------------------------- skills
    _SKILL = """SELECT s.*, v.hash, v.content_json, v.by AS updated_by, v.at AS updated_at,
                       (SELECT COUNT(*) FROM skill_runs u WHERE u.skill_id = s.id) AS runs,
                       (SELECT MAX(r.started_at) FROM skill_runs u JOIN runs r ON r.id = u.run_id WHERE u.skill_id = s.id) AS last_used
                FROM skills s JOIN skill_versions v ON v.skill_id = s.id AND v.version = s.version"""

    @staticmethod
    def _skill_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {**json.loads(d.pop("content_json")), **d, "enabled": bool(d["enabled"]), "deleted": bool(d["deleted"])}

    def list_skills(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return [self._skill_row(r) for r in conn.execute(f"{self._SKILL} WHERE s.deleted = 0").fetchall()]

    def get_skill(self, skill_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(f"{self._SKILL} WHERE s.id = ?", (skill_id,)).fetchone()
        return self._skill_row(row) if row else None

    def save_skill(self, skill_id: str | None, content: dict[str, Any], digest: str, actor: str, enabled: bool = True) -> dict[str, Any]:
        """A new version when the content changed. Older versions stay, because runs refer to them."""
        now, sid = utcnow(), skill_id or new_id("SKL", 8)
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            old = conn.execute("SELECT s.version, v.hash FROM skills s JOIN skill_versions v ON v.skill_id = s.id AND v.version = s.version WHERE s.id = ?", (sid,)).fetchone()
            version = 1 if not old else old["version"] + (old["hash"] != digest)
            if not old:
                conn.execute("INSERT INTO skills(id, version, enabled, created_by, created_at) VALUES (?,?,?,?,?)", (sid, version, int(enabled), actor, now))
            else:
                conn.execute("UPDATE skills SET version = ?, enabled = ? WHERE id = ?", (version, int(enabled), sid))
            if not old or old["hash"] != digest:
                conn.execute("INSERT INTO skill_versions(skill_id, version, hash, content_json, by, at) VALUES (?,?,?,?,?,?)", (sid, version, digest, json.dumps(content), actor, now))
        return self.get_skill(sid)  # type: ignore[return-value]

    def switch_skills(self, ids: list[str], enabled: bool) -> list[dict[str, Any]] | None:
        """Switch all of them or none. The skills that changed, or None when one does not exist."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            have = {i: conn.execute("SELECT enabled FROM skills WHERE id = ? AND deleted = 0", (i,)).fetchone() for i in ids}
            if None in have.values():
                return None
            changed = [i for i, row in have.items() if bool(row["enabled"]) != enabled]
            conn.executemany("UPDATE skills SET enabled = ? WHERE id = ?", [(int(enabled), i) for i in changed])
        return [s for i in changed if (s := self.get_skill(i))]

    def sync_default_skills(self, pack: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
        """Add new default skills, switched off, and renew those that are off and unchanged. Everything else is left alone."""
        now, done = utcnow(), {"added": [], "updated": []}
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            have = {r["default_key"]: r for r in conn.execute("SELECT s.*, v.hash FROM skills s JOIN skill_versions v ON v.skill_id = s.id AND v.version = s.version WHERE s.default_key IS NOT NULL")}
            for key, new in sorted(pack.items()):
                old = have.get(key)
                if old is None:
                    sid, version = new_id("SKL", 8), 1
                    conn.execute("INSERT INTO skills(id, version, enabled, created_by, created_at, origin, default_key, default_hash) VALUES (?,1,0,'volk',?,'volk',?,?)", (sid, now, key, new["hash"]))
                    done["added"].append(key)
                elif old["deleted"] or old["enabled"] or old["hash"] != old["default_hash"] or old["hash"] == new["hash"]:
                    continue
                else:
                    sid, version = old["id"], old["version"] + 1
                    conn.execute("UPDATE skills SET version = ?, default_hash = ? WHERE id = ?", (version, new["hash"], sid))
                    done["updated"].append(key)
                conn.execute("INSERT INTO skill_versions(skill_id, version, hash, content_json, by, at) VALUES (?,?,?,?,'volk',?)", (sid, version, new["hash"], json.dumps(new["content"]), now))
            if done["added"] or done["updated"]:
                self._append_audit(conn, "volk", "skills.default_loaded", "skill", "", {**done, "hashes": {k: pack[k]["hash"] for k in done["added"] + done["updated"]}})
        return done

    def decided_default_version(self, skill_id: str, digest: str) -> None:
        """A person decided about this version of the pack, so it is not offered again."""
        with self.connect() as conn:
            conn.execute("UPDATE skills SET default_hash = ? WHERE id = ?", (digest, skill_id))

    def delete_skill(self, skill_id: str) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE skills SET deleted = 1, enabled = 0 WHERE id = ?", (skill_id,))

    def skill_history(self, skill_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        with self.connect() as conn:
            versions = [dict(r) for r in conn.execute("SELECT version, hash, by, at, content_json FROM skill_versions WHERE skill_id = ? ORDER BY version DESC", (skill_id,)).fetchall()]
            runs = conn.execute("""SELECT u.run_id, u.version, r.started_at AS at, r.case_id, c.title AS case_title, c.kind AS case_kind, COALESCE(json_extract(r.data_json, '$.run_outcome'), r.status) AS run_outcome
                                   FROM skill_runs u JOIN runs r ON r.id = u.run_id JOIN cases c ON c.id = r.case_id WHERE u.skill_id = ? ORDER BY r.started_at DESC LIMIT 100""", (skill_id,)).fetchall()
        return [{**json.loads(v.pop("content_json")), **v} for v in versions], [dict(r) for r in runs]

    def add_skill_use(self, run_id: str, used: list[dict[str, Any]]) -> None:
        with self.connect() as conn:
            conn.executemany("INSERT OR IGNORE INTO skill_runs(run_id, skill_id, version) VALUES (?,?,?)", [(run_id, s["id"], s["version"]) for s in used])

    # ------------------------------------------------------------ report check
    @staticmethod
    def _report_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for key, col in (("items", "items_json"), ("answers", "answers_json"), ("skill", "skill_json"),
                         ("warnings", "report_warnings_json"), ("injection", "injection_json"),
                         ("query_errors", "last_query_errors_json"), ("saved_skills", "saved_skills_json")):
            d[key] = json.loads(d.pop(col) or ("{}" if key in ("answers", "skill") else "[]"))
        return d

    _REPORT_JSON = {"items": "items_json", "answers": "answers_json", "skill": "skill_json",
                    "warnings": "report_warnings_json", "injection": "injection_json", "query_errors": "last_query_errors_json",
                    "saved_skills": "saved_skills_json"}
    _REPORT_COLUMNS = {"case_id", "title", "status", "connector_id", "time_range", "skill_hash",
                       "approved_skill_hash", "checked_at"}

    def create_report(self, data: dict[str, Any], *, report_id: str | None = None) -> dict[str, Any]:
        rid, now = report_id or new_id("RPT", 8), utcnow()
        values = {
            "id": rid, "case_id": data.get("case_id"), "title": str(data.get("title") or "")[:200],
            "status": data.get("status") or "draft", "source_name": str(data.get("source_name") or "")[:180],
            "source_kind": str(data.get("source_kind") or "text"), "source_sha256": str(data.get("source_sha256") or "")[:64],
            "report_text": str(data.get("report_text") or ""), "report_sha256": str(data.get("report_sha256") or "")[:64],
            "time_range": str(data.get("time_range") or "7d"), "connector_id": data.get("connector_id"),
            "items_json": json.dumps(data.get("items") or [], default=str),
            "answers_json": json.dumps(data.get("answers") or {}, default=str),
            "skill_json": json.dumps(data.get("skill") or {}, default=str),
            "skill_hash": str(data.get("skill_hash") or ""), "approved_skill_hash": str(data.get("approved_skill_hash") or ""),
            "report_warnings_json": json.dumps(data.get("warnings") or [], default=str),
            "injection_json": json.dumps(data.get("injection") or [], default=str),
            "created_by": str(data.get("created_by") or ""), "created_at": now, "updated_at": now,
            "revision": int(data.get("revision") or 0), "checked_at": data.get("checked_at"),
            "last_query_errors_json": json.dumps(data.get("query_errors") or [], default=str),
            "saved_skills_json": json.dumps(data.get("saved_skills") or [], default=str),
        }
        cols = ", ".join(values)
        marks = ", ".join("?" * len(values))
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"INSERT INTO reports({cols}) VALUES ({marks})", list(values.values()))
        return self.get_report(rid)  # type: ignore[return-value]

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return self._report_row(row) if row else None

    def list_reports(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, case_id, title, status, source_name, source_kind, source_sha256, time_range, connector_id, "
                "items_json, answers_json, skill_hash, created_by, created_at, updated_at, revision, checked_at "
                "FROM reports ORDER BY updated_at DESC LIMIT ?", (int(limit),)
            ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["items"] = json.loads(d.pop("items_json") or "[]")
            d["answers"] = json.loads(d.pop("answers_json") or "{}")
            out.append(d)
        return out

    def update_report(self, report_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        sets, params = ["updated_at = ?", "revision = revision + 1"], [utcnow()]
        for key, value in patch.items():
            if key in self._REPORT_JSON:
                sets.append(f"{self._REPORT_JSON[key]} = ?")
                params.append(json.dumps(value if value is not None else ({} if key in ("answers", "skill") else []), default=str))
            elif key in self._REPORT_COLUMNS:
                sets.append(f"{key} = ?")
                params.append(value)
        params.append(report_id)
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(f"UPDATE reports SET {', '.join(sets)} WHERE id = ?", params)
            if not cur.rowcount:
                return None
        return self.get_report(report_id)

    def delete_report(self, report_id: str) -> bool:
        with self.transaction():
            with self.connect() as conn:
                conn.execute("DELETE FROM report_checks WHERE report_id = ?", (report_id,))
                cur = conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
        return bool(cur.rowcount)

    def add_report_check(self, report_id: str, *, case_id: str | None, item_id: str, item_key: str, kind: str,
                         type_: str, value: str, state: str, reason_code: str = "", reason_text: str = "",
                         scope: dict[str, Any] | None = None, period: dict[str, Any] | None = None,
                         checked_at: str | None = None) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO report_checks(report_id, case_id, item_key, item_id, kind, type, value, state, reason_code, reason_text, scope_json, period_json, checked_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (report_id, case_id, item_key, item_id, kind, type_, value, state, reason_code, reason_text,
                 json.dumps(scope or {}, default=str), json.dumps(period or {}, default=str), checked_at or utcnow()),
            )

    def list_report_checks(self, report_id: str, limit: int = 500) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM report_checks WHERE report_id = ? ORDER BY checked_at DESC, id DESC LIMIT ?", (report_id, int(limit))).fetchall()
        return [{**dict(r), "scope": json.loads(r["scope_json"] or "{}"), "period": json.loads(r["period_json"] or "{}")} for r in rows]

    def report_checks_for_keys(self, keys: list[str]) -> dict[str, dict[str, Any]]:
        """Latest earlier check for each item key across all reports."""
        ordered = [k for k in dict.fromkeys(keys) if k]
        if not ordered:
            return {}
        marks = ",".join("?" * len(ordered))
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM report_checks WHERE item_key IN ({marks}) ORDER BY checked_at DESC, id DESC", ordered
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            if row["item_key"] not in out:
                out[row["item_key"]] = {**dict(row), "scope": json.loads(row["scope_json"] or "{}"), "period": json.loads(row["period_json"] or "{}")}
        return out

    def report_checks_history(self, keys: list[str], limit_per_key: int = 20) -> dict[str, list[dict[str, Any]]]:
        """A short check history per item key, newest first."""
        ordered = [k for k in dict.fromkeys(keys) if k]
        if not ordered:
            return {}
        marks = ",".join("?" * len(ordered))
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM report_checks WHERE item_key IN ({marks}) ORDER BY checked_at DESC, id DESC", ordered
            ).fetchall()
        out: dict[str, list[dict[str, Any]]] = {k: [] for k in ordered}
        for row in rows:
            key = row["item_key"]
            if len(out.setdefault(key, [])) < limit_per_key:
                out[key].append({**dict(row), "scope": json.loads(row["scope_json"] or "{}"), "period": json.loads(row["period_json"] or "{}")})
        return out

    # -------------------------------------------------------- what the AI used
    def last_model_calls(self) -> dict[str, dict[str, Any]]:
        """Per step of the workflow: how often it called a model, and the last time."""
        with self.connect() as conn:
            rows = conn.execute("""SELECT u.stage, x.calls, u.ts AS at, u.model, u.provider_name, u.case_id, u.run_id, c.title AS case_title, c.kind AS case_kind,
                                          COALESCE(json_extract(r.data_json, '$.run_outcome'), r.status) AS run_outcome
                                   FROM (SELECT stage, COUNT(*) AS calls, MAX(id) AS newest FROM llm_usage GROUP BY stage) x
                                   JOIN llm_usage u ON u.id = x.newest LEFT JOIN cases c ON c.id = u.case_id LEFT JOIN runs r ON r.id = u.run_id""").fetchall()
        return {r["stage"]: dict(r) for r in rows}

    def provider_use(self) -> dict[int, dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT provider_id, COUNT(*) AS calls, COUNT(DISTINCT case_id) AS cases, MAX(ts) AS last_used_at FROM llm_usage WHERE provider_id IS NOT NULL GROUP BY provider_id").fetchall()
        return {r["provider_id"]: {k: r[k] for k in ("calls", "cases", "last_used_at")} for r in rows}

    def tool_use(self) -> dict[tuple[str, str], dict[str, Any]]:
        """Per tool: the evidence it brought. Failed calls leave no evidence, so they are not in here."""
        key = """CASE kind WHEN 'query' THEN json_extract(metadata_json, '$.connector_id') WHEN 'mcp' THEN json_extract(metadata_json, '$.server_id') || ':' || json_extract(metadata_json, '$.tool') ELSE source END"""
        with self.connect() as conn:
            rows = conn.execute(f"""SELECT x.*, e.executed_at AS at, e.case_id, e.summary, e.run_id, c.title AS case_title, c.kind AS case_kind
                FROM (SELECT kind, {key} AS tool, COUNT(*) AS calls, COUNT(run_id) AS by_ai, COUNT(DISTINCT case_id) AS cases, MAX(rowid) AS newest FROM evidence WHERE kind IN ('query', 'mcp', 'intel') GROUP BY kind, tool) x
                JOIN evidence e ON e.rowid = x.newest LEFT JOIN cases c ON c.id = e.case_id""").fetchall()
        source = {"query": "connector", "mcp": "mcp", "intel": "threat_intelligence"}
        return {(source[r["kind"]], str(r["tool"])): {"calls_by_ai": r["by_ai"], "calls_by_people": r["calls"] - r["by_ai"], "cases": r["cases"], "last_used": {
            "at": r["at"], "case_id": r["case_id"], "case_title": r["case_title"], "case_kind": r["case_kind"], "by_ai": bool(r["run_id"]), "result": str(r["summary"] or "")[:200]}} for r in rows}

    # ------------------------------------------------------------ notifications
    def _notify_channel_row(self, row: sqlite3.Row, include_secret: bool = False) -> dict[str, Any]:
        d = dict(row)
        d["events"] = json.loads(d.pop("events_json", None) or "[]")
        enc = d.pop("secret_enc", None)
        secret = self.box.decrypt(enc)
        url_enc = d.pop("url_enc", None)
        decrypted_url = self.box.decrypt(url_enc)
        d["url"] = decrypted_url if decrypted_url is not None else str(d.get("url") or "")
        d["has_secret"] = bool(secret)
        d["enabled"] = bool(d.get("enabled", 1))
        if include_secret:
            d["secret"] = secret or ""
        return d

    def list_notify_channels(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM notify_channels ORDER BY id").fetchall()
        return [self._notify_channel_row(r, include_secret) for r in rows]

    def get_notify_channel(self, channel_id: int, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM notify_channels WHERE id = ?", (int(channel_id),)).fetchone()
        return self._notify_channel_row(row, include_secret) if row else None

    def add_notify_channel(self, data: dict[str, Any]) -> int:
        now = utcnow()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO notify_channels(name, url, url_enc, secret_enc, events_json, enabled, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (str(data["name"])[:120], "", self.box.encrypt(str(data["url"])[:1000]),
                 self.box.encrypt(data.get("secret")) if data.get("secret") else None,
                 json.dumps(list(data.get("events") or [])), 1 if data.get("enabled", True) else 0, now, now),
            )
            return int(cur.lastrowid)

    def update_notify_channel(self, channel_id: int, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_notify_channel(channel_id, include_secret=True)
        if not existing:
            return None
        now = utcnow()
        secret = existing.get("secret") or ""
        if patch.get("secret") not in (None, ""):
            secret = str(patch["secret"])
        if patch.get("clear_secret"):
            secret = ""
        url = str(patch.get("url", existing["url"]))[:1000]
        with self.connect() as conn:
            conn.execute(
                """UPDATE notify_channels SET name=?, url=?, url_enc=?, secret_enc=?, events_json=?, enabled=?, updated_at=? WHERE id=?""",
                (
                    str(patch.get("name", existing["name"]))[:120], "", self.box.encrypt(url),
                    self.box.encrypt(secret) if secret else None,
                    json.dumps(list(patch.get("events", existing.get("events") or []))),
                    1 if patch.get("enabled", existing.get("enabled", True)) else 0,
                    now, int(channel_id),
                ),
            )
        return self.get_notify_channel(channel_id)

    def delete_notify_channel(self, channel_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM notify_channels WHERE id = ?", (int(channel_id),))
        return cur.rowcount > 0

    def add_notify_delivery(self, data: dict[str, Any]) -> dict[str, Any]:
        did = new_id("DLV", 8)
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO notify_deliveries(id, channel_id, channel_name, event, case_id, status, http_status, error,
                       attempts, payload_json, destination_hash, created_at, delivered_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (did, data.get("channel_id"), data.get("channel_name") or "", data.get("event") or "",
                 data.get("case_id"), data.get("status") or "pending", data.get("http_status"), data.get("error"),
                 int(data.get("attempts") or 1), json.dumps(data.get("payload") or {}, default=str),
                 str(data.get("destination_hash") or ""), now, data.get("delivered_at")),
            )
        return self.get_notify_delivery(did)  # type: ignore[return-value]

    def get_notify_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM notify_deliveries WHERE id = ?", (delivery_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["payload"] = json.loads(d.pop("payload_json", None) or "{}")
        return d

    def list_notify_deliveries(self, *, limit: int = 100, channel_id: int | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM notify_deliveries"
        params: list[Any] = []
        if channel_id is not None:
            q += " WHERE channel_id = ?"
            params.append(int(channel_id))
        q += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(max(1, min(int(limit or 100), 500)))
        with self.connect() as conn:
            rows = conn.execute(q, params).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["payload"] = json.loads(d.pop("payload_json", None) or "{}")
            out.append(d)
        return out

    def update_notify_delivery(self, delivery_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_notify_delivery(delivery_id)
        if not existing:
            return None
        with self.connect() as conn:
            conn.execute(
                """UPDATE notify_deliveries SET status=?, http_status=?, error=?, attempts=?, delivered_at=? WHERE id=?""",
                (
                    patch.get("status", existing.get("status")),
                    patch.get("http_status", existing.get("http_status")),
                    patch.get("error", existing.get("error")),
                    int(patch.get("attempts", existing.get("attempts") or 1)),
                    patch.get("delivered_at", existing.get("delivered_at")),
                    delivery_id,
                ),
            )
        return self.get_notify_delivery(delivery_id)

    # ------------------------------------------------------------ tell threads
    @staticmethod
    def _tell_thread_row(row: sqlite3.Row) -> dict[str, Any]:
        out = dict(row)
        out["data"] = json.loads(out.pop("data_json", None) or "{}")
        return out

    @staticmethod
    def _tell_message_row(row: sqlite3.Row) -> dict[str, Any]:
        out = dict(row)
        out["meta"] = json.loads(out.pop("meta_json", None) or "{}")
        return out

    def create_tell_thread(self, owner: str, *, title: str = "", provider_id: int | None = None,
                           data: dict[str, Any] | None = None, thread_id: str | None = None) -> dict[str, Any]:
        tid = thread_id or new_id("TELL", 6)
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO tell_threads(id, owner, title, status, provider_id, data_json, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (tid, owner, title, "draft", provider_id, json.dumps(data or {}, default=str), now, now),
            )
        return self.get_tell_thread(tid, owner)  # type: ignore[return-value]

    def get_tell_thread(self, thread_id: str, owner: str | None = None) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM tell_threads WHERE id = ?", (thread_id,)).fetchone()
            if not row or (owner is not None and row["owner"] != owner):
                return None
            out = self._tell_thread_row(row)
            messages = conn.execute("SELECT * FROM tell_messages WHERE thread_id = ? ORDER BY id", (thread_id,)).fetchall()
            out["messages"] = [self._tell_message_row(m) for m in messages]
            if out.get("hunt_id"):
                case = conn.execute("SELECT status, kind, title FROM cases WHERE id = ?", (out["hunt_id"],)).fetchone()
                out["hunt"] = dict(case) if case else None
        return out

    def list_tell_threads(self, owner: str, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """SELECT t.*,
                          (SELECT COUNT(*) FROM tell_messages m WHERE m.thread_id = t.id) AS message_count,
                          (SELECT text FROM tell_messages m WHERE m.thread_id = t.id ORDER BY m.id DESC LIMIT 1) AS preview,
                          c.status AS hunt_status, c.kind AS hunt_kind
                   FROM tell_threads t LEFT JOIN cases c ON c.id = t.hunt_id
                   WHERE t.owner = ? ORDER BY t.updated_at DESC, t.rowid DESC LIMIT ?""",
                (owner, max(1, min(int(limit or 50), 200))),
            ).fetchall()
        return [self._tell_thread_row(r) for r in rows]

    def add_tell_message(self, thread_id: str, role: str, text: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
        now = utcnow()
        with self.transaction():
            with self.connect() as conn:
                cur = conn.execute(
                    "INSERT INTO tell_messages(thread_id, role, text, meta_json, at) VALUES (?,?,?,?,?)",
                    (thread_id, role, text, json.dumps(meta or {}, default=str), now),
                )
                conn.execute("UPDATE tell_threads SET updated_at = ? WHERE id = ?", (now, thread_id))
                mid = int(cur.lastrowid)
                row = conn.execute("SELECT * FROM tell_messages WHERE id = ?", (mid,)).fetchone()
        return self._tell_message_row(row)  # type: ignore[arg-type]

    def update_tell_thread(self, thread_id: str, *, title: str | None = None, status: str | None = None,
                           hunt_id: str | None = None, provider_id: int | None = None, set_provider: bool = False,
                           data_patch: dict[str, Any] | None = None) -> dict[str, Any] | None:
        with self.transaction():
            with self.connect() as conn:
                row = conn.execute("SELECT * FROM tell_threads WHERE id = ?", (thread_id,)).fetchone()
                if not row:
                    return None
                data = json.loads(row["data_json"] or "{}")
                if data_patch:
                    data.update(data_patch)
                sets = ["updated_at = ?", "data_json = ?"]
                params: list[Any] = [utcnow(), json.dumps(data, default=str)]
                for col, val in (("title", title), ("status", status), ("hunt_id", hunt_id)):
                    if val is not None:
                        sets.append(f"{col} = ?")
                        params.append(val)
                if set_provider:
                    sets.append("provider_id = ?")
                    params.append(provider_id)
                params.append(thread_id)
                conn.execute(f"UPDATE tell_threads SET {', '.join(sets)} WHERE id = ?", params)
        return self.get_tell_thread(thread_id)

    def delete_tell_thread(self, thread_id: str, owner: str | None = None) -> bool:
        with self.transaction():
            with self.connect() as conn:
                row = conn.execute("SELECT owner FROM tell_threads WHERE id = ?", (thread_id,)).fetchone()
                if not row or (owner is not None and row["owner"] != owner):
                    return False
                conn.execute("DELETE FROM tell_messages WHERE thread_id = ?", (thread_id,))
                conn.execute("DELETE FROM tell_threads WHERE id = ?", (thread_id,))
        return True

    # -------------------------------------------------------------- run pauses
    def request_run_pause(self, run_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO run_pauses(run_id, requested_at) VALUES (?, ?) ON CONFLICT(run_id) DO NOTHING",
                (run_id, utcnow()),
            )

    def clear_run_pause(self, run_id: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM run_pauses WHERE run_id = ?", (run_id,))

    def is_run_pause_requested(self, run_id: str) -> bool:
        with self.connect() as conn:
            row = conn.execute("SELECT 1 FROM run_pauses WHERE run_id = ?", (run_id,)).fetchone()
        return bool(row)
