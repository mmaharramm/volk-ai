"""Read-only policy guard for queries, tool calls and case constraints.

Volk has no write capability by construction, yet a defensive harness benefits
from explicit, auditable rules at the boundary where user- or model-supplied
text reaches a data source. This module adds defence-in-depth:

* built-in deny rules for write/response syntax in query languages (CQL, KQL,
  SPL, Elastic/search, SQL-like statements);
* tool-name and argument checks for MCP calls, even when a third-party server
  mislabels a write/response tool as read-only;
* per-case operational constraints (allow/deny context injected into prompts)
  where a deny constraint can optionally carry a regex ``pattern`` that is
  enforced on query text and MCP arguments.

Nothing here executes anything; it only returns allow/deny decisions that the
caller must enforce and audit.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .hiding import PLACEHOLDER
from .query_text import bare_query

# ---------------------------------------------------------------------------
# Query guard
# ---------------------------------------------------------------------------

_WRITE_KEYWORDS = (
    "insert|update|delete|drop|alter|truncate|create|replace|merge|grant|revoke|"
    "execute|exec|call|attach|detach|pragma|vacuum"
)

# Kusto plugins that only calculate on the rows they get. Any other plugin is refused.
_KQL_PLUGINS = (
    "autocluster|basket|diffpatterns|diffpatterns_text|bag_unpack|narrow|pivot|preview|rolling_percentile|rows_near|"
    "sequence_detect|session_count|active_users_count|activity_counts_metrics|activity_engagement|activity_metrics|"
    "new_activity_metrics|sliding_window_counts|funnel_sequence|funnel_sequence_completion|dcount_intersect|ipv4_lookup|ipv6_lookup"
)

QUERY_RULES: list[dict[str, Any]] = [
    {
        "id": "statement.write",
        "label": "Write/DDL statement",
        "description": "Queries must be read-only; write, DDL and administrative statement keywords are refused.",
        "pattern": rf"^\s*(?:insert|update|delete|drop|alter|truncate|create|replace|merge|grant|revoke|execute|exec|call|attach|detach|pragma|vacuum)\b",
        "flags": re.IGNORECASE,
    },
    {
        "id": "statement.chained_write",
        "label": "Chained write/DDL statement",
        "description": "A second statement after a semicolon may not be a write or administrative statement.",
        "pattern": rf";\s*(?:{_WRITE_KEYWORDS})\b",
        "flags": re.IGNORECASE,
    },
    {
        "id": "kusto.management",
        "label": "Kusto management command",
        "description": "Kusto management/control commands (leading dot, e.g. .drop, .set, .ingest) are not hunting queries.",
        "pattern": r"(?:^|;)\s*\.\s*[a-z][a-z0-9_-]*",
        "flags": re.IGNORECASE,
    },
    {
        "id": "pipe.write",
        "label": "Write/response pipe command",
        "description": "Pipe stages that mutate data, trigger alerts/scripts or invoke response actions are refused.",
        "pattern": (
            r"\|\s*(?:delete|update|insert|drop|alter|truncate|create|replace|merge|grant|revoke|"
            r"rtr|runscript|run_script|write|ingest|collect|outputlookup|outputcsv|sendalert|script|"
            r"mcollect|remove|kill|isolate|quarantine|block|contain|remediate|deploy|purge)\b"
        ),
        "flags": re.IGNORECASE,
    },
    {
        "id": "kusto.reaches_out",
        "label": "Query that contacts another system",
        "description": "externaldata, other clusters and workspaces, unknown functions, and plugins outside the list of analysis plugins can send data out or load it from elsewhere.",
        "pattern": (
            r"\bexternaldata\b|\bexternal_table\s*\(|\b(?:cluster|adx|arg|workspace|app)\s*\(|\b\w+_request(?:_post)?\s*\("
            rf"|\bevaluate\b(?!\s+(?:hint\.\w+\s*=\s*\w+\s+)*(?:{_KQL_PLUGINS})\s*\()"
            r"|\binvoke\b(?!\s+(?:FileProfile|SeenBy|DeviceFromIP|AssignedIPAddresses)\s*\()"
        ),
        "flags": re.IGNORECASE,
    },
]

# Words that write in other languages, but only change the shape of a result in CrowdStrike CQL.
_CQL_FUNCTIONS = re.compile(r"\b(?:replace|drop|collect)\s*\(", re.IGNORECASE)
_KQL_ONLY = {"kusto.management", "kusto.reaches_out"}

_QUERY_PATTERNS = [(rule, re.compile(rule["pattern"], rule["flags"])) for rule in QUERY_RULES]

TOOL_DENY_TOKENS = {
    "isolate", "quarantine", "delete", "remove", "kill", "terminate", "block",
    "unblock", "disable", "enable", "restart", "shutdown", "reboot", "rtr",
    "runscript", "contain", "containment", "remediate", "deploy", "revoke",
    "purge", "drop", "wipe", "destroy", "write", "execute", "exec", "run",
    "create", "update", "set", "add", "modify", "patch", "reset", "restore",
    "rollback", "trigger", "submit",
}

MAX_PATTERN_LENGTH = 500


def _family(language: str | None) -> str:
    name = (language or "").lower()
    if "cql" in name or name.startswith(("crowdstrike", "logscale")):
        return "cql"
    if "kql" in name or "kusto" in name or name.startswith("defender"):
        return "kql"
    # Only the query-string syntax. ES|QL and EQL are other languages.
    return "lucene" if name in ("elastic_query_string", "elastic", "lucene") else ""


def check_query(query: str, *, language: str | None = None, constraints: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return an allow/deny decision for a query string.

    ``language`` is the connector's query language or kind. Without a known one, every rule applies.
    """
    text = query or ""
    family = _family(language)
    code = text
    if family in ("cql", "kql"):
        code = bare_query(text)  # words inside strings and comments are data, such as a command line being searched
    if family == "cql":
        code = _CQL_FUNCTIONS.sub("reshape(", code)
    violations: list[dict[str, str]] = []
    for rule, rx in _QUERY_PATTERNS:
        # A Lucene query string is only a filter: it has no statements, pipes or functions.
        if family == "lucene" or (family == "cql" and rule["id"] in _KQL_ONLY):
            continue
        if rx.search(code):
            violations.append({"rule": rule["id"], "message": f"{rule['label']}: {rule['description']}"})
    violations.extend(_constraint_violations(text, constraints or []))
    violations.extend(_placeholder(text))
    return {"allowed": not violations, "violations": violations}


def _tokenize_name(name: str) -> list[str]:
    # Split snake_case, kebab-case, dotted and camelCase tool names.
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", spaced) if tok]


def check_tool_name(tool_name: str) -> dict[str, Any]:
    """Refuse MCP tool names that look like write/response/deployment actions."""
    tokens = _tokenize_name(tool_name)
    hits = sorted(set(tokens) & TOOL_DENY_TOKENS)
    violations = [{
        "rule": "mcp.action_name",
        "message": f"MCP tool '{tool_name}' looks like a write/response action ({', '.join(hits)}); read-only mode refuses it.",
    }] if hits else []
    return {"allowed": not violations, "violations": violations}


def _flatten_arguments(arguments: Any) -> str:
    if isinstance(arguments, str):
        return arguments
    try:
        return json.dumps(arguments, sort_keys=True, default=str)
    except Exception:  # noqa: BLE001
        return str(arguments)


def check_mcp_call(tool_name: str, arguments: Any, *, constraints: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Defence-in-depth policy for an MCP tool call (in addition to allow-list/read-only checks)."""
    violations = list(check_tool_name(tool_name)["violations"])
    text = f"{tool_name} {_flatten_arguments(arguments)}"
    violations.extend(_constraint_violations(text, constraints or []))
    violations.extend(_placeholder(text))
    return {"allowed": not violations, "violations": violations}


def _placeholder(text: str) -> list[dict[str, str]]:
    """The AI sees "[password hidden]" and may search for it. That finds nothing, which would look like a clean result."""
    return [{"rule": "hidden_value", "message": "The text contains a placeholder for a hidden value, so it cannot find anything."}] if PLACEHOLDER.search(text) else []


def validate_constraint_pattern(pattern: str | None) -> tuple[str, str | None]:
    """Validate an optional regex pattern for an enforced deny constraint."""
    raw = (pattern or "").strip()
    if not raw:
        return "", None
    if len(raw) > MAX_PATTERN_LENGTH:
        return "", f"Constraint pattern is too long (maximum {MAX_PATTERN_LENGTH} characters)."
    try:
        re.compile(raw)
    except re.error as exc:
        return "", f"Constraint pattern is not a valid regular expression: {exc}"
    return raw, None


def _constraint_violations(text: str, constraints: list[dict[str, Any]]) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    for c in constraints or []:
        if not isinstance(c, dict) or c.get("kind") != "deny":
            continue
        pattern = str(c.get("pattern") or "").strip()
        if not pattern:
            continue
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error:
            continue
        if rx.search(text or ""):
            label = str(c.get("text") or pattern)[:200]
            violations.append({
                "rule": f"constraint.{c.get('id') or 'deny'}",
                "message": f"Blocked by case deny constraint: {label}",
            })
    return violations


def policy_summary() -> dict[str, Any]:
    """Expose the built-in read-only policy for the UI/API without leaking internals."""
    query_rules = [
        {"id": r["id"], "label": r["label"], "description": r["description"]}
        for r in QUERY_RULES
    ]
    mcp_rules = [{
        "id": "mcp.action_name",
        "label": "Write/response MCP tool name",
        "description": "MCP tool names containing write, response, deployment or modification verbs are refused even if a server marks them read-only.",
    }]
    return {
        "read_only": True,
        "query_rules": query_rules,
        "mcp_rules": mcp_rules,
        "rules": [
            {**r, "category": "query"} for r in query_rules
        ] + [
            {**r, "category": "mcp"} for r in mcp_rules
        ],
        "mcp_tool_deny_tokens": sorted(TOOL_DENY_TOKENS),
        "constraints": "Per-case allow/deny constraints are prompt context; deny constraints with a regex pattern are also enforced on query and MCP input.",
        "note": "Defence-in-depth only: connectors expose no write methods and MCP tools require explicit allow-listing plus a read-only annotation.",
    }
