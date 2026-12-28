"""Entity extraction for the cross-case asset/identity pivot index.

Evidence rows are scanned for hosts, users, emails, IPs, domains, URLs, hashes
and process names. Values are normalised for lookup while the first-seen
display value is kept. Only local evidence is indexed.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .iocs import EMAIL_RE, HASH_RE, URL_RE, classify_indicator, extract_iocs

HOST_KEYS = {
    "hostname", "host", "host_name", "computer", "computer_name", "device", "device_name",
    "workstation", "workstation_name", "asset", "asset_name", "endpoint", "endpoint_name",
    "source_host", "destination_host", "src_host", "dst_host", "target_host",
}
USER_KEYS = {
    "username", "user", "user_name", "account", "account_name", "user_principal_name", "upn",
    "owner", "identity", "actor", "principal", "initiated_by", "target_user", "email",
    "email_address", "mail",
}
IP_KEYS = {
    "ip", "ip_address", "ipaddress", "source_ip", "destination_ip", "src_ip", "dst_ip",
    "remote_ip", "client_ip", "server_ip", "local_ip", "src_ip_addr", "dst_ip_addr",
}
PROCESS_KEYS = {"process_name", "image", "parent_process_name", "parent_image"}

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
USER_RE = re.compile(r"^[^\s@]{1,128}$")
PLACEHOLDERS = {"", "-", "n/a", "na", "none", "null", "unknown", "system", "local", "localhost", "anonymous"}


def _clean(value: Any) -> str:
    if value is None or isinstance(value, (bool, dict, list)):
        return ""
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):  # a token of the former name replacement, in old cases
        return ""
    return text


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract_entities_from_rows(rows: list[Any], *, max_items: int = 120) -> list[dict[str, str]]:
    """Extract normalised entities from structured evidence rows, preserving first-seen order."""
    found: dict[tuple[str, str], dict[str, str]] = {}

    def add(kind: str, value: str) -> None:
        val = (value or "").strip().strip(",;")
        if not val or val.lower() in PLACEHOLDERS:
            return
        if kind == "ip":
            try:
                val = str(ipaddress.ip_address(val))
            except ValueError:
                return
        elif kind in ("host", "process"):
            if not HOST_RE.match(val):
                return
        elif kind == "user":
            if not USER_RE.match(val):
                return
        norm = val.lower()
        key = (kind, norm)
        if key not in found:
            found[key] = {"type": kind, "value": val, "value_norm": norm}

    for row in rows or []:
        if not isinstance(row, dict):
            continue
        for raw_key, raw_val in row.items():
            key = str(raw_key or "").lower()
            if key in HOST_KEYS:
                val = _clean(raw_val)
                if val and not _is_ip(val):
                    add("host", val)
            elif key in USER_KEYS:
                val = _clean(raw_val)
                if val:
                    if "@" in val and EMAIL_RE.match(val):
                        add("email", val)
                    else:
                        add("user", val)
            elif key in IP_KEYS:
                add("ip", _clean(raw_val))
            elif key in PROCESS_KEYS:
                add("process", _clean(raw_val))
        # Generic indicator extraction from every scalar string value.
        for raw_key, raw_val in row.items():
            if isinstance(raw_val, str) and str(raw_key or "").lower() not in USER_KEYS:
                for ioc in extract_iocs(raw_val, include_benign=True):
                    if ioc["type"] in ("url", "domain", "hash", "md5", "sha1", "sha256"):
                        add("hash" if ioc["type"] in ("md5", "sha1", "sha256") else ioc["type"], ioc["value"])
                    elif ioc["type"] == "ip" and not _is_ip_private(ioc["value"]):
                        add("ip", ioc["value"])
            if len(found) >= max_items:
                break
        if len(found) >= max_items:
            break
    return list(found.values())[:max_items]


def _is_ip_private(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved


def classify_entity_value(value: str) -> dict[str, str] | None:
    """Best-effort classification for arbitrary free-text entity values."""
    val = (value or "").strip()
    if not val:
        return None
    if EMAIL_RE.fullmatch(val):
        return {"type": "email", "value": val, "value_norm": val.lower()}
    kind = classify_indicator(val)
    if kind in ("url", "domain", "ip", "md5", "sha1", "sha256"):
        if kind in ("md5", "sha1", "sha256"):
            return {"type": "hash", "value": val, "value_norm": val.lower()}
        return {"type": kind, "value": val, "value_norm": val.lower()}
    return None


# Keep imports used by type checkers/linters consistent (hash regex/url are covered via extract_iocs).
_ = (HASH_RE, URL_RE)
