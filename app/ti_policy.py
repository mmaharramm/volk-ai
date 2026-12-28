"""Threat-intelligence scope policy (B4, manual/owned-domain half).

Rules enforced before any indicator leaves the process for a threat-intelligence
provider (manual or automatic):

* file hashes and public IPs are the only indicator kinds sent automatically;
  domains and URLs need a manual lookup or the ``ti_auto_domains`` opt-in;
* private, loopback and reserved IPs (and URLs pointing at them) are never sent;
* domains/subdomains listed in ``ti_owned_domains`` are never sent;
* URLs are stripped of userinfo, query string and fragment before use.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .iocs import URL_TRAILING, classify_indicator, refang

PRIVATE_HOST_SUFFIXES = (".local", ".internal", ".corp", ".lan", ".localdomain", "localhost")


class TIError(RuntimeError):
    """Base error for threat-intelligence provider failures/policy refusals."""


class TIPolicyError(TIError):
    """The indicator is not allowed to be sent to threat intelligence."""


def _normalize_owned_entry(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    if text.startswith("*."):
        text = text[2:]
    text = text.lstrip(".").rstrip(".")
    if not text:
        return ""
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", text):
        raise ValueError(f"Invalid owned-domain entry: {raw!r}")
    return text


def normalize_owned_domains(value: Any) -> list[str]:
    """Accept a list or comma/newline-separated string; return normalised lowercase domains."""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        parts: list[Any] = re.split(r"[\s,;]+", value)
    elif isinstance(value, (list, tuple, set)):
        parts = list(value)
    else:
        raise ValueError("Owned domains must be a list or comma-separated string.")
    out: list[str] = []
    for raw in parts:
        domain = _normalize_owned_entry(raw)
        if domain and domain not in out:
            out.append(domain)
    return out


def is_owned_domain(host: str | None, owned_domains: Any) -> bool:
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for owned in normalize_owned_domains(owned_domains):
        if h == owned or h.endswith("." + owned):
            return True
    return False


def sanitize_url(value: str) -> str:
    """Strip userinfo, query and fragment from an http(s)/ftp URL; return '' if invalid."""
    raw = refang(str(value or "").strip()).strip(URL_TRAILING)
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https", "ftp"):
        return ""
    host = parts.hostname
    if not host:
        return ""
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        host_out = f"[{host}]" if ":" in host else host
    except ValueError:
        host_out = host
    try:
        port = parts.port
    except ValueError:
        return ""
    netloc = host_out + (f":{port}" if port else "")
    path = parts.path or ""
    return urlunsplit((scheme, netloc, path, "", ""))


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _url_host(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _reject_private_host(host: str) -> None:
    if not host:
        raise TIPolicyError("Could not determine the host of the indicator.")
    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            raise TIPolicyError("Private, loopback or reserved IP addresses are never sent to threat intelligence.")
        return
    except ValueError:
        pass
    if host == "localhost" or any(host.endswith(suffix) for suffix in PRIVATE_HOST_SUFFIXES) or "." not in host:
        raise TIPolicyError("Private or local hostnames are never sent to threat intelligence.")


def prepare_indicator(value: Any, indicator_type: str | None = None, *, owned_domains: Any = (),
                      mode: str = "manual", allow_auto_domains: bool = False) -> tuple[str, str]:
    """Validate and normalise an indicator for TI lookup; return (safe_value, kind).

    ``mode`` is ``"manual"`` (a person asked for this lookup) or ``"auto"``
    (automatic enrichment). Raises :class:`TIPolicyError` when the value must not
    be sent. The value itself decides its kind; ``indicator_type`` is accepted
    for backward compatibility and ignored when it conflicts.
    """
    raw = refang(str(value or "").strip()).strip().rstrip(".,;!?)]}>'\"")
    if not raw:
        raise TIPolicyError("Indicator is empty.")
    try:
        raw_ip = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
        ip_obj = ipaddress.ip_address(raw_ip)
        raw, kind = str(ip_obj), "ip"
    except ValueError:
        kind = classify_indicator(raw)
    if kind is None:
        raise TIPolicyError("Could not classify the indicator. Use an IPv4/IPv6 address, domain, URL, MD5/SHA1/SHA256 hash or email.")
    if kind == "email":
        raise TIPolicyError("Direct email indicator lookup is not supported; extract the domain instead.")
    if kind == "url":
        safe = sanitize_url(raw)
        if not safe:
            raise TIPolicyError("Invalid URL indicator.")
        raw = safe
        kind = "url"
    elif kind == "ip":
        raw = str(ipaddress.ip_address(raw))
        if not is_public_ip(raw):
            raise TIPolicyError("Private, loopback or reserved IP addresses are never sent to threat intelligence.")
    elif kind == "domain":
        raw = raw.lower().rstrip(".")
    elif kind in ("md5", "sha1", "sha256", "hash"):
        raw = raw.lower()
    host = raw if kind == "domain" else (_url_host(raw) if kind == "url" else "")
    if kind == "url":
        _reject_private_host(host)
    if host and is_owned_domain(host, owned_domains):
        raise TIPolicyError(f"Owned domain '{host}' is never sent to threat intelligence.")
    if mode == "auto" and kind in ("domain", "url") and not allow_auto_domains:
        raise TIPolicyError(
            "Automatic threat-intelligence enrichment sends file hashes and public IP addresses only; "
            "domains and URLs require a manual lookup or the ti_auto_domains setting."
        )
    return raw, kind


def get_ti_policy_from_store(store: Any) -> tuple[list[str], bool]:
    raw = store.get_setting("ti_owned_domains", None)
    if raw is None:
        raw = store.get_setting("owned_domains", [])
    try:
        owned = normalize_owned_domains(raw)
    except ValueError:
        owned = []
    auto = store.get_setting("ti_auto_domains", False) is True
    return owned, auto
