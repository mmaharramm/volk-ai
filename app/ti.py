"""Threat-intelligence providers: VirusTotal, Google Threat Intelligence.

VirusTotal API v3 and Google Threat Intelligence share the same base URL
(``https://www.virustotal.com/api/v3``) and API-key header (``x-apikey``).
Google TI additionally exposes collection search/actor/report endpoints under
``/intelligence/search`` and ``/collections``. This module keeps the provider
contract small: indicator lookup and (for Google TI) collection search.
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from . import tls
from .iocs import classify_indicator, defang, refang
from .json_fields import as_bool, as_int, as_string_list, clip_data, dig, parse_headers
from .ti_policy import TIError, TIPolicyError, normalize_owned_domains, prepare_indicator

TI_KINDS: dict[str, dict[str, Any]] = {
    "virustotal": {
        "label": "VirusTotal API v3",
        "description": "Indicator reputation and analysis statistics. Uses x-apikey authentication.",
        "base_url": "https://www.virustotal.com/api/v3",
        "supports_collections": False,
        "needs_key": True,
    },
    "google_ti": {
        "label": "Google Threat Intelligence (GTI)",
        "description": "Google TI / Mandiant collections plus indicator lookup through the unified VirusTotal v3 API. Uses x-apikey authentication; sends X-Tool: Volk so Google TI assessments can be returned.",
        "base_url": "https://www.virustotal.com/api/v3",
        "supports_collections": True,
        "needs_key": True,
    },
    "custom_http": {
        "label": "Custom HTTP / JSON API",
        "description": "Use an in-house or third-party read-only JSON API. Configure the endpoint, request fields, authentication header or query parameter and the JSON paths for the verdict, score, summary and references. No code change is needed for another service.",
        "base_url": "",
        "supports_collections": False,
        "needs_key": False,
        "config_fields": [
            {"key": "base_url", "label": "Base URL", "placeholder": "https://ti.internal/api"},
            {"key": "lookup_path", "label": "Lookup path", "default": "/lookup", "placeholder": "/lookup or /v1/lookup"},
            {"key": "lookup_url", "label": "Full lookup URL template (optional)", "placeholder": "https://ti.internal/lookup/{type}/{indicator}"},
            {"key": "method", "label": "HTTP method (GET or POST)", "default": "GET"},
            {"key": "query_param", "label": "Indicator parameter / JSON field", "default": "indicator"},
            {"key": "type_param", "label": "Indicator type parameter / JSON field (optional)", "default": "type"},
            {"key": "auth_header", "label": "API key header name", "default": "Authorization"},
            {"key": "auth_prefix", "label": "API key header prefix", "default": "Bearer"},
            {"key": "api_key_param", "label": "API key query parameter (optional)", "default": ""},
            {"key": "api_key_body_param", "label": "API key JSON body field for POST (optional)", "default": ""},
            {"key": "extra_params_json", "label": "Extra request parameters JSON object for lookup and collection requests (optional; not for secrets)", "default": ""},
            {"key": "verdict_field", "label": "Verdict JSON path (empty to disable)", "default": "verdict"},
            {"key": "score_field", "label": "Score JSON path (optional)", "default": "score"},
            {"key": "severity_field", "label": "Severity JSON path (optional)", "default": "severity"},
            {"key": "summary_field", "label": "Summary JSON path (optional)", "default": "summary"},
            {"key": "details_field", "label": "Details JSON path (optional)", "default": "details"},
            {"key": "references_field", "label": "References JSON path (optional)", "default": "references"},
            {"key": "tags_field", "label": "Tags JSON path (optional)", "default": "tags"},
            {"key": "detection_summary_field", "label": "Engine counts JSON path (optional)", "default": "detection_summary"},
            {"key": "verdict_map", "label": "Verdict map JSON (optional; maps provider values to malicious, suspicious, benign or unknown)", "default": ""},
            {"key": "malicious_score_min", "label": "Score verdict: malicious at score >= (optional, 0-100)", "default": ""},
            {"key": "suspicious_score_min", "label": "Score verdict: suspicious at score >= (optional, 0-100)", "default": ""},
            {"key": "benign_score_max", "label": "Score verdict: benign at score <= (optional, 0-100)", "default": ""},
            {"key": "reference_url", "label": "Reference URL template (optional)", "placeholder": "https://ti.internal/indicator/{indicator}"},
            {"key": "test_indicator", "label": "Test indicator", "default": "8.8.8.8"},
            {"key": "test_type", "label": "Test indicator type", "default": "ip"},
            {"key": "timeout_seconds", "label": "Timeout (s)", "default": "30"},
            {"key": "verify_tls", "label": "Verify TLS (true/false)", "default": "true"},
            {"key": "supports_collections", "label": "Supports collection search (true/false)", "default": "false"},
            {"key": "collection_path", "label": "Collection search path", "default": "/search"},
            {"key": "collection_method", "label": "Collection HTTP method (GET or POST)", "default": "GET"},
            {"key": "collection_query_param", "label": "Collection query parameter / JSON field", "default": "q"},
            {"key": "collection_limit_param", "label": "Collection limit parameter", "default": "limit"},
            {"key": "collection_rows_path", "label": "Collection rows JSON path", "default": "data"},
        ],
    },
}


def supports_collections(provider: dict[str, Any]) -> bool:
    """Whether a configured threat-intelligence provider offers collection/actor search."""
    kind = str(provider.get("kind") or "")
    if kind == "google_ti":
        return True
    if kind == "virustotal":
        return False
    meta = TI_KINDS.get(kind, {})
    cfg = provider.get("config") or {}
    return as_bool(cfg.get("supports_collections"), default=bool(meta.get("supports_collections")))


def _replace_placeholders(template: str, values: dict[str, str]) -> str:
    out = str(template or "")
    for key, value in values.items():
        out = out.replace("{" + key + "}", value)
    return out


def _custom_verdict_map(config: dict[str, Any]) -> dict[str, str]:
    default = {
        "malicious": "malicious", "malware": "malicious", "threat": "malicious", "bad": "malicious",
        "positive": "malicious", "high": "malicious",
        "suspicious": "suspicious", "suspicion": "suspicious", "medium": "suspicious", "warning": "suspicious",
        "benign": "benign", "clean": "benign", "harmless": "benign", "safe": "benign",
        "good": "benign", "low": "benign", "not_malicious": "benign", "no_threat": "benign",
        "unknown": "unknown", "none": "unknown", "no_record": "unknown", "not_found": "unknown",
        "unrated": "unknown", "undetected": "unknown",
    }
    raw = config.get("verdict_map")
    if isinstance(raw, str):
        raw = raw.strip()
        if not raw:
            return default
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise TIError("verdict_map must be a JSON object mapping provider values to malicious, suspicious, benign or unknown.") from exc
    if not isinstance(raw, dict) or not raw:
        return default
    merged = dict(default)
    allowed = {"malicious", "suspicious", "benign", "unknown"}
    for key, value in raw.items():
        key_text, value_text = str(key or "").strip().lower(), str(value or "").strip().lower()
        if not key_text or value_text not in allowed:
            raise TIError("verdict_map must map provider values to malicious, suspicious, benign or unknown.")
        merged[key_text] = value_text
    return merged


def _custom_headers(config: dict[str, Any], extra: dict[str, Any] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {"accept": "application/json"}
    try:
        if extra:
            headers.update(parse_headers(extra))
        raw = config.get("headers_json")  # legacy plaintext config for direct callers; migrated on store startup
        if raw:
            headers.update(parse_headers(raw))
    except ValueError as exc:
        raise TIError(str(exc)) from exc
    return headers


def _custom_verdict(raw: Any, mapping: dict[str, str]) -> tuple[str, str]:
    text = str(raw or "").strip().lower()
    if not text:
        return "unknown", "none"
    value = mapping.get(text)
    if value is None:
        for suffix in ("verdict_", "status_"):
            if text.startswith(suffix):
                value = mapping.get(text[len(suffix):])
                break
    return value or "unknown", "provider_mapping"


def _cfg_path(config: dict[str, Any], key: str, default: str) -> str:
    """A configured JSON path. An explicitly empty value disables an optional path."""
    if key in config and config.get(key) is not None:
        return str(config.get(key)).strip()
    return default


def _cfg_timeout(config: dict[str, Any], default: float) -> float:
    try:
        value = float(config.get("timeout_seconds") or default)
    except (TypeError, ValueError) as exc:
        raise TIError("Timeout must be a number of seconds.") from exc
    return max(1.0, min(value, 120.0))


def _custom_extra_params(config: dict[str, Any]) -> dict[str, Any]:
    """Optional static query/body parameters for an in-house API. Secrets belong in auth/headers, not here."""
    raw = config.get("extra_params_json")
    if raw is None or (isinstance(raw, str) and not raw.strip()) or raw == {}:
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise TIError("extra_params_json must be a JSON object of request parameters.") from exc
    if not isinstance(raw, dict):
        raise TIError("extra_params_json must be a JSON object of request parameters.")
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
            raise TIError("extra_params_json values must be strings, numbers, booleans or short lists.")
    return out


def _score_cutoff(config: dict[str, Any], key: str) -> float | None:
    raw = config.get(key)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise TIError(f"{key} must be a number between 0 and 100.") from exc
    if not 0 <= value <= 100:
        raise TIError(f"{key} must be a number between 0 and 100.")
    return value


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


_GUI_PATHS = {"ip": "ip-address", "domain": "domain", "url": "url", "hash": "file", "md5": "file", "sha1": "file", "sha256": "file"}


def _gui_url(indicator_type: str, indicator: str, data_id: str = "") -> str:
    """The public web page for an indicator. Note ip-address, domain, file and url are singular sections."""
    section = _GUI_PATHS.get(indicator_type)
    if not section:
        return ""
    ident = data_id or (indicator if indicator_type != "url" else _vt_url_id(refang(indicator)))
    return f"https://www.virustotal.com/gui/{section}/{ident}"


def _type_to_path(kind: str, indicator: str) -> tuple[str, str]:
    if kind == "ip":
        return "ip_addresses", indicator
    if kind == "domain":
        return "domains", indicator
    if kind in ("md5", "sha1", "sha256", "hash"):
        return "files", indicator
    if kind == "url":
        return "urls", _vt_url_id(indicator)
    raise TIError(f"Unsupported indicator type for lookup: {kind}")


def _to_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _timestamp(value: Any) -> str | None:
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str) and value.strip():
        return value.strip()[:40]
    return None


def _unique(values: Any, limit: int = 12) -> list[str]:
    out: list[str] = []
    for value in values or []:
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def _top_detections(attrs: dict[str, Any]) -> list[dict[str, str]]:
    raw = attrs.get("last_analysis_results")
    if not isinstance(raw, dict):
        return []
    out: list[dict[str, str]] = []
    for engine, row in raw.items():
        if not isinstance(row, dict):
            continue
        category = str(row.get("category") or "").lower()
        if category not in ("malicious", "suspicious"):
            continue
        item = {"engine": str(engine)[:80], "category": category, "result": str(row.get("result") or "")[:160]}
        if row.get("method"):
            item["method"] = str(row.get("method"))[:40]
        out.append(item)
    out.sort(key=lambda x: (0 if x["category"] == "malicious" else 1, x["engine"].lower()))
    return out[:12]


def normalize_vt(provider: str, indicator: str, indicator_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = (payload or {}).get("data") or {}
    attrs = data.get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    malicious = _to_int(stats.get("malicious"))
    suspicious = _to_int(stats.get("suspicious"))
    harmless = _to_int(stats.get("harmless"))
    undetected = _to_int(stats.get("undetected"))
    total = malicious + suspicious + harmless + undetected
    flagged = malicious + suspicious

    # Prefer the provider's threat assessment when present.
    gti = attrs.get("gti_assessment") or {}
    gti_score = None
    gti_verdict = None
    gti_severity = None
    if isinstance(gti, dict):
        def _value(key: str) -> Any:
            raw = gti.get(key)
            return raw.get("value") if isinstance(raw, dict) else raw
        try:
            gti_score = max(0, min(100, int(round(float(_value("threat_score"))))))
        except (TypeError, ValueError):
            gti_score = None
        raw_verdict = str(_value("verdict") or "").lower().removeprefix("verdict_") or None
        gti_verdict = raw_verdict
        gti_severity = str(_value("severity") or "").lower().removeprefix("severity_") or None

    verdict_map = {"malicious": "malicious", "suspicious": "suspicious", "benign": "benign", "undetected": "unknown", "unknown": "unknown"}
    if gti_verdict in verdict_map:
        verdict = verdict_map[gti_verdict]
        verdict_source = "provider_assessment"
    elif malicious >= 3:
        verdict = "malicious"
        verdict_source = "engine_detections"
    elif malicious > 0 or suspicious > 0:
        verdict = "suspicious"
        verdict_source = "engine_detections"
    else:
        verdict = "unknown"
        verdict_source = "engine_detections" if total else "none"

    score = gti_score
    score_kind = "provider_assessment" if gti_score is not None else None
    if score is None and total:
        score = int(round(100 * (malicious + 0.5 * suspicious) / max(total, 1)))
        score_kind = "engine_ratio"

    ptc = attrs.get("popular_threat_classification") if isinstance(attrs.get("popular_threat_classification"), dict) else {}
    threat_label = str(ptc.get("suggested_threat_label") or "").strip() or None
    threat_categories = _unique([(x.get("value") if isinstance(x, dict) else x) for x in ptc.get("popular_threat_category") or []], 8)
    threat_names = _unique([(x.get("value") if isinstance(x, dict) else x) for x in ptc.get("popular_threat_name") or []], 8)
    tags = _unique([str(t) for t in (attrs.get("tags") or [])], 12)
    categories = _unique(list((attrs.get("categories") or {}).values()) if isinstance(attrs.get("categories"), dict) else (attrs.get("categories") or []), 8)
    families = _unique([*([threat_label] if threat_label else []), *threat_categories, *threat_names, *tags], 12)
    meaning = attrs.get("meaningful_name") or attrs.get("name") or None
    top_detections = _top_detections(attrs)

    summary_bits = [f"{provider} lookup for {defang(indicator)} ({indicator_type})."]
    if total:
        if flagged:
            summary_bits.append(f"{flagged} of {total} engines flagged it: {malicious} malicious, {suspicious} suspicious, {harmless} harmless, {undetected} undetected.")
        else:
            summary_bits.append(f"No malicious or suspicious engine detections were reported ({total} engines: {harmless} harmless, {undetected} undetected). This does not prove the indicator is safe.")
    else:
        summary_bits.append("No engine statistics were returned, so treat this result as unknown.")
    if gti_verdict:
        gti_bits = f"Provider verdict: {gti_verdict}"
        if gti_score is not None:
            gti_bits += f", threat score {gti_score}"
        if gti_severity:
            gti_bits += f", severity {gti_severity}"
        summary_bits.append(gti_bits + ".")
    if attrs.get("reputation") is not None:
        summary_bits.append(f"Community reputation: {attrs.get('reputation')}.")
    if families:
        summary_bits.append(f"Threat labels: {', '.join(families)}.")
    if attrs.get("type_description"):
        summary_bits.append(f"Type: {attrs.get('type_description')}.")
    if meaning and str(meaning).lower() != str(indicator).lower():
        summary_bits.append(f"Name: {meaning}.")
    owner_parts = []
    if attrs.get("as_owner"):
        owner_parts.append(str(attrs["as_owner"]))
    if attrs.get("asn") is not None:
        owner_parts.append(f"AS{attrs['asn']}")
    if attrs.get("country"):
        owner_parts.append(str(attrs["country"]))
    if owner_parts:
        summary_bits.append("Network: " + ", ".join(owner_parts) + ".")
    if attrs.get("registrar"):
        summary_bits.append(f"Registrar: {attrs['registrar']}.")

    total_votes = attrs.get("total_votes") if isinstance(attrs.get("total_votes"), dict) else None
    details: dict[str, Any] = {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected} if total or stats else {},
        "gti_assessment": gti or None,
        "gti_verdict": gti_verdict,
        "gti_score": gti_score,
        "gti_severity": gti_severity,
        "verdict_source": verdict_source,
        "score_kind": score_kind,
        "reputation": attrs.get("reputation"),
        "meaningful_name": meaning,
        "threat_label": threat_label,
        "threat_categories": threat_categories,
        "threat_names": threat_names,
        "tags": tags,
        "categories": categories,
        "type_description": attrs.get("type_description"),
        "top_detections": top_detections,
        "last_analysis_date": _timestamp(attrs.get("last_analysis_date")),
        "times_submitted": attrs.get("times_submitted"),
        "total_votes": {k: _to_int(total_votes.get(k)) for k in ("harmless", "malicious")} if total_votes else None,
        "as_owner": attrs.get("as_owner"),
        "asn": attrs.get("asn"),
        "network": attrs.get("network"),
        "country": attrs.get("country"),
        "continent": attrs.get("continent"),
        "regional_internet_registry": attrs.get("regional_internet_registry"),
        "registrar": attrs.get("registrar"),
        "creation_date": _timestamp(attrs.get("creation_date")),
        "size": attrs.get("size"),
        "magic": attrs.get("magic"),
        "final_url": attrs.get("final_url"),
        "title": attrs.get("title"),
    }
    details = {k: v for k, v in details.items() if v is not None and v != "" and v != [] and v != {}}
    gui_url = _gui_url(indicator_type, indicator, str(data.get("id") or ""))
    return {
        "provider": provider,
        "indicator": refang(indicator),
        "indicator_type": indicator_type,
        "verdict": verdict,
        "verdict_source": verdict_source,
        "score": score,
        "score_kind": score_kind,
        "detection_summary": {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected, "flagged": flagged, "engines_total": total, "ratio": f"{flagged}/{total}" if total else ""},
        "reputation": attrs.get("reputation"),
        "gti_verdict": gti_verdict,
        "gti_score": gti_score,
        "gti_severity": gti_severity,
        "top_detections": top_detections,
        "tags": tags,
        "summary": " ".join(b for b in summary_bits if b),
        "references": [gui_url] if gui_url else [],
        "details": details,
        "source": provider,
    }


class TIProvider:
    def __init__(self, cfg: dict[str, Any], *, mode: str | None = None, owned_domains: Any = None,
                 allow_auto_domains: bool | None = None) -> None:
        self.cfg = cfg
        self.kind = cfg["kind"]
        self.name = cfg.get("name") or cfg["kind"]
        self.config = cfg.get("config") or {}
        self.api_key = cfg.get("api_key") or ""
        self.ca_cert = cfg.get("ca_cert") or ""
        self.username = cfg.get("username") or ""
        self.password = cfg.get("password") or ""
        self.extra_headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        self.base_url = (self.config.get("base_url") or TI_KINDS.get(self.kind, {}).get("base_url") or "").rstrip("/")
        self.timeout = float(self.config.get("timeout_seconds") or 30)
        # Workflow providers come from Store and carry the injected policy marker, so they default to
        # automatic enrichment; standalone/manual callers default to a person-requested lookup.
        if mode is None:
            mode = "auto" if ("_ti_auto_domains" in cfg or "ti_auto_domains" in cfg) else "manual"
        self.mode = "auto" if mode == "auto" else "manual"
        raw_owned = owned_domains if owned_domains is not None else cfg.get(
            "_owned_domains", cfg.get("ti_owned_domains", cfg.get("owned_domains"))
        )
        try:
            self.owned_domains = normalize_owned_domains(raw_owned)
        except ValueError:
            self.owned_domains = []
        if allow_auto_domains is None:
            allow_auto_domains = cfg.get("_ti_auto_domains", cfg.get("ti_auto_domains", False))
        self.allow_auto_domains = bool(allow_auto_domains)

    def _verify(self) -> Any:
        return tls.verify_for(self.ca_cert, verify_tls=as_bool(self.config.get("verify_tls"), default=True))

    def _headers(self) -> dict[str, str]:
        headers = {"accept": "application/json", "x-apikey": self.api_key}
        if self.kind == "google_ti":
            headers["X-Tool"] = "Volk"
        return headers

    def _custom_auth(self, headers: dict[str, str], params: dict[str, Any], body: dict[str, Any] | None = None) -> None:
        """Put encrypted credentials in the configured header, query parameter, POST body or Basic auth header."""
        def set_header(name: str, value: str) -> None:
            for existing in [k for k in headers if k.lower() == name.lower()]:
                del headers[existing]
            headers[name[:100]] = value

        if self.api_key:
            body_param = str(self.config.get("api_key_body_param") or "").strip()
            if body is not None and body_param:
                body[body_param[:80]] = self.api_key
                return
            param = str(self.config.get("api_key_param") or "").strip()
            if param:
                params[param[:80]] = self.api_key
                return
            header = str(self.config.get("auth_header") or "Authorization").strip()
            if not header or any(c in header for c in "\r\n:"):
                raise TIError("The configured API key header name is invalid.")
            prefix = str(self.config.get("auth_prefix") if self.config.get("auth_prefix") is not None else "Bearer").strip()
            value = (prefix + " " + self.api_key).strip() if prefix else self.api_key
            if any(c in value for c in "\r\n"):
                raise TIError("The API key contains invalid header characters.")
            set_header(header, value)
            return
        if self.username or self.password:
            if not self.username or not self.password:
                raise TIError("Basic authentication requires both a username and a password.")
            token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            set_header("Authorization", f"Basic {token}")

    def _custom_url(self, ind: str, itype: str) -> str:
        template = str(self.config.get("lookup_url") or "").strip()
        values = {"base_url": self.base_url, "indicator": quote(ind, safe=""), "indicator_encoded": quote(ind, safe=""),
                  "type": quote(itype, safe="")}
        if template:
            return _replace_placeholders(template, values)
        base = str(self.base_url or "").strip().rstrip("/")
        if not base:
            raise TIError(f"{self.name} has no base URL or lookup URL template configured.")
        path = str(self.config.get("lookup_path") or "/lookup").strip()
        if not path.startswith("/"):
            path = "/" + path
        return base + _replace_placeholders(path, values)

    def _custom_lookup(self, ind: str, itype: str) -> dict[str, Any]:
        method = str(self.config.get("method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            raise TIError("Custom provider method must be GET or POST.")
        url = self._custom_url(ind, itype)
        headers = _custom_headers(self.config, self.extra_headers)
        extra = _custom_extra_params(self.config)
        params: dict[str, Any] = dict(extra) if method == "GET" else {}
        template = str(self.config.get("lookup_url") or self.config.get("lookup_path") or "")
        has_indicator = "{indicator}" in template or "{indicator_encoded}" in template
        has_type = "{type}" in template
        query_param = str(self.config.get("query_param") if self.config.get("query_param") is not None else "indicator").strip()
        type_param = str(self.config.get("type_param") if self.config.get("type_param") is not None else "type").strip()
        timeout = _cfg_timeout(self.config, self.timeout or 30)
        verify = self._verify()
        body: dict[str, Any] | None = None
        if method == "GET":
            if query_param and not has_indicator:
                params[query_param[:80]] = ind
            if type_param and not has_type:
                params[type_param[:80]] = itype
            self._custom_auth(headers, params)
        else:
            body = dict(extra)
            if query_param and not has_indicator:
                body[query_param[:80]] = ind
            if type_param and not has_type:
                body[type_param[:80]] = itype
            self._custom_auth(headers, params, body)
        try:
            if method == "GET":
                resp = httpx.get(url, params=params or None, headers=headers, timeout=timeout, verify=verify)
            else:
                headers.setdefault("content-type", "application/json")
                resp = httpx.post(url, params=params or None, json=body, headers=headers, timeout=timeout, verify=verify)
        except httpx.HTTPError as exc:
            raise TIError(f"{self.name} request failed ({type(exc).__name__}). Check the endpoint and network.") from exc
        if resp.status_code == 404:
            return self._custom_result(ind, itype, "unknown", "no_record", {
                "summary": f"{self.name} has no record for {defang(ind)}. No record is not proof that the indicator is safe."})
        if resp.status_code in (401, 403):
            raise TIError(f"{self.name} rejected the credentials ({resp.status_code}).")
        if resp.status_code == 429:
            raise TIError(f"{self.name} rate limit reached (429). Try again later or reduce lookups per run.")
        if resp.status_code >= 400:
            raise TIError(f"{self.name} API error {resp.status_code}: {resp.text[:300]}")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise TIError(f"{self.name} sent a reply that is not JSON. Check the endpoint and response mapping.") from exc
        if isinstance(payload, list):
            payload = {"results": payload}
        if not isinstance(payload, dict):
            raise TIError(f"{self.name} sent an unexpected JSON response.")
        mapping = _custom_verdict_map(self.config)
        verdict_path = _cfg_path(self.config, "verdict_field", "verdict")
        raw_verdict = dig(payload, verdict_path) if verdict_path else None
        verdict, source = _custom_verdict(raw_verdict, mapping)
        score_path = _cfg_path(self.config, "score_field", "score")
        score_raw = dig(payload, score_path) if score_path else None
        score = None
        if score_raw is not None and score_raw != "":
            try:
                score = max(0, min(100, int(round(float(score_raw)))))
            except (TypeError, ValueError):
                score = None
        mal_min = _score_cutoff(self.config, "malicious_score_min")
        susp_min = _score_cutoff(self.config, "suspicious_score_min")
        benign_max = _score_cutoff(self.config, "benign_score_max")
        if verdict == "unknown" and score is not None:
            if mal_min is not None and score >= mal_min:
                verdict, source = "malicious", "score_threshold"
            elif susp_min is not None and score >= susp_min:
                verdict, source = "suspicious", "score_threshold"
            elif benign_max is not None and score <= benign_max:
                verdict, source = "benign", "score_threshold"
        severity_path = _cfg_path(self.config, "severity_field", "severity")
        severity_raw = dig(payload, severity_path) if severity_path else None
        severity = str(severity_raw or "").strip()[:60].lower() or None
        summary_path = _cfg_path(self.config, "summary_field", "summary")
        summary = str(dig(payload, summary_path) or "").strip()[:2000] if summary_path else ""
        details_path = _cfg_path(self.config, "details_field", "details")
        details_raw = dig(payload, details_path) if details_path else None
        details = clip_data(details_raw if details_raw is not None else payload)
        if not isinstance(details, dict):
            details = {"value": details}
        tags_path = _cfg_path(self.config, "tags_field", "tags")
        tags = as_string_list(dig(payload, tags_path), limit=12, width=160) if tags_path else []
        references: list[str] = []
        refs_path = _cfg_path(self.config, "references_field", "references")
        raw_refs = dig(payload, refs_path) if refs_path else None
        for ref in as_string_list(raw_refs, limit=10, width=1000):
            try:
                parts = urlsplit(ref)
            except ValueError:
                continue
            if parts.scheme in ("http", "https") and parts.netloc and ref not in references:
                references.append(ref)
        ref_template = str(self.config.get("reference_url") or "").strip()
        if ref_template:
            ref = _replace_placeholders(ref_template, {"indicator": quote(defang(ind), safe=""), "type": quote(itype, safe=""),
                                                       "base_url": self.base_url})
            try:
                parts = urlsplit(ref)
            except ValueError:
                parts = None
            if parts and parts.scheme in ("http", "https") and parts.netloc and ref not in references:
                references.append(ref)
        ds_path = _cfg_path(self.config, "detection_summary_field", "detection_summary")
        ds_raw = dig(payload, ds_path) if ds_path else None
        ds = {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "flagged": 0, "engines_total": 0, "ratio": ""}
        if isinstance(ds_raw, dict):
            malicious = as_int(ds_raw.get("malicious"), 0)
            suspicious = as_int(ds_raw.get("suspicious"), 0)
            harmless = as_int(ds_raw.get("harmless"), 0)
            undetected = as_int(ds_raw.get("undetected"), 0)
            total = malicious + suspicious + harmless + undetected
            flagged = malicious + suspicious
            ds = {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected,
                  "flagged": flagged, "engines_total": total, "ratio": f"{flagged}/{total}" if total else ""}
        if not summary:
            bits = [f"{self.name} lookup for {defang(ind)} ({itype}).", f"Provider verdict: {str(raw_verdict if raw_verdict not in (None, '') else verdict)[:80]}."]
            if score is not None:
                bits.append(f"Score: {score}.")
            if severity:
                bits.append(f"Severity: {severity}.")
            summary = " ".join(bits)
        if verdict in ("benign", "unknown"):
            summary = (summary + " This provider result does not prove that the indicator is safe.").strip()
        return self._custom_result(ind, itype, verdict, source, {
            "summary": summary, "score": score, "severity": severity, "provider_verdict": str(raw_verdict)[:80] if raw_verdict not in (None, "") else None,
            "detection_summary": ds, "tags": tags, "references": references, "details": details,
        })

    def _custom_result(self, ind: str, itype: str, verdict: str, source: str, extra: dict[str, Any]) -> dict[str, Any]:
        return {
            "provider": self.name, "indicator": refang(ind), "indicator_type": itype,
            "verdict": verdict, "verdict_source": source,
            "score": extra.get("score"), "score_kind": "provider_assessment" if extra.get("score") is not None else None,
            "detection_summary": extra.get("detection_summary") or {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "flagged": 0, "engines_total": 0, "ratio": ""},
            "reputation": None, "gti_verdict": None, "gti_score": None, "gti_severity": None,
            "provider_verdict": extra.get("provider_verdict"), "severity": extra.get("severity"),
            "top_detections": [], "tags": extra.get("tags") or [],
            "summary": extra.get("summary") or f"{self.name} lookup for {defang(ind)} ({itype}).",
            "references": extra.get("references") or [], "details": extra.get("details") or {}, "source": self.name,
        }

    def _custom_collection_search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        if not supports_collections(self.cfg):
            raise TIError(f"{self.name} does not support collection search. Enable collection search in the provider settings or choose a provider that offers it.")
        base = str(self.base_url or "").strip().rstrip("/")
        if not base:
            raise TIError(f"{self.name} has no base URL configured.")
        path = str(self.config.get("collection_path") or "/search").strip()
        if not path.startswith("/"):
            path = "/" + path
        headers = _custom_headers(self.config, self.extra_headers)
        extra = _custom_extra_params(self.config)
        method = str(self.config.get("collection_method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            raise TIError("Custom provider collection method must be GET or POST.")
        params: dict[str, Any] = dict(extra) if method == "GET" else {}
        target: dict[str, Any] = params if method == "GET" else dict(extra)
        qp = str(self.config.get("collection_query_param") or "q").strip()
        lp = str(self.config.get("collection_limit_param") or "limit").strip()
        if qp:
            target[qp[:80]] = str(query).strip()[:500]
        if lp:
            target[lp[:80]] = max(1, min(int(limit or 10), 50))
        self._custom_auth(headers, params, target if method == "POST" else None)
        timeout = _cfg_timeout(self.config, self.timeout or 30)
        verify = self._verify()
        try:
            if method == "GET":
                resp = httpx.get(base + path, params=target or None, headers=headers, timeout=timeout, verify=verify)
            else:
                headers.setdefault("content-type", "application/json")
                resp = httpx.post(base + path, params=params or None, json=target, headers=headers, timeout=timeout, verify=verify)
        except httpx.HTTPError as exc:
            raise TIError(f"{self.name} collection search failed ({type(exc).__name__}).") from exc
        if resp.status_code in (401, 403):
            raise TIError(f"{self.name} rejected the credentials for collection search ({resp.status_code}).")
        if resp.status_code == 429:
            raise TIError(f"{self.name} rate limit reached (429). Try again later or reduce searches per run.")
        if resp.status_code >= 400:
            raise TIError(f"{self.name} collection search error {resp.status_code}: {resp.text[:300]}")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise TIError(f"{self.name} collection search reply is not JSON.") from exc
        rows_path = _cfg_path(self.config, "collection_rows_path", "data")
        rows = dig(payload, rows_path) if rows_path else payload
        if isinstance(rows, dict):
            rows = list(rows.values())
        if not isinstance(rows, list):
            raise TIError(f"{self.name} collection search response did not contain a list at '{rows_path or 'root'}'.")
        out: list[dict[str, Any]] = []
        for item in rows[:limit]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
            out.append({
                "id": item.get("id") or attrs.get("id"),
                "type": item.get("type") or attrs.get("type"),
                "collection_type": attrs.get("collection_type") or item.get("collection_type") or item.get("type"),
                "name": attrs.get("name") or attrs.get("title") or item.get("name") or item.get("title") or item.get("id"),
                "description": str(attrs.get("description") or attrs.get("summary") or item.get("description") or item.get("summary") or "")[:800],
                "links": item.get("links") or attrs.get("links") or {},
            })
        return out

    def lookup(self, indicator: str, indicator_type: str | None = None) -> dict[str, Any]:
        ind, itype = prepare_indicator(
            indicator, indicator_type, owned_domains=self.owned_domains, mode=self.mode,
            allow_auto_domains=self.allow_auto_domains,
        )
        if self.kind == "custom_http":
            return self._custom_lookup(ind, itype)
        if not self.api_key:
            raise TIError(f"{self.name} has no API key configured.")
        path, ident = _type_to_path(itype, ind)
        url = f"{self.base_url}/{path}/{ident}"
        try:
            resp = httpx.get(url, headers=self._headers(), timeout=self.timeout, verify=self._verify())
        except httpx.HTTPError as exc:
            raise TIError(f"{self.name} request failed: {exc}") from exc
        if resp.status_code == 404:
            return {
                "provider": self.name, "indicator": defang(ind), "indicator_type": itype, "verdict": "unknown",
                "verdict_source": "no_record", "score": None, "score_kind": None,
                "detection_summary": {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "flagged": 0, "engines_total": 0, "ratio": ""},
                "reputation": None, "gti_verdict": None, "gti_score": None, "gti_severity": None, "top_detections": [],
                "tags": [], "summary": f"{self.name} has no record for {defang(ind)}. No record is not proof that the indicator is safe.",
                "references": [], "details": {},
            }
        if resp.status_code == 401:
            raise TIError(f"{self.name} rejected the API key (401).")
        if resp.status_code == 429:
            raise TIError(f"{self.name} rate limit reached (429). Try again later or reduce lookups per run.")
        if resp.status_code >= 400:
            raise TIError(f"{self.name} API error {resp.status_code}: {resp.text[:300]}")
        return normalize_vt(self.name, ind, itype, resp.json())

    def search_collections(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        if self.kind == "custom_http":
            return self._custom_collection_search(query, limit)
        if self.kind != "google_ti":
            raise TIError(f"{self.name} does not support collection search. Use a provider that offers collection search.")
        if not self.api_key:
            raise TIError(f"{self.name} has no API key configured.")
        url = f"{self.base_url}/intelligence/search"
        # Google TI search accepts a Lucene-like query; ensure it is human-friendly if no field syntax was supplied.
        q = query.strip()
        if ":" not in q and not any(op in q for op in (" AND ", " OR ")):
            q = f"{q} AND entity:collection AND (collection_type:threat-actor OR collection_type:report OR collection_type:malware-family OR collection_type:campaign)"
        try:
            resp = httpx.get(url, params={"query": q, "limit": limit}, headers=self._headers(), timeout=self.timeout, verify=self._verify())
        except httpx.HTTPError as exc:
            raise TIError(f"{self.name} collection search failed: {exc}") from exc
        if resp.status_code >= 400:
            raise TIError(f"{self.name} collection search error {resp.status_code}: {resp.text[:300]}")
        data = resp.json()
        items = data.get("data") or []
        out: list[dict[str, Any]] = []
        for item in items[:limit]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            out.append({
                "id": item.get("id"),
                "type": item.get("type"),
                "collection_type": attrs.get("collection_type") or item.get("collection_type"),
                "name": attrs.get("name") or attrs.get("title") or item.get("id"),
                "description": (attrs.get("description") or attrs.get("summary") or "")[:800],
                "links": item.get("links") or {},
            })
        return out

    def test(self) -> dict[str, Any]:
        if self.kind == "custom_http":
            test_indicator = str(self.config.get("test_indicator") or "8.8.8.8").strip()
            test_type = str(self.config.get("test_type") or "ip").strip() or None
        else:
            if not self.api_key:
                return {"ok": False, "message": "No API key configured."}
            test_indicator, test_type = "8.8.8.8", "ip"
        try:
            # A cheap, stable indicator lookup validates the key and endpoint.
            result = self.lookup(test_indicator, test_type)
            return {"ok": True, "message": f"Connected to {self.name}; test lookup returned verdict '{result.get('verdict')}'."}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "message": str(exc)}


def test_ti_provider(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        return TIProvider(cfg).test()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": str(exc)}
