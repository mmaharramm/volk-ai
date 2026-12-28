"""Indicator extraction, normalisation, defanging and re-fanging."""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .tlds import TLDS

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
HASH_RE = re.compile(
    r"(?<![0-9a-fA-F])(?=(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})(?![0-9a-fA-F]))"
    r"[0-9a-fA-F]{32,128}(?![0-9a-fA-F])"
)
IPV4_RE = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?(?![\w]|\.\d)")
IPV4_BODY = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IPV4_RANGE_RE = re.compile(rf"(?<![\w.])({IPV4_BODY})/(?:3[0-2]|[12]?\d)(?![\w]|\.\d)")
URL_RE = re.compile(r"\b(?:https?|hxxps?|ftp)://[^\s<>\"'\)\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b",
    re.IGNORECASE,
)
# Unicode labels, including the punycode prefix xn--. The trailing boundary keeps a
# match from starting inside a longer name such as "bücher-evil.com" -> "evil.com".
_LABEL = r"[^\W_](?:[\w\-]{0,61}[^\W_])?"
_TLD_LABEL = r"(?:xn--[a-z0-9-]{1,59}|[^\W\d_]{2,24})"
DOMAIN_TOKEN_RE = re.compile(rf"(?<![\w.\-])(?:{_LABEL}\.)+{_TLD_LABEL}(?![\w\-])", re.UNICODE | re.IGNORECASE)
_BROKEN_DOMAIN_RE = re.compile(
    r"(?<![\w.\-])(?P<first>[^\W_][\w\-]{0,61}-)[ \t]*\r?\n[ \t]*(?P<second>[^\W_][\w-]{0,62}(?:\.[\w-]+)+)(?![\w\-])",
    re.UNICODE,
)
_BROKEN_HASH_RE = re.compile(
    r"(?<![0-9a-fA-F])(?P<first>[0-9a-fA-F]{16,64})[ \t]*\r?\n[ \t]*(?P<second>[0-9a-fA-F]{16,64})(?![0-9a-fA-F])"
)
PY_UNICODE_RE = re.compile(r"[^\x00-\x7f]")
PRIVATE_HOST_SUFFIXES = (".local", ".internal", ".corp", ".lan", ".localdomain", "localhost")
BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "office.com", "office365.com", "live.com",
    "google.com", "googleapis.com", "gstatic.com", "github.com", "githubusercontent.com", "mozilla.org",
    "cloudflare.com", "amazonaws.com", "digicert.com", "verisign.com", "sectigo.com", "letsencrypt.org",
    "w3.org", "schema.org", "xmlsoap.org", "msftncsi.com", "msedge.net", "windows.net", "azure.com",
}
FILE_SUFFIXES = {
    "exe", "dll", "ps1", "bat", "cmd", "js", "vbs", "tmp", "log", "txt", "json", "xml", "html", "htm",
    "php", "aspx", "jsp", "py", "sh", "zip", "rar", "pdf", "doc", "docx", "xls", "xlsx", "csv", "png",
    "jpg", "jpeg", "gif", "svg", "css", "map", "yml", "yaml", "ini", "conf", "sys", "bin", "dat",
    "docm", "xlsm", "pptm", "lnk", "hta", "iso", "img", "vhd", "vhdx", "scr", "reg", "msi", "cab", "jar",
    "apk", "elf", "so", "dylib", "psm1", "vbe", "jse", "wsf", "cpl", "inf", "ocx", "pif", "rtf",
}
# Fields that hold people or accounts. "anna.page" there is a person, although .page is a real ending.
PERSON_KEY_RE = re.compile(r"user|account|owner|actor|logon|identity|principal|employee|caller", re.IGNORECASE)
URL_TRAILING = ".,;:!?)]}>'\""
_FOUND_TRAILING = ".,;:!?)]}>'\""


def _refang_dots(value: str) -> str:
    # Bracketed or worded dots, including the common one-sided "[.com" typo and spaces around the marker.
    value = re.sub(r"\s*(?:\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\})\s*", ".", value, flags=re.IGNORECASE)
    value = re.sub(r"\s*\[\s*(?:\.|dot)\s*(?=[^\W_])", ".", value, flags=re.UNICODE | re.IGNORECASE)
    value = re.sub(r"\s*\(\s*(?:\.|dot)\s*(?=[^\W_])", ".", value, flags=re.UNICODE | re.IGNORECASE)
    return value


def refang(value: str) -> str:
    v = _refang_dots(str(value).strip())
    v = v.replace("[:]", ":")
    v = re.sub(r"\bhxxps?://", lambda m: "https://" if m.group(0).lower().startswith("hxxps") else "http://", v, flags=re.I)
    v = re.sub(r"\bfxp://", "ftp://", v, flags=re.I)
    return v


def defang(value: str) -> str:
    v = value.strip()
    v = re.sub(r"^https://", "hxxps://", v, flags=re.I)
    v = re.sub(r"^http://", "hxxp://", v, flags=re.I)
    v = re.sub(r"^ftp://", "fxp://", v, flags=re.I)
    if is_ipv6(v):
        v = v.replace(":", "[:]", 1)
        return v.replace(".", "[.]") if "." in v else v
    v = v.replace(".", "[.]")
    return v


# "sekurlsa::x", a time and a hardware address are none, so the text has to be a real address with a digit in it.
_IPV6_HEAD = r"(?:[0-9A-Fa-f]{0,4}:){2,7}"
_IPV6_BODY = rf"{_IPV6_HEAD}(?:(?:{IPV4_BODY})|[0-9A-Fa-f]{{1,4}})?"
IPV6_RE = re.compile(rf"(?<![\w:.\]])(?P<v>{_IPV6_BODY})(?![\w:])(?!\.\d)", re.IGNORECASE)
_IPV6_RANGE_RE = re.compile(rf"(?<![\w:.\]])(?P<v>{_IPV6_HEAD}(?:(?:{IPV4_BODY})|[0-9A-Fa-f]{{1,4}})?/\d{{1,3}})(?![\w:])", re.IGNORECASE)


def is_ipv6(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 6 and any(ch.isdigit() for ch in value)
    except ValueError:
        return False


def _domain_ascii(value: str) -> str | None:
    """Canonical lowercase ASCII/punycode domain, or None when this is not a valid domain name."""
    raw = str(value or "").strip().rstrip(".")
    if not raw or len(raw) > 253:
        return None
    try:
        ascii_name = raw.encode("idna").decode("ascii").lower() if PY_UNICODE_RE.search(raw) else raw.lower()
    except UnicodeError:
        return None
    labels = ascii_name.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    if not all(re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
        return None
    ending = labels[-1]
    if ending in FILE_SUFFIXES:
        return None
    if ending not in TLDS and not ascii_name.endswith(PRIVATE_HOST_SUFFIXES):
        return None
    return ascii_name


def classify_indicator(indicator: str) -> str | None:
    value = refang(indicator).strip(URL_TRAILING)
    if not value:
        return None
    if HASH_RE.fullmatch(value):
        return HASH_TYPES.get(len(value), "hash")
    if URL_RE.fullmatch(value) or "://" in value:
        return "url"
    if "/" in value:
        try:
            ipaddress.ip_network(value, strict=False)
            return "ip_range"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if EMAIL_RE.fullmatch(value):
        return "email"
    if _domain_ascii(value):
        return "domain"
    return None


# "process.name" in a text about Elastic is a field, although .name is a real ending.
EVENT_FIELD_RE = re.compile(r"(?:process|host|user|file|service|dns|group|agent|observer|container|cloud|event|source|destination|client|server|related|threat|rule|registry|dll|network|log|winlog|url|email|organization)"
                            r"(?:\.[a-z_]+)*\.(?:name|id|email|company)")


def defang_text(text: str) -> str:
    """Addresses inside a text, written so that a mail program does not turn them into links. Files, people and internal computers stay as they are."""
    def url(m: re.Match[str]) -> str:
        bare = m.group(0).rstrip(URL_TRAILING)
        return defang(refang(bare)) + m.group(0)[len(bare):]

    def domain(m: re.Match[str]) -> str:
        inside_address = m.start() and m.string[m.start() - 1] in "@\\"
        internal = m.group(0).lower().endswith(PRIVATE_HOST_SUFFIXES)
        return m.group(0) if inside_address or internal or EVENT_FIELD_RE.fullmatch(m.group(0)) or classify_indicator(m.group(0)) != "domain" else defang(m.group(0))
    text = IPV6_RE.sub(lambda m: defang(m.group(0)) if is_ipv6(m.group(0)) else m.group(0), URL_RE.sub(url, text))
    return DOMAIN_RE.sub(domain, IPV4_RE.sub(lambda m: defang(m.group(0)), text))


def is_private_indicator(indicator: str, kind: str) -> bool:
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(indicator)
        except ValueError:
            return True
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local or ip.is_unspecified:
            return True
    if kind == "ip_range":
        try:
            net = ipaddress.ip_network(indicator, strict=False)
        except ValueError:
            return True
        if net.is_private or net.is_loopback or net.is_multicast or net.is_reserved or net.is_link_local or net.is_unspecified:
            return True
        if net.version == 6 and net.network_address.ipv4_mapped is not None:
            return is_private_indicator(str(net.network_address.ipv4_mapped), "ip")
    if kind == "domain":
        low = indicator.lower()
        if any(low.endswith(s) for s in PRIVATE_HOST_SUFFIXES) or "." not in low:
            return True
        if any(low == d or low.endswith("." + d) for d in BENIGN_DOMAINS):
            return True
    return False


def _url_host(value: str) -> str:
    try:
        host = (urlsplit(value).hostname or "").lower()
        return host.strip("[]")
    except ValueError:
        return ""


def _norm_url(value: str) -> str:
    raw = value.strip().rstrip(_FOUND_TRAILING)
    try:
        p = urlsplit(raw)
        if not p.scheme or not p.netloc:
            return raw.lower()
        netloc = p.netloc
        userinfo, sep, hostport = netloc.rpartition("@")
        if hostport.startswith("["):
            end = hostport.find("]")
            host, rest = hostport[:end + 1], hostport[end + 1:]
            hostport = host.lower() + rest
        elif ":" in hostport:
            host, _, port = hostport.rpartition(":")
            hostport = host.lower() + ":" + port
        else:
            hostport = hostport.lower()
        netloc = (userinfo + sep if sep else "") + hostport
        out = urlunsplit((p.scheme.lower(), netloc, p.path, p.query, p.fragment))
        return out.rstrip("/") if not p.query and not p.fragment else out
    except ValueError:
        return raw


def _overlap(span: tuple[int, int], masked: list[tuple[int, int]]) -> bool:
    return any(span[0] < end and start < span[1] for start, end in masked)


def _ipv4_port_after(text: str, end: int) -> str | None:
    m = re.match(r":(\d{1,5})(?!\d)", text[end:])
    if not m:
        return None
    port = int(m.group(1))
    return m.group(1) if 0 < port <= 65535 else None


def may_send_automatically(value: str, *, allow_domains: bool = False) -> bool:
    """Whether an indicator may go to an outside service without a person asking for it.

    File hashes and public addresses say little about the organisation. Domains and URLs can
    name internal systems, customers or password-reset links, so they need a person or an
    explicit setting. The value decides, not the type label it arrived with.
    """
    kind = classify_indicator(value)
    if kind in ("md5", "sha1", "sha256", "sha512", "hash"):
        return True
    if kind == "ip" or (kind == "domain" and allow_domains):
        return not is_private_indicator(refang(value).strip(URL_TRAILING), kind)
    return False


def extract_report_indicators(text: str | None) -> dict[str, Any]:
    """Indicators in a threat report, in the shapes reports use.

    Returns found items (with a selected flag), suggestions that need a person, and
    things that look like indicators but were not recognised. Values that are only
    fragments of a broken or larger value are never returned on their own.
    """
    if not text:
        return {"found": [], "suggest": [], "unrecognised": []}
    flat = refang(str(text))
    found: list[dict[str, Any]] = []
    suggest: list[dict[str, Any]] = []
    unrecognised: list[dict[str, Any]] = []
    seen_found: set[tuple[str, str]] = set()
    seen_suggest: set[tuple[str, str]] = set()
    seen_unrecognised: set[str] = set()
    masked: list[tuple[int, int]] = []

    def add_found(kind: str, value: str, *, selected: bool | None = None, span: tuple[int, int] | None = None, **extra: Any) -> None:
        key = (kind, value.lower() if kind in ("domain", "email", "url", "ip") else value)
        if key not in seen_found:
            seen_found.add(key)
            item: dict[str, Any] = {"type": kind, "value": value}
            if selected is None:
                selected = False if kind in ("ip", "ip_range", "domain", "email") and is_private_indicator(value, kind) else True
                if kind == "email":
                    selected = not is_private_indicator(value.rsplit("@", 1)[-1], "domain")
            item["selected"] = bool(selected)
            item.update({k: v for k, v in extra.items() if v not in (None, "", [], {})})
            found.append(item)
        if span:
            masked.append(span)

    def add_suggest(kind: str, value: str, note: str, spans: list[tuple[int, int]]) -> None:
        key = (kind, value.lower())
        if key not in seen_suggest:
            seen_suggest.add(key)
            suggest.append({"type": kind, "value": value, "selected": False, "note": note})
        masked.extend(spans)

    def add_unrecognised(value: str, span: tuple[int, int] | None = None) -> None:
        key = value.lower()
        if key not in seen_unrecognised:
            seen_unrecognised.add(key)
            unrecognised.append({"value": value, "selected": False})
        if span:
            masked.append(span)

    # 1. Values broken over two lines are joined as suggestions only; the parts are never items.
    for m in _BROKEN_HASH_RE.finditer(flat):
        a, b = m.group("first"), m.group("second")
        joined = (a + b).lower()
        if len(joined) in HASH_TYPES:
            add_suggest(HASH_TYPES[len(joined)], joined, "Joined from two lines. Confirm it before searching.", [m.span("first"), m.span("second")])
    for m in _BROKEN_DOMAIN_RE.finditer(flat):
        joined = f"{m.group('first')}{m.group('second')}"
        if _domain_ascii(joined) and not _overlap(m.span("first"), masked):
            add_suggest("domain", _domain_ascii(joined) or joined, "Joined from two lines. Confirm it before searching.", [m.span("first"), m.span("second")])

    # 2. URLs. A link stays one item; its host is not repeated as a domain.
    for m in URL_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        raw = m.group(0).rstrip(_FOUND_TRAILING)
        if not raw:
            continue
        value = _norm_url(raw)
        host = _url_host(value)
        try:
            host_ip = ipaddress.ip_address(host) if host else None
        except ValueError:
            host_ip = None
        internal = bool(host_ip and is_private_indicator(str(host_ip), "ip")) or any(host.endswith(s) for s in PRIVATE_HOST_SUFFIXES)
        add_found("url", value, selected=not internal, span=(m.start(), m.start() + len(raw)), host=host or None)

    # 3. Email addresses. The domain is part of the address.
    for m in EMAIL_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        value = m.group(0).rstrip(".").lower()
        add_found("email", value, span=m.span())

    # 4. IP ranges, before single addresses, so the network's first address is not a second item.
    for m in IPV4_RANGE_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        try:
            net = ipaddress.ip_network(m.group(0), strict=False)
        except ValueError:
            continue
        add_found("ip_range", str(net), span=m.span())
    for m in _IPV6_RANGE_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        try:
            net = ipaddress.ip_network(m.group(0), strict=False)
        except ValueError:
            continue
        add_found("ip_range", str(net), span=m.span())

    # 5. Hashes written on one line.
    for m in HASH_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        value = m.group(0).lower()
        add_found(HASH_TYPES.get(len(value), "hash"), value, span=m.span())

    # 6. IPv6, including IPv4-mapped addresses such as ::ffff:45.77.12.9.
    for m in IPV6_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        candidate = m.group(0).rstrip(".")
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip.version != 6 or not any(ch.isdigit() for ch in candidate):
            continue
        if ip.ipv4_mapped is not None:
            v4 = str(ip.ipv4_mapped)
            add_found("ip", v4, span=m.span(), alternate=str(ip), search_values=[v4, str(ip)])
        else:
            add_found("ip", str(ip), span=m.span())

    # 7. IPv4, with an optional port kept as a detail rather than part of the value.
    for m in IPV4_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        raw = m.group(0)
        address, port = (raw.rsplit(":", 1) if ":" in raw else (raw, None))
        value = str(ipaddress.ip_address(address))
        if port is not None and not (0 < int(port) <= 65535):
            port = None
        add_found("ip", value, span=m.span(), port=port)

    # 8. Domains, including international names converted to punycode.
    for m in DOMAIN_TOKEN_RE.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        raw = m.group(0).rstrip(".")
        ending = raw.rsplit(".", 1)[-1].lower()
        if ending in FILE_SUFFIXES:
            add_unrecognised(raw, m.span())
            continue
        ascii_name = _domain_ascii(raw)
        if not ascii_name:
            # Looks like a name with a dot, but is not a known ending: keep it for a person to judge.
            if "." in raw and not raw.replace(".", "").isdigit():
                add_unrecognised(raw, None)
            continue
        display = raw if PY_UNICODE_RE.search(raw) else None
        search = [ascii_name]
        if display:
            search.append(display.lower())
        add_found("domain", ascii_name, span=m.span(), display_value=display, search_values=search if len(search) > 1 else None)

    # 9. File names and other indicator-shaped values that were not recognised as indicators.
    file_re = re.compile(r"(?<![\w@.-])(?:[A-Za-z0-9][A-Za-z0-9_-]{0,62}\.)+(?:[A-Za-z0-9]{1,12})(?![\w.-])")
    for m in file_re.finditer(flat):
        if _overlap(m.span(), masked):
            continue
        raw = m.group(0)
        if raw.rsplit(".", 1)[-1].lower() in FILE_SUFFIXES:
            add_unrecognised(raw, m.span())

    return {"found": found, "suggest": suggest, "unrecognised": unrecognised}


def extract_iocs(text: str | None, *, include_benign: bool = False) -> list[dict[str, str]]:
    """Extract unique indicators from free text, preserving first-seen order."""
    if not text:
        return []
    found = extract_report_indicators(text)["found"]
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in found:
        kind, value = item["type"], item["value"]
        if kind == "ip_range" or kind == "email":
            # Existing callers expect IP addresses, domains, URLs and hashes; ranges and email are new.
            continue
        if not include_benign and is_private_indicator(value, kind):
            continue
        norm = value.lower() if kind in ("domain", "hash", "md5", "sha1", "sha256", "sha512") else value
        if norm in seen:
            continue
        seen.add(norm)
        out.append({"type": kind, "value": norm})
    return out


def extract_iocs_from_rows(rows: list[Any], max_items: int = 12) -> list[dict[str, str]]:
    """Extract indicators from structured rows, avoiding hash-only fields unless explicit."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    people = {str(v).strip().lower() for row in rows if isinstance(row, dict) for k, v in row.items()
              if PERSON_KEY_RE.search(str(k)) and isinstance(v, str)}
    people |= {p.rsplit("\\", 1)[-1] for p in people}  # DOMAIN\\user
    for row in rows:
        if isinstance(row, dict):
            for k, v in row.items():
                if PERSON_KEY_RE.search(str(k)):
                    continue
                if isinstance(v, (dict, list)):
                    text = str(v)
                else:
                    text = "" if v is None else str(v)
                # Skip timestamps, pure numbers, and process IDs.
                if any(x in str(k).lower() for x in ("timestamp", "time", "pid", "port", "duration", "size")):
                    continue
                for ioc in extract_iocs(text):
                    if ioc["value"] not in seen and ioc["value"] not in people:
                        seen.add(ioc["value"])
                        out.append(ioc)
                        if len(out) >= max_items:
                            return out
    return out


def ioc_set_from_case(data: dict[str, Any], *, extra_text: str = "") -> list[dict[str, str]]:
    parts: list[str] = [extra_text]
    for field in ("hypothesis", "question", "disproving_condition", "alert_source", "description", "summary"):
        val = data.get(field)
        if isinstance(val, str):
            parts.append(val)
    for item in data.get("intel") or []:
        if isinstance(item, dict) and item.get("indicator"):
            parts.append(str(item["indicator"]))
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for ioc in extract_iocs("\n".join(parts)):
        if ioc["value"] not in seen:
            seen.add(ioc["value"])
            out.append(ioc)
    return out
