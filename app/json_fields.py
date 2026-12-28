"""Small JSON helpers for configurable (custom) provider and connector responses."""
from __future__ import annotations

from typing import Any


def dig(value: Any, path: str | None) -> Any:
    """Read a dotted path from nested JSON. List indexes may be numeric segments."""
    if not path:
        return value
    cur = value
    for part in str(path).split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
        if cur is None:
            return None
    return cur


def as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return default


def as_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool) or value is None or value == "":
            return default
        return int(float(value))
    except (TypeError, ValueError):
        return default


def as_string_list(value: Any, limit: int = 20, width: int = 300) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else [value]
    out: list[str] = []
    for item in items:
        if isinstance(item, dict):
            text = str(item.get("value") or item.get("name") or item.get("label") or "").strip()
        else:
            text = str(item or "").strip()
        text = text[:width]
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def clip_data(value: Any, *, depth: int = 5, max_items: int = 40, max_string: int = 3000) -> Any:
    """Keep response details bounded and valid JSON-like data."""
    if depth <= 0:
        return "…" if isinstance(value, (dict, list)) else _clip_string(value, max_string)
    if isinstance(value, dict):
        return {str(k)[:120]: clip_data(v, depth=depth - 1, max_items=max_items, max_string=max_string)
                for k, v in list(value.items())[:max_items]}
    if isinstance(value, (list, tuple)):
        return [clip_data(v, depth=depth - 1, max_items=max_items, max_string=max_string) for v in value[:max_items]]
    return _clip_string(value, max_string)


def _clip_string(value: Any, limit: int) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "…"
    return value


def parse_headers(value: Any) -> dict[str, str]:
    """Parse extra HTTP headers from a JSON string or object, rejecting header injection.

    Used by configurable HTTP integrations. Headers are stored in encrypted secret fields,
    never in the plaintext config returned to the browser.
    """
    import json

    if value is None or value == "" or value == {}:
        return {}
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError as exc:
            raise ValueError("Extra headers must be a JSON object of header names and values.") from exc
    elif isinstance(value, dict):
        parsed = value
    else:
        raise ValueError("Extra headers must be a JSON object of header names and values.")
    if not isinstance(parsed, dict):
        raise ValueError("Extra headers must be a JSON object of header names and values.")
    out: dict[str, str] = {}
    for key, raw in parsed.items():
        name = str(key or "").strip()
        text = "" if raw is None else str(raw).strip()
        if not name or any(c in name for c in "\r\n:") or any(c in text for c in "\r\n"):
            raise ValueError("Extra headers contain an invalid header.")
        out[name[:100]] = text[:2000]
    return out
