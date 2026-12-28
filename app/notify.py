"""Outbound webhook notifications (off by default).

Notifications carry only routing/context metadata (event, case id/title, severity,
status, outcome, link, bounded error text). They never include evidence rows, query
text, findings or other investigation content. Delivery is logged locally; secrets
are Fernet-encrypted at rest and used only for an HMAC-SHA256 signature header.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any
from urllib.parse import urlsplit

import httpx

from .assurance import short_answer
from .config import settings
from .hiding import hide
from .security import utcnow

EVENTS = [
    "case.escalated",
    "case.closed",
    "case.reopened",
    "detection.approved",
    "run.failed",
]
ALL_EVENTS = "*"


def validate_url(url: str) -> str:
    raw = (url or "").strip()
    if len(raw) > 1000:
        raise ValueError("Webhook URL is too long.")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("Webhook URL must be an absolute http:// or https:// URL.")
    return raw


def validate_events(events: Any) -> list[str]:
    if events in (None, ""):
        return []
    if isinstance(events, str):
        events = [events]
    if not isinstance(events, list):
        raise ValueError("events must be a list of event names.")
    out: list[str] = []
    for e in events:
        name = str(e or "").strip()
        if not name:
            continue
        if name != ALL_EVENTS and name not in EVENTS:
            raise ValueError(f"Unknown notification event: {name}.")
        if name not in out:
            out.append(name)
    return out


def _case_link(store: Any, case: dict[str, Any] | None) -> str:
    if not case:
        return ""
    base = str(store.get_setting("public_base_url", "") or "").rstrip("/")
    kind = "hunts" if case.get("kind") == "hunt" else "incidents"
    return f"{base}/{kind}/{case['id']}"


# Fixed texts: the headline on the case page can name people, hosts and commands, and a message holds metadata only.
_ANSWERS = {"person": "Decided by a person, not supported by Volk's checks", "no": "Inconclusive, limitations remain"}


def build_event_payload(store: Any, event: str, case: dict[str, Any] | None = None,
                        extra: dict[str, Any] | None = None) -> dict[str, Any]:
    safe_extra = {}
    for key in ("actor", "decision", "incident_id", "detection_id", "detection_title", "run_id", "run_outcome"):
        if extra and extra.get(key) not in (None, ""):
            safe_extra[key] = str(extra[key])[:200]
    if extra and extra.get("error"):
        safe_extra["error"] = str(extra["error"])[:300]
    payload: dict[str, Any] = {
        "event": event,
        "at": utcnow(),
        "case_id": (case or {}).get("id") or (extra or {}).get("case_id") or "",
        "case_title": str((case or {}).get("title") or "")[:200],
        "kind": (case or {}).get("kind") or "",
        "severity": (case or {}).get("severity") or "",
        "status": (case or {}).get("status") or "",
        "outcome": (case or {}).get("outcome") or ((case or {}).get("data") or {}).get("last_run_outcome") or "",
        "phase": (case or {}).get("phase") or "",
        "link": _case_link(store, case),
        "message": _message(event, case, safe_extra),
        **safe_extra,
    }
    if case and case.get("id"):
        said = short_answer(store, case)
        text = _ANSWERS.get(said["verdict"], said["label"])
        payload["all_clear"] = {"verdict": said["verdict"], "text": text, "assessed_through": said["assessed_through"], "covers_until": said["covers_until"]}
        payload["message"] += f". Assessment: {text}." + (f" Assessed through {said['assessed_through']}." if said["assessed_through"] else "")
    return hide(payload)


def _message(event: str, case: dict[str, Any] | None, extra: dict[str, Any]) -> str:
    title = (case or {}).get("title") or extra.get("case_id") or "Workspace"
    if event == "case.escalated":
        return f"Hunt escalated to incident: {title}"
    if event == "case.closed":
        return f"Case closed: {title}"
    if event == "case.reopened":
        return f"Case reopened: {title}"
    if event == "detection.approved":
        return f"Detection approved for manual deployment: {extra.get('detection_title') or extra.get('detection_id') or title}"
    if event == "run.failed":
        return f"AI run failed: {title}"
    return f"Volk notification: {event}"


def _destination_hash(channel: dict[str, Any]) -> str:
    """Stable fingerprint of the recipient address, without storing the URL in the delivery log."""
    return hashlib.sha256(str(channel.get("url") or "").encode("utf-8")).hexdigest()


def delivery_block_reason(store: Any, channel: dict[str, Any] | None, event: str) -> str | None:
    """Why automatic delivery or a manual retry is not allowed now. One rule for both paths."""
    if not channel:
        return "channel_missing"
    if not channel.get("enabled"):
        return "channel_disabled"
    if event == "test":
        return None
    if not store.get_setting("notify_enabled", False):
        return "notifications_disabled"
    events = channel.get("events") or []
    if events and ALL_EVENTS not in events and event not in events:
        return "event_not_subscribed"
    return None


BLOCK_REASONS = {
    "channel_missing": "This notification channel no longer exists.",
    "channel_disabled": "This notification channel is switched off.",
    "notifications_disabled": "All notifications are switched off.",
    "event_not_subscribed": "This channel no longer subscribes to that event.",
    "destination_changed": "The channel address changed after this message failed. Send it explicitly to the current address if you still want to.",
    "destination_unknown": "This delivery predates destination tracking and cannot be retried safely.",
}


def _deliver(store: Any, channel: dict[str, Any], event: str, payload: dict[str, Any], *,
             delivery_id: str | None = None, attempt: int = 1) -> dict[str, Any]:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"Volk/{settings.version}",
        "X-Volk-Event": event,
    }
    secret = channel.get("secret") or ""
    if secret:
        sig = hmac.new(str(secret).encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["X-Volk-Signature"] = f"sha256={sig}"
    ok = False
    status_code: int | None = None
    error: str | None = None
    try:
        resp = httpx.post(channel["url"], content=body.encode("utf-8"), headers=headers, timeout=5.0)
        status_code = int(resp.status_code)
        ok = 200 <= status_code < 300
        if not ok:
            error = f"HTTP {status_code}"
    except Exception as exc:  # noqa: BLE001 - delivery failures are recorded, never raised
        error = (str(exc) or exc.__class__.__name__)[:500]
    now = utcnow()
    patch = {
        "status": "delivered" if ok else "failed",
        "http_status": status_code,
        "error": error,
        "attempts": max(1, attempt),
        "delivered_at": now if ok else None,
    }
    if delivery_id:
        updated = store.update_notify_delivery(delivery_id, patch)
        return updated or {}
    return store.add_notify_delivery({
        "channel_id": channel.get("id"), "channel_name": channel.get("name") or "",
        "event": event, "case_id": payload.get("case_id") or None,
        "destination_hash": _destination_hash(channel), "payload": payload, **patch,
    })


def dispatch_event(store: Any, event: str, *, case: dict[str, Any] | None = None,
                   extra: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Deliver an event to matching enabled channels when notifications are enabled."""
    if not store.get_setting("notify_enabled", False):
        return []
    payload = build_event_payload(store, event, case, extra)
    deliveries: list[dict[str, Any]] = []
    for channel in store.list_notify_channels(include_secret=True):
        if delivery_block_reason(store, channel, event):
            continue
        try:
            deliveries.append(_deliver(store, channel, event, payload))
        except Exception:  # noqa: BLE001
            continue
    return deliveries


def send_test(store: Any, channel_id: int) -> dict[str, Any] | None:
    channel = store.get_notify_channel(channel_id, include_secret=True)
    if not channel or delivery_block_reason(store, channel, "test"):
        return None
    payload = {
        "event": "test", "at": utcnow(), "case_id": "", "case_title": "", "kind": "", "severity": "",
        "status": "", "outcome": "", "phase": "", "link": str(store.get_setting("public_base_url", "") or ""),
        "message": "Volk notification test.",
    }
    return _deliver(store, channel, "test", payload)


def retry_block_reason(store: Any, delivery: dict[str, Any], channel: dict[str, Any] | None) -> str | None:
    event = str(delivery.get("event") or "")
    block = delivery_block_reason(store, channel, event)
    if block:
        return block
    expected = str(delivery.get("destination_hash") or "")
    if not expected:
        return "destination_unknown"
    if _destination_hash(channel or {}) != expected:
        return "destination_changed"
    return None


def retry_delivery(store: Any, delivery_id: str) -> tuple[dict[str, Any] | None, str | None]:
    delivery = store.get_notify_delivery(delivery_id)
    if not delivery:
        return None, "not_found"
    channel = store.get_notify_channel(int(delivery.get("channel_id") or 0), include_secret=True)
    block = retry_block_reason(store, delivery, channel)
    if block:
        return None, block
    updated = _deliver(
        store, channel, str(delivery.get("event") or "retry"), delivery.get("payload") or {},
        delivery_id=delivery_id, attempt=int(delivery.get("attempts") or 1) + 1,
    )
    return updated, None


def resend_delivery(store: Any, delivery_id: str) -> tuple[dict[str, Any] | None, str | None]:
    """Explicitly send an old payload to the channel's current address as a new audited delivery."""
    delivery = store.get_notify_delivery(delivery_id)
    if not delivery:
        return None, "not_found"
    channel = store.get_notify_channel(int(delivery.get("channel_id") or 0), include_secret=True)
    block = delivery_block_reason(store, channel, str(delivery.get("event") or ""))
    if block:
        return None, block
    delivered = _deliver(store, channel, str(delivery.get("event") or "resend"), delivery.get("payload") or {}, attempt=1)
    return delivered, None
