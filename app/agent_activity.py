"""Minimal live activity for the Agents page.

Only role names and counts leave this module: no prompts, questions, evidence, case IDs
or model responses. Entries are in memory, thread-safe, removed on return or exception,
and expire if an operation is abandoned.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Iterator

from .config import settings

ROLES = ("planner", "analyst", "challenger", "report_writer", "case_questions")

_lock = threading.Lock()
_active: dict[tuple[str, str], float] = {}


def ttl_seconds() -> int:
    try:
        limit = int(settings.default_budget.get("max_seconds") or 900)
    except (TypeError, ValueError):
        limit = 900
    return max(60, min(1800, limit + 60))


@contextmanager
def working(role: str, key: str, *, ttl: float | None = None) -> Iterator[None]:
    """Mark one model operation as active for a role. Cleans up on return or exception."""
    if role not in ROLES or not str(key or "").strip():
        yield
        return
    token = (role, str(key))
    with _lock:
        _active[token] = time.monotonic() + (float(ttl) if ttl is not None else ttl_seconds())
    try:
        yield
    finally:
        with _lock:
            _active.pop(token, None)


def snapshot() -> dict[str, object]:
    now = time.monotonic()
    with _lock:
        for token, expires in list(_active.items()):
            if expires <= now:
                _active.pop(token, None)
        counts = {role: 0 for role in ROLES}
        for role, _key in _active:
            counts[role] += 1
    return {
        "roles": {role: {"working": bool(counts[role]), "operations": counts[role]} for role in ROLES},
        "total_operations": sum(counts.values()),
        "stale_after_seconds": ttl_seconds(),
    }


def reset() -> None:
    """For tests only: forget in-memory entries."""
    with _lock:
        _active.clear()
