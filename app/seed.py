"""Defaults for a new workspace."""
from __future__ import annotations

from .config import settings
from .db import Store
from .templates_lib import ensure_builtin_templates


def ensure_defaults(store: Store) -> None:
    """Settings and hunt templates for a new workspace. Never overwrites existing records."""
    if store.get_setting("workspace_name") is None:
        store.set_setting("workspace_name", "Local workspace")
    if store.get_setting("onboarding_done") is None:
        store.set_setting("onboarding_done", False)
    if store.get_setting("max_tokens_per_run") is None:
        store.set_setting("max_tokens_per_run", settings.max_tokens_per_run)
    if store.get_setting("max_tokens_per_day") is None:
        store.set_setting("max_tokens_per_day", settings.max_tokens_per_day)
    if store.get_setting("max_concurrent_runs") is None:
        store.set_setting("max_concurrent_runs", settings.max_concurrent_runs)
    if store.get_setting("notify_enabled") is None:
        store.set_setting("notify_enabled", False)
    if store.get_setting("llm_record_enabled") is None:
        store.set_setting("llm_record_enabled", False)
    if store.get_setting("llm_record_retention_days") is None:
        store.set_setting("llm_record_retention_days", 30)
    if store.get_setting("case_retention_days") is None:
        store.set_setting("case_retention_days", 0)
    if store.get_setting("public_base_url") is None:
        store.set_setting("public_base_url", "")
    if store.get_setting("ti_auto_domains") is None:
        store.set_setting("ti_auto_domains", False)
    if store.get_setting("ti_owned_domains") is None:
        store.set_setting("ti_owned_domains", [])
    if store.get_setting("owned_domains") is None:
        store.set_setting("owned_domains", [])
    # Built-in hunt templates are seeded once; user templates are never overwritten.
    ensure_builtin_templates(store)
    # Apply LLM-recording retention on startup when enabled/history exists.
    try:
        retention = int(store.get_setting("llm_record_retention_days", 30) or 0)
        if retention > 0:
            store.purge_llm_records(retention)
    except Exception:  # noqa: BLE001
        pass
    # Apply hunt and incident retention on startup when the workspace chose a number of days.
    try:
        days = int(store.get_setting("case_retention_days", 0) or 0)
        if days > 0:
            store.purge_closed_cases(days)
    except Exception:  # noqa: BLE001
        pass
