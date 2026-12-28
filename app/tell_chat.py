"""Conversations for direct reports ("Tell something").

A conversation is a draft report between one signed-in person and an optional
follow-up helper. It can only ask the person for clearer details: no tools, no
queries, no investigation and no assessment. Sending the report creates a hunt
in Intake through the same ``tell_something`` path as a one-shot report.
"""
from __future__ import annotations

from typing import Any

from .db import Store
from .prompts import TELL_SYSTEM, build_tell_reply_prompt
from .security import utcnow
from .services import ServiceError, tell_something
from .workflow import AI_PAUSED, ai_paused, Workflow

MAX_MESSAGE = 4000
MAX_TITLE = 180
MAX_SCOPE = 400
MAX_HISTORY = 30


def _owned(store: Store, thread_id: str, actor: str) -> dict[str, Any]:
    thread = store.get_tell_thread(thread_id, owner=actor)
    if not thread:
        raise ServiceError("Conversation not found.", 404)
    return thread


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _auto_title(text: str) -> str:
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    return first[:80] + ("…" if len(first) > 80 else "")


def _provider_id(body: dict[str, Any], thread: dict[str, Any]) -> int | None:
    if "provider_id" in body:
        raw = body.get("provider_id")
        if raw in (None, "", 0, "0"):
            return None
    else:
        raw = thread.get("provider_id")
        if raw in (None, "", 0, "0"):
            return None
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise ServiceError("Choose a valid AI model.") from exc


def _provider(store: Store, pid: int | None) -> dict[str, Any] | None:
    if pid is not None:
        return store.get_provider(pid, include_secret=True)
    return store.get_provider(None, include_secret=True)


def _no_followup_reason(store: Store, pid: int | None) -> str:
    if ai_paused(store):
        return AI_PAUSED
    if pid is not None:
        return "No follow-up model is available for this conversation. You can still send the report."
    if store.list_providers():
        return "No default model is set. Choose a model for follow-up questions, or send the report now."
    return "No AI model is connected, so Volk will not ask follow-up questions. You can still send the report."


def list_threads(store: Store, actor: str) -> dict[str, Any]:
    threads = store.list_tell_threads(actor)
    return {"threads": threads, "count": len(threads)}


def get_thread(store: Store, thread_id: str, actor: str) -> dict[str, Any]:
    return {"thread": _owned(store, thread_id, actor)}


def create_thread(store: Store, body: dict[str, Any], actor: str) -> dict[str, Any]:
    title = _one_line(body.get("title"))
    if len(title) > MAX_TITLE:
        raise ServiceError(f"Title is too long (maximum {MAX_TITLE} characters).")
    scope = _one_line(body.get("asset_scope"))
    if len(scope) > MAX_SCOPE:
        raise ServiceError(f"Where or who is affected is too long (maximum {MAX_SCOPE} characters).")
    raw_pid = body.get("provider_id")
    pid: int | None = None
    if raw_pid not in (None, "", 0, "0"):
        try:
            pid = int(raw_pid)
        except (TypeError, ValueError) as exc:
            raise ServiceError("Choose a valid AI model.") from exc
        if not store.get_provider(pid):
            raise ServiceError("The selected AI model was not found.")
    data = {"asset_scope": scope} if scope else {}
    thread = store.create_tell_thread(actor, title=title, provider_id=pid, data=data)
    store.audit(actor, "tell.thread.created", "tell_thread", thread["id"], {"has_title": bool(title)})
    return {"thread": thread}


def update_thread(store: Store, thread_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    with store.transaction():
        thread = _owned(store, thread_id, actor)
        if thread["status"] != "draft":
            raise ServiceError("This report was already sent. Open its hunt instead.", 409)
        kwargs: dict[str, Any] = {}
        data_patch: dict[str, Any] = {}
        if "title" in body:
            title = _one_line(body.get("title"))
            if len(title) > MAX_TITLE:
                raise ServiceError(f"Title is too long (maximum {MAX_TITLE} characters).")
            kwargs["title"] = title
        if "asset_scope" in body:
            scope = _one_line(body.get("asset_scope"))
            if len(scope) > MAX_SCOPE:
                raise ServiceError(f"Where or who is affected is too long (maximum {MAX_SCOPE} characters).")
            data_patch["asset_scope"] = scope
        if "provider_id" in body:
            raw = body.get("provider_id")
            if raw in (None, "", 0, "0"):
                kwargs["provider_id"], kwargs["set_provider"] = None, True
            else:
                try:
                    pid = int(raw)
                except (TypeError, ValueError) as exc:
                    raise ServiceError("Choose a valid AI model.") from exc
                if not store.get_provider(pid):
                    raise ServiceError("The selected AI model was not found.")
                kwargs["provider_id"], kwargs["set_provider"] = pid, True
        updated = store.update_tell_thread(thread_id, data_patch=data_patch or None, **kwargs)
        if not updated:
            raise ServiceError("Conversation not found.", 404)
        return {"thread": updated}


def delete_thread(store: Store, thread_id: str, actor: str) -> dict[str, Any]:
    with store.transaction():
        thread = _owned(store, thread_id, actor)
        if thread["status"] != "draft" and thread.get("hunt"):
            raise ServiceError("A sent report stays in the list. Open its hunt instead.", 409)
        store.delete_tell_thread(thread_id, owner=actor)
        store.audit(actor, "tell.thread.deleted", "tell_thread", thread_id, {})
        return {"ok": True, "deleted": thread_id}


def _follow_up(store: Store, thread: dict[str, Any], provider: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Ask the model for one short follow-up. Returns (assistant message, warning)."""
    messages = [m for m in (thread.get("messages") or [])][-MAX_HISTORY:]
    user_prompt = build_tell_reply_prompt(thread, messages=messages)
    wf = Workflow(store)
    state: dict[str, Any] = {
        "token_totals": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}, "token_calls": [],
        "warnings": [], "steps": [], "query_errors": [], "usage": {}, "counters": {},
    }
    try:
        wf._check_token_budget(state)
        parsed, usage = wf._llm_json(provider, TELL_SYSTEM, user_prompt, max_tokens=500, state=state)
    except Exception as exc:  # noqa: BLE001 - a failed helper must not lose the person's message
        return None, "The follow-up question could not be answered. Your message was saved. " + str(exc)[:300]
    raw_text = usage.pop("_response_text", "")
    try:
        wf._record_model_usage(None, None, provider, "tell", usage, state)
        wf._maybe_record_llm(None, None, provider, "tell", TELL_SYSTEM, user_prompt, raw_text, usage)
    except Exception:  # noqa: BLE001 - recording must never break the reply
        pass
    reply = str((parsed or {}).get("reply") or "").strip()[:2000]
    if not reply:
        return None, "The model returned an empty follow-up. Your message was saved."
    meta: dict[str, Any] = {
        "provider": str(usage.get("provider_name") or provider.get("name") or provider.get("kind") or ""),
        "provider_id": usage.get("provider_id", provider.get("id")),
        "model": str(usage.get("model") or provider.get("model") or ""),
    }
    warnings = list(state.get("warnings") or [])
    if warnings:
        meta["warnings"] = warnings[:5]
    if usage.get("failover_from"):
        meta["failover_from"] = str(usage.get("failover_from"))
    with store.transaction():
        latest = store.get_tell_thread(thread["id"])
        if not latest or latest["status"] != "draft" or latest["messages"][-1]["id"] != messages[-1]["id"]:
            return None, "A later update superseded this follow-up."
        message = store.add_tell_message(thread["id"], "assistant", reply, meta)
    return message, ""


def _report_text(thread: dict[str, Any], extra: str) -> str:
    parts = [str(m.get("text") or "").strip() for m in thread.get("messages", []) if m["role"] == "user"]
    report = "\n\n".join(part for part in [*parts, extra] if part)
    if len(report) > MAX_MESSAGE:
        raise ServiceError(f"A report can be at most {MAX_MESSAGE:,} characters. Shorten it or split it into two reports.")
    return report


def post_message(store: Store, thread_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    with store.transaction():
        thread = _owned(store, thread_id, actor)
        if thread["status"] != "draft":
            raise ServiceError("This report was already sent. Open its hunt instead.", 409)
        text = str(body.get("text") or "").strip()
        if not text:
            raise ServiceError("Write a message first.")
        _report_text(thread, text)
        pid = _provider_id(body, thread)
        if "provider_id" in body and pid is not None and not store.get_provider(pid):
            raise ServiceError("The selected AI model was not found.")
        title = _one_line(body.get("title")) if "title" in body else _one_line(thread.get("title"))
        if len(title) > MAX_TITLE:
            raise ServiceError(f"Title is too long (maximum {MAX_TITLE} characters).")
        if not title:
            title = _auto_title(text)
        data_patch: dict[str, Any] = {}
        if "asset_scope" in body:
            scope = _one_line(body.get("asset_scope"))
            if len(scope) > MAX_SCOPE:
                raise ServiceError(f"Where or who is affected is too long (maximum {MAX_SCOPE} characters).")
            data_patch["asset_scope"] = scope
        kwargs: dict[str, Any] = {"title": title}
        if pid is not None or "provider_id" in body:
            kwargs["provider_id"], kwargs["set_provider"] = pid, True
        store.update_tell_thread(thread_id, data_patch=data_patch or None, **kwargs)
        store.add_tell_message(thread_id, "user", text, {})
        store.audit(actor, "tell.thread.message", "tell_thread", thread_id, {"chars": len(text)})
        thread = _owned(store, thread_id, actor)
    provider = None
    notice = ""
    if body.get("ask_model", True) is False:
        notice = "Draft saved. No model was contacted."
    elif ai_paused(store):
        notice = AI_PAUSED
    else:
        provider = _provider(store, pid)
        if not provider:
            notice = _no_followup_reason(store, pid)
    assistant = None
    warning = ""
    if provider is not None:
        assistant, warning = _follow_up(store, thread, provider)
    thread = _owned(store, thread_id, actor)
    return {
        "thread": thread,
        "user_message": next((m for m in reversed(thread.get("messages") or []) if m.get("role") == "user"), None),
        "assistant_message": assistant,
        "notice": notice,
        "warning": warning,
        "generated_at": utcnow(),
    }


def send_report(store: Store, thread_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    with store.transaction():
        thread = _owned(store, thread_id, actor)
        if thread.get("hunt_id"):
            cid = thread["hunt_id"]
            if store.get_case(cid):
                extra = str(body.get("text") or "").strip()
                changed_text = extra and (not thread["messages"] or thread["messages"][-1]["role"] != "user"
                                          or thread["messages"][-1]["text"] != extra)
                changed_title = "title" in body and _one_line(body["title"]) not in ("", thread["title"])
                changed_scope = "asset_scope" in body and _one_line(body["asset_scope"]) != (thread.get("data") or {}).get("asset_scope", "")
                if changed_text or changed_title or changed_scope:
                    raise ServiceError("Already reported. Your latest edits were not added. Start a new report.", 409)
                return {"ok": True, "id": cid, "redirect": f"/hunts/{cid}#panel-assessment", "thread": thread}
            raise ServiceError("The hunt for this report no longer exists.", 409)
        if thread["status"] != "draft":
            raise ServiceError("This report was already sent.", 409)
        raw_text = str(body.get("text") or "").strip()
        report_text = _report_text(thread, raw_text)
        if not report_text:
            raise ServiceError("Write what you noticed.")
        title = _one_line(body.get("title")) if "title" in body else _one_line(thread.get("title"))
        if len(title) > MAX_TITLE:
            raise ServiceError(f"Title is too long (maximum {MAX_TITLE} characters).")
        if not title:
            title = _auto_title(report_text)
        scope = _one_line(body.get("asset_scope")) if "asset_scope" in body else _one_line((thread.get("data") or {}).get("asset_scope"))
        if len(scope) > MAX_SCOPE:
            raise ServiceError(f"Where or who is affected is too long (maximum {MAX_SCOPE} characters).")
        if raw_text:
            store.add_tell_message(thread_id, "user", raw_text, {})
            store.audit(actor, "tell.thread.message", "tell_thread", thread_id, {"chars": len(raw_text)})
        case = tell_something(store, {"text": report_text, "title": title, "asset_scope": scope}, actor)
        updated = store.update_tell_thread(thread_id, title=case["title"], status="reported", hunt_id=case["id"],
                                           data_patch={"asset_scope": scope, "reported_at": case.get("data", {}).get("reported_at")})
        store.audit(actor, "tell.thread.reported", "tell_thread", thread_id, {"hunt_id": case["id"]})
        return {"ok": True, "id": case["id"], "redirect": f"/hunts/{case['id']}#panel-assessment", "thread": updated or _owned(store, thread_id, actor)}
