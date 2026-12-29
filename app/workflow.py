"""The Volk workflow engine.

Owns the loop: plan -> execute read-only queries/MCP/TI -> analyse -> validate
citations -> persist evidence-bound case state -> report. Models reason at
defined steps; they never control the phase gates, tool policy, evidence store
or containment (there is none).
"""
from __future__ import annotations

import copy
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from . import agent_activity, assurance, skills, source_checks
from .action_guard import action_guard
from .config import settings
from .connectors import ConnectorError, build_connector, parse_time_range, source_identity
from .source_checks import compare_users, full_users_in, show_user
from .db import MAX_NAMES, Store, finding_hosts, finding_users, pair_findings, share_host
from .hiding import Hidden, hide, hide_text, proves_something, summary as hiding_summary
from .iocs import classify_indicator, extract_iocs_from_rows, ioc_set_from_case, may_send_automatically
from .attack import check_techniques
from .coverage import derive_coverage_rows
from .mcp_client import MCPError, MCPToolChanged, call_tool
from .methodology import (
    DETECTION_OUTPUT_TYPES,
    FINDING_STATUSES,
    OUTCOMES,
    SEVERITIES,
    next_phase,
    phase_ids,
)
from .policy import check_mcp_call, check_query
from .prompts import build_challenge_prompt, build_followup_prompt
from .prompts import (
    PROMPT_VERSION,
    SYSTEM_GUARDRAILS,
    build_analysis_prompt,
    build_plan_prompt,
    build_report_prompt,
)
from .providers import ProviderError, parse_json_response, provider_to_llm, stays_local
from .reports import sanitize_citations
from .ti_policy import get_ti_policy_from_store
from .security import new_id, parse_ts, utcnow
from .ti import TIError, TIProvider


class WorkflowError(RuntimeError):
    pass


class ModelOutputError(WorkflowError):
    """The model returned empty or unusable content for a required stage."""


class BudgetExceeded(WorkflowError):
    """A configured token budget was reached."""


class SideCallFailed(RuntimeError):
    """An extra model call gave no usable answer. The run continues and records the doubt."""


class RunCancelled(Exception):
    """Cooperative cancellation requested by the operator."""


AI_PAUSED = "Name replacement was removed from Volk. Your AI provider would now receive real host and user names. An admin has to confirm this in the settings first."


def no_model(store: Store) -> str:
    return "No default model is set. Choose one under Models." if store.list_providers() else "No AI provider configured. Add one under Models."


def ai_paused(store: Store) -> bool:
    """True while a workspace had names replaced and nobody has confirmed that real ones may be sent."""
    return store.get_setting("privacy_mode", "raw") not in (None, "", "raw")


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _plan_usable(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    for key in ("plan_summary", "summary", "hypotheses", "queries", "planned_queries", "mcp_requests",
                "intel_indicators", "intel_requests", "assumptions", "data_requirements", "scope_plan"):
        v = raw.get(key)
        if isinstance(v, str) and v.strip():
            return True
        if isinstance(v, (list, dict)) and len(v) > 0:
            return True
    inner = raw.get("plan")
    if isinstance(inner, dict):
        return _plan_usable(inner)
    return False


def _analysis_usable(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    for key in ("findings", "entities", "timeline", "coverage_gaps", "detection_proposals", "new_hypotheses"):
        if isinstance(raw.get(key), list) and len(raw[key]) > 0:
            return True
    for key in ("outcome_recommendation", "severity_recommendation", "root_cause", "impact"):
        v = raw.get(key)
        if isinstance(v, str) and v.strip():
            return True
    rp = raw.get("response_plan")
    if isinstance(rp, dict) and isinstance(rp.get("actions"), list) and len(rp["actions"]) > 0:
        return True
    return False


def _report_usable(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    for key in ("executive_summary", "technical_summary", "customer_notice"):
        v = raw.get(key)
        if isinstance(v, str) and v.strip():
            return True
    for key in ("recommendations", "next_steps"):
        v = raw.get(key)
        if isinstance(v, list) and len(v) > 0:
            return True
    return False


class Workflow:
    def __init__(self, store: Store) -> None:
        self.store = store
        self._paused: dict[str, float] = {}

    # ------------------------------------------------------------------ helpers
    def _audit(self, actor: str, action: str, object_type: str, object_id: str, detail: Any = None) -> None:
        self.store.audit(actor, action, object_type, object_id, detail)

    def _emit(self, run_id: str, stage: str, event_type: str, title: str, status: str = "info", *,
              evidence_id: str | None = None, error: str | None = None, data: dict[str, Any] | None = None) -> None:
        try:
            self.store.add_run_event(
                run_id, stage=stage, type=event_type, title=title, status=status,
                evidence_id=evidence_id, error=error, data=data,
            )
        except Exception:  # noqa: BLE001 - event logging must never break a run
            pass

    def _check_cancel(self, run_id: str) -> None:
        """Cooperative control point: wait while paused, then raise if cancelled."""
        paused_emitted = False
        while self.store.is_run_pause_requested(run_id):
            if self.store.is_run_cancel_requested(run_id):
                if paused_emitted:
                    self._emit(run_id, "run", "run_resumed", "Run resumed for cancellation", "info")
                raise RunCancelled()
            if not paused_emitted:
                self._emit(run_id, "run", "run_paused", "Run paused by operator", "paused")
                paused_emitted = True
            time.sleep(0.1)
            self._paused[run_id] = self._paused.get(run_id, 0.0) + 0.1
        if paused_emitted:
            self._emit(run_id, "run", "run_resumed", "Run resumed by operator", "running")
        if self.store.is_run_cancel_requested(run_id):
            raise RunCancelled()

    def _enabled_ti(self) -> list[dict[str, Any]]:
        return [p for p in self.store.list_ti_providers(include_secret=True) if p.get("enabled")]

    def _allowed_mcp(self) -> list[dict[str, Any]]:
        return self.store.list_mcp_tools(allowed_only=True)

    def _select_provider(self, provider_id: int | None) -> dict[str, Any]:
        cfg = self.store.get_provider(provider_id, include_secret=True) if provider_id else self.store.get_provider(None, include_secret=True)
        if not cfg:
            raise WorkflowError(no_model(self.store))
        return cfg

    def _select_connector(self, case: dict[str, Any], connector_id: int | None) -> dict[str, Any] | None:
        cid = connector_id if connector_id is not None else (case.get("data") or {}).get("connector_id")
        if cid:
            c = self.store.get_connector(int(cid), include_secret=True)
            if c and c.get("enabled"):
                return c
        return self.store.get_connector(None, include_secret=True)

    def _complete_with_failover(self, provider: dict[str, Any], system: str, user: str,
                                *, max_tokens: int | None, state: dict[str, Any] | None = None) -> tuple[Any, dict[str, Any]]:
        """Call the selected provider; only if it opted in (failover_enabled) try other opted-in providers."""
        if ai_paused(self.store):  # every text that goes to a model passes here
            raise WorkflowError(AI_PAUSED)
        # The data was already cleaned when the prompt was built. This is the net below it, for key formats that nothing else has.
        user = hide_text(user, caught := Hidden(), formats_only=True)
        if caught.values and state is not None:
            state["warnings"].append(f"{caught.values} key or token was found in a finished prompt and hidden there. Please report this, because it should have been hidden earlier.")
        candidates = [provider]
        if provider.get("failover_enabled"):
            others = [p for p in self.store.list_providers(include_secret=True)
                      if p.get("id") != provider.get("id") and p.get("failover_enabled")]
            others.sort(key=lambda p: (int(p.get("failover_priority") or 100), p.get("id") or 0))
            candidates.extend(others)
        last_exc: Exception | None = None
        for n, cand in enumerate(candidates):
            if state is not None:
                if n:
                    self._check_run_limits(state)
                left = self._remaining_seconds(state)
                if left is not None:
                    # One slow model call must not outlive the run.
                    config = dict(cand.get("config") or {})
                    config["timeout_seconds"] = max(1.0, min(float(config.get("timeout_seconds") or 300), left))
                    cand = {**cand, "config": config}
                counters = state.setdefault("counters", {})
                counters["model_calls"] = int(counters.get("model_calls") or 0) + 1
            llm = provider_to_llm(cand)
            started = time.time()
            try:
                resp = llm.complete(system, user, max_tokens=max_tokens)
                latency = int((time.time() - started) * 1000)
                try:
                    self.store.set_provider_health(cand.get("id"), ok=True, latency_ms=latency)
                except Exception:  # noqa: BLE001
                    pass
                if n and state is not None and not stays_local(cand):
                    if stays_local(provider):
                        text = f"The local model '{provider.get('name') or provider.get('kind')}' failed, so '{cand.get('name') or cand.get('kind')}' outside your network received the data of this case. Switch off its fallback in the settings if that must not happen."
                    else:
                        text = f"The model '{provider.get('name') or provider.get('kind')}' failed, so '{cand.get('name') or cand.get('kind')}' outside your network received the data of this case instead."
                    if text not in state.setdefault("warnings", []):
                        state["warnings"].append(text)
                return resp, cand
            except Exception as exc:  # noqa: BLE001
                latency = int((time.time() - started) * 1000)
                try:
                    self.store.set_provider_health(cand.get("id"), ok=False, error=str(exc), latency_ms=latency)
                except Exception:  # noqa: BLE001
                    pass
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise ProviderError("No AI provider available.")

    def _llm_json(self, provider: dict[str, Any], system: str, user: str, *, max_tokens: int | None = None,
                  state: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        started = time.time()
        resp, actual = self._complete_with_failover(provider, system, user, max_tokens=max_tokens, state=state)
        parsed = parse_json_response(resp.text)
        usage = dict(resp.usage or {})
        estimated = False
        if usage.get("input_tokens") in (None, ""):
            usage["input_tokens"] = max(1, (len(system) + len(user)) // 4)
            estimated = True
        if usage.get("output_tokens") in (None, ""):
            usage["output_tokens"] = max(1, len(resp.text) // 4)
            estimated = True
        if estimated:
            usage["estimated"] = True
        usage.setdefault("duration_ms", int((time.time() - started) * 1000))
        usage["model"] = resp.model
        usage["provider_name"] = str(actual.get("name") or actual.get("kind") or "")
        usage["provider_id"] = actual.get("id")
        if actual.get("id") != provider.get("id"):
            usage["failover_from"] = str(provider.get("name") or provider.get("kind") or "")
        usage["_response_text"] = resp.text
        return parsed, usage

    def _maybe_record_llm(self, case_id: str | None, run_id: str | None, provider: dict[str, Any],
                          stage: str, system: str, user: str, response_text: str,
                          usage: dict[str, Any]) -> None:
        """Store an encrypted model request/response when llm recording is enabled."""
        try:
            if not self.store.get_setting("llm_record_enabled", False):
                return
            request_text = f"SYSTEM:\n{system}\n\nUSER:\n{hide_text(user, formats_only=True)}"  # as it was sent
            self.store.add_llm_record(
                case_id=case_id, run_id=run_id, stage=stage,
                provider_name=str(usage.get("provider_name") or provider.get("name") or provider.get("kind") or ""),
                model=str(usage.get("model") or provider.get("model") or ""),
                request_text=request_text, response_text=response_text or "",
                input_tokens=int(usage.get("input_tokens") or 0), output_tokens=int(usage.get("output_tokens") or 0),
                duration_ms=int(usage.get("duration_ms") or 0),
            )
            retention = int(self.store.get_setting("llm_record_retention_days", 30) or 0)
            if retention > 0:
                self.store.purge_llm_records(retention)
        except Exception:  # noqa: BLE001 - recording must never break a run
            pass

    # ------------------------------------------------------------ token budgets
    def _token_budget(self) -> tuple[int, int]:
        def _cap(key: str, fallback: int) -> int:
            try:
                return max(0, int(self.store.get_setting(key, fallback) or 0))
            except (TypeError, ValueError):
                return max(0, int(fallback or 0))
        return _cap("max_tokens_per_run", settings.max_tokens_per_run), _cap("max_tokens_per_day", settings.max_tokens_per_day)

    def _remaining_seconds(self, state: dict[str, Any]) -> float | None:
        """Time left for this run (pauses do not count). None when the caller sets no limit."""
        if "started" not in state:
            return None
        limit = float(state["budget"]["max_seconds"])
        used = time.time() - state["started"] - self._paused.get(state.get("run_id") or "", 0.0)
        if used >= limit:
            raise BudgetExceeded(f"Run time limit reached ({limit:g} seconds, VOLK_MAX_RUN_SECONDS). Collected evidence is kept; continue in a new run.")
        return limit - used

    def _check_run_limits(self, state: dict[str, Any]) -> None:
        self._remaining_seconds(state)
        limit = int((state.get("budget") or {}).get("max_model_calls") or 0)
        used = int((state.get("counters") or {}).get("model_calls") or 0)
        if limit and used >= limit:
            raise BudgetExceeded(f"Model call limit reached ({used}/{limit}, VOLK_MAX_MODEL_CALLS). Collected evidence is kept; continue in a new run.")

    def _check_token_budget(self, state: dict[str, Any]) -> None:
        self._check_run_limits(state)
        per_run, per_day = self._token_budget()
        used_run = int((state.get("token_totals") or {}).get("total_tokens") or 0)
        if per_run and used_run >= per_run:
            raise BudgetExceeded(
                f"Run token budget reached ({used_run}/{per_run} tokens). Increase max_tokens_per_run in Settings or continue in a new run."
            )
        if per_day:
            today = int(self.store.usage_summary(days=1)["today"]["total_tokens"])
            if today >= per_day:
                raise BudgetExceeded(
                    f"Daily token budget reached ({today}/{per_day} tokens). Increase max_tokens_per_day in Settings or try again tomorrow."
                )

    def _record_model_usage(self, case_id: str, run_id: str, provider: dict[str, Any], stage: str,
                            usage: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
        row = self.store.add_llm_usage(case_id=case_id, run_id=run_id, provider=provider, stage=stage, usage=usage)
        totals = state.setdefault("token_totals", {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0})
        totals["input_tokens"] += row["input_tokens"]
        totals["output_tokens"] += row["output_tokens"]
        totals["total_tokens"] += row["total_tokens"]
        state.setdefault("token_calls", []).append({
            "stage": stage, "model": row["model"], "input_tokens": row["input_tokens"],
            "output_tokens": row["output_tokens"], "total_tokens": row["total_tokens"], "estimated": row["estimated"],
        })
        return row

    # -------------------------------------------------------------- query / tools
    def _query_summary(self, rows: list[Any], row_count: int, truncated: bool) -> str:
        n = len(rows)
        fields: list[str] = []
        for r in rows[:5]:
            if isinstance(r, dict):
                for k in r.keys():
                    if k not in fields:
                        fields.append(k)
        suffix = " Result set truncated to the configured row cap." if truncated else ""
        return f"Read-only query returned {n} row(s) shown ({row_count} matched). Fields observed: {', '.join(fields[:12]) or 'none'}.{suffix}"

    @staticmethod
    def _iso(when: datetime | None) -> str:
        return when.strftime("%Y-%m-%dT%H:%M:%SZ") if when else ""

    @staticmethod
    def _window_for(time_range: str, now: datetime) -> dict[str, str]:
        try:
            td = parse_time_range(time_range)
        except ConnectorError:
            td = timedelta(days=7)
        return {"start": (now - td).strftime("%Y-%m-%dT%H:%M:%SZ"), "end": now.strftime("%Y-%m-%dT%H:%M:%SZ")}

    @staticmethod
    def _effective_window(res: Any, requested: dict[str, str]) -> dict[str, str]:
        meta = getattr(res, "metadata", None) or {}
        if meta.get("custom") or "time_window_status" in meta:
            if meta.get("transmitted_window") is None:
                return {}
            confirmed = meta.get("confirmed_window")
            if isinstance(confirmed, dict) and confirmed.get("start") and confirmed.get("end"):
                return {"start": str(confirmed["start"]), "end": str(confirmed["end"])}
            transmitted = meta.get("transmitted_window")
            if isinstance(transmitted, dict) and transmitted.get("mode") == "absolute" and transmitted.get("start") and transmitted.get("end"):
                return {"start": str(transmitted["start"]), "end": str(transmitted["end"])}
            return dict(requested) if isinstance(transmitted, dict) else {}
        win = meta.get("window")
        if isinstance(win, dict) and win.get("start") and win.get("end"):
            return {"start": str(win["start"]), "end": str(win["end"])}
        if meta.get("since") and meta.get("window"):
            pass
        return dict(requested)

    def _constraints(self, case: dict[str, Any]) -> list[dict[str, Any]]:
        """The case rules as they are now: a rule added during a run counts at once."""
        current = self.store.get_case(case["id"]) or case
        return (current.get("data") or {}).get("constraints") or []

    def _save(self, case_id: str, base: dict[str, Any], data: dict[str, Any], phase: str | None = None) -> dict[str, Any]:
        """Store only what this run changed since ``base``, on top of the case as it is now.

        People keep working while a run is active. Writing back the copy that the run
        started with would undo their rules, notes, triage and phase changes.
        """
        def change(current: dict[str, Any]) -> dict[str, Any]:
            if current["status"] == "closed":
                raise WorkflowError("The case was closed while this run was active, so the run stopped without changing it.")
            merged = current["data"]
            for key, value in data.items():
                if key in base and base[key] == value:
                    continue
                if key == "queries":
                    value = [q for q in value if not q.get("manual")] + [q for q in merged.get("queries") or [] if q.get("manual")]
                if key == "findings":  # those of a person stay as they are in the case now
                    value = [f for f in value if f.get("source") != "analyst"] + [f for f in merged.get("findings") or [] if f.get("source") == "analyst"]
                if key == "response_plan":  # and so do the actions that a person planned
                    value = {**value, "actions": [*(a for a in value.get("actions") or [] if a.get("source") != "analyst"), *(a for a in (merged.get(key) or {}).get("actions") or [] if a.get("source") == "analyst")]}
                merged[key] = value
            changes: dict[str, Any] = {"data": merged}
            if phase and self._phase_index(current["kind"], phase) > self._phase_index(current["kind"], current["phase"]):
                changes["phase"] = phase
            return changes
        saved = self.store.mutate_case(case_id, change)
        base.clear()
        base.update(copy.deepcopy(data))
        return saved

    def _execute_query(self, case: dict[str, Any], run_id: str, connector: dict[str, Any], q: dict[str, Any],
                       time_range: str, budget: dict[str, Any], state: dict[str, Any]) -> dict[str, Any] | None:
        self._check_cancel(run_id)
        self._remaining_seconds(state)
        if state["counters"]["queries"] >= budget["max_queries"]:
            state["warnings"].append(f"Query budget ({budget['max_queries']}) reached; skipped: {q.get('title')}")
            return None
        query = _as_str(q.get("query"))
        if not query:
            state["warnings"].append(f"Planned query skipped (empty): {q.get('title')}")
            return None
        q_title = _as_str(q.get("title")) or "Read-only query"
        q_key = f"query:{q.get('id') or q_title}:{q.get('round') or 1}"
        if existing := self.store.find_run_evidence(run_id, q_key):
            q["evidence_id"] = existing["id"]
            q["row_count"] = existing["row_count"]
            q["status"] = "completed" if (existing.get("metadata") or {}).get("complete", True) else "incomplete"
            state["counters"]["queries"] = int(state["counters"].get("queries") or 0) + 1
            return existing
        self._emit(run_id, "collect", "query_started", f"Query: {q_title}", "running")
        decision = check_query(query, language=(connector or {}).get("query_language") or (connector or {}).get("kind"), constraints=self._constraints(case))
        if not decision["allowed"]:
            msgs = "; ".join(v["message"] for v in decision["violations"])
            state["warnings"].append(f"Query blocked by read-only policy ({q.get('title')}): {msgs}")
            state.setdefault("query_errors", []).append({"title": q.get("title"), "error": "policy_blocked", "violations": decision["violations"]})
            q["status"] = "blocked"
            self._emit(run_id, "collect", "query_blocked", f"Blocked query: {q_title}", "blocked", error=msgs)
            self._audit("workflow", "policy.query_blocked", "case", case["id"], {"title": q.get("title"), "violations": decision["violations"]})
            return None
        conn = build_connector(connector)
        language = conn.query_language  # the connector decides what it can run, not the model
        state["counters"]["queries"] += 1
        started = time.time()
        query_started = datetime.now(timezone.utc)
        requested_window = self._window_for(time_range, query_started)
        try:
            res = conn.run_query(query, time_range=time_range, limit=budget["max_rows"])
        except (ConnectorError, Exception) as exc:  # noqa: BLE001
            msg = str(exc)
            state["warnings"].append(f"Query failed ({q.get('title')}): {msg}")
            state.setdefault("query_errors", []).append({"title": q.get("title"), "error": msg})
            self._emit(run_id, "collect", "query_failed", f"Query failed: {q_title}", "failed", error=msg)
            self._audit("workflow", "query.failed", "case", case["id"], {"title": q.get("title"), "error": msg})
            return None
        query_finished = datetime.now(timezone.utc)
        effective_window = self._effective_window(res, requested_window)
        ev = self.store.add_evidence(
            case["id"], kind="query", title=_as_str(q.get("title")) or "Read-only query", source=connector.get("name") or connector.get("kind"),
            query_text=query, query_language=language, params={"time_range": time_range, "limit": budget["max_rows"], "hypothesis_id": q.get("hypothesis_id"), "_run_key": q_key},
            summary=self._query_summary(res.rows, res.row_count, res.truncated) + assurance.result_note(res, query), rows=res.rows, row_count=res.row_count,
            metadata={"connector_id": connector.get("id"), "connector_kind": connector.get("kind"), "source_identity": source_identity(connector), "truncated": res.truncated, "api": res.metadata, "duration_ms": int((time.time() - started) * 1000),
                      "requested_window": requested_window, "effective_window": effective_window, "query_started_at": self._iso(query_started), "query_finished_at": self._iso(query_finished),
                      **assurance.result_metadata(res)},
            run_id=run_id,
        )
        q["evidence_id"] = ev["id"]
        q["row_count"] = res.row_count
        q["status"] = "completed" if res.complete else "incomplete"
        if res.complete:
            self._emit(run_id, "collect", "query_completed", f"Query completed: {ev['title']} ({res.row_count} row(s))", "completed", evidence_id=ev["id"])
        else:
            why = " ".join(res.limitations) or "The source did not search everything."
            state["warnings"].append(f"Query incomplete ({ev['title']}): {why}")
            self._emit(run_id, "collect", "query_incomplete", f"Query incomplete: {ev['title']} ({res.row_count} row(s))", "partial", evidence_id=ev["id"], error=why)
        return ev

    @staticmethod
    def _evidence_context(evidence: list[dict[str, Any]], sources: dict[str, Any]) -> list[dict[str, Any]]:
        """What a model gets to see of each evidence record."""
        out = []
        for e in evidence:
            all_rows = e.get("rows") or []
            sent = all_rows[: settings.max_evidence_rows_sent]
            out.append({
                "evidence_id": e["id"], "kind": e["kind"], "title": e["title"], "source": e["source"],
                "query_language": e.get("query_language"), "executed_at": e["executed_at"], "row_count": e["row_count"],
                "rows_stored": len(all_rows), "rows_before_cap": max(0, len(all_rows) - len(sent)),
                "summary": e.get("summary"), "params": e.get("params") or {},
                "rows": sent,
                "complete": (e.get("metadata") or {}).get("complete", True), "limitations": (e.get("metadata") or {}).get("limitations") or [],
                "source_checks": [f"{c['label']}: {c['status']}. {c['detail']}" for c in (sources.get(e["id"]) or {}).get("checks") or []],
            })
        return out

    def _side_call(self, case_id: str, rid: str, provider: dict[str, Any], stage: str, prompt: str, state: dict[str, Any], *, keep_calls: int) -> dict[str, Any]:
        """A model call next to plan, analysis and report. ``keep_calls`` stay reserved for those."""
        limit, before = int(state["budget"].get("max_model_calls") or 0), state["counters"]["model_calls"]
        each = state.setdefault("attempts_per_call", max(1, before))  # more than 1 when a failover provider has to step in
        if limit and before + each * (1 + keep_calls) > limit:
            raise SideCallFailed("the limit for model calls does not allow it (VOLK_MAX_MODEL_CALLS)")
        self._check_token_budget(state)
        t0 = time.time()
        try:
            raw, usage = self._llm_json(provider, SYSTEM_GUARDRAILS, prompt, state=state)
        except (BudgetExceeded, RunCancelled):
            raise
        except Exception as exc:  # noqa: BLE001 - the run goes on, and says that this step is missing
            raise SideCallFailed(f"the model call failed: {str(exc)[:200]}") from exc
        text = usage.pop("_response_text", "")
        self._record_model_usage(case_id, rid, provider, stage, usage, state)
        self._maybe_record_llm(case_id, rid, provider, stage, SYSTEM_GUARDRAILS, prompt, text, usage)
        state["usage"][stage] = {**usage, "duration_ms": int((time.time() - t0) * 1000)}
        if not isinstance(raw, dict):
            raise SideCallFailed("the model did not return a usable answer")
        return raw

    def _follow_up(self, case: dict[str, Any], rid: str, provider: dict[str, Any], connector: dict[str, Any], plan: dict[str, Any], queries: list[dict[str, Any]],
                   evidence: list[dict[str, Any]], budget: dict[str, Any], state: dict[str, Any]) -> str:
        """Let the model ask for more queries, within limits. Returns why the search ended open, or "" when it is finished."""
        rounds = max(1, int(budget.get("max_query_rounds") or 1))
        for number in range(1, rounds + 1):
            self._check_cancel(rid)
            left = max(0, int(budget["max_queries"]) - state["counters"]["queries"])
            shown = self._evidence_context(evidence, {})
            prompt = build_followup_prompt(case, queries=queries, errors=state["query_errors"], evidence=shown, connector=connector,
                                           queries_left=left if number < rounds else 0, max_chars=settings.max_model_evidence_chars)
            try:
                with agent_activity.working("planner", f"{rid}:follow_up:{number}"):
                    raw = self._side_call(case["id"], rid, provider, "follow_up", prompt, state, keep_calls=3)
            except SideCallFailed as exc:
                return f"Volk could not ask whether more queries are needed, because {exc}."
            wanted = self._normalise_queries(raw.get("queries"), plan["hypotheses"], connector, start=len(queries))
            if len(wanted) < len(_as_list(raw.get("queries"))):
                names = [_as_str(q.get("title")) or "untitled" for q in _as_list(raw.get("queries")) if isinstance(q, dict) and not _as_str(q.get("query"))]
                state["doubts"].append(f"The model wanted to search for more, but wrote no query for it: {'; '.join(names[:5]) or 'no details'}. {_as_str(raw.get('reason'))[:300]}".strip())
            if not wanted:
                if raw.get("done") is True:
                    self._emit(rid, "collect", "follow_up_done", f"No more queries needed after round {number}", "completed")
                    return ""
                return "The model did not confirm that the search is finished."
            if number == rounds or not left:
                return f"The search stopped at its limit ({number} round(s), {state['counters']['queries']} queries) while the model still wanted to run: {'; '.join(q['title'] for q in wanted[:5])}."
            ran = {" ".join(q["query"].split()) for q in queries}
            new = [q for q in wanted if " ".join(q["query"].split()) not in ran]
            if not new:
                return "The model only asked again for queries that had already run, so the search ended without an answer."
            if len(new) > left:
                # Blocked queries do not use up the query limit, so the list itself is limited too.
                state["doubts"].append(f"The model asked for {len(new)} more queries at once. {len(new) - left} of them did not run.")
                new = new[:left]
            self._emit(rid, "collect", "follow_up_started", f"Round {number + 1}: {len(new)} more quer{'y' if len(new) == 1 else 'ies'}", "running")
            for q in new:
                q["round"] = number + 1
                ev = self._execute_query(case, rid, connector, q, plan["time_range"], budget, state)
                if ev:
                    evidence.append(ev)
                queries.append(q)
        return "The search stopped at its limit."

    def _challenge(self, case: dict[str, Any], rid: str, provider: dict[str, Any], queries: list[dict[str, Any]], evidence: list[dict[str, Any]],
                   sources: dict[str, Any], state: dict[str, Any], *, direction: str = "") -> dict[str, Any]:
        """A second model call that sees the question and the evidence, but not the first analysis.

        It can only add doubts. No answer, a broken answer or a partial review is a doubt too.
        """
        self._emit(rid, "analyse", "challenge_started", "Independent check: looking for reasons against the analysis", "running")
        result: dict[str, Any] = {"status": "failed", "at": utcnow(), "objections": [], "missing_queries": [], "reasons": [],
                                  "provider_id": provider.get("id"), "provider_name": str(provider.get("name") or provider.get("kind") or ""),
                                  "model": str(provider.get("model") or ""), "same_provider": True}
        shown = self._evidence_context(evidence, sources)
        stats: dict[str, Any] = {}
        prompt = build_challenge_prompt(case, queries=queries, errors=state["query_errors"], evidence=shown, max_chars=settings.max_model_evidence_chars, stats=stats, direction=direction)
        try:
            with agent_activity.working("challenger", f"{rid}:challenge"):
                raw = self._side_call(case["id"], rid, provider, "challenge", prompt, state, keep_calls=1)
        except SideCallFailed as exc:
            result["reasons"] = [f"The independent check did not run, because {exc}."]
        else:
            if not isinstance(raw.get("objections"), list):
                result["reasons"] = ["The independent check returned no usable answer."]
            else:
                real = {e["id"]: e for e in evidence}
                objections = []
                for o in raw["objections"]:
                    o = o if isinstance(o, dict) else {"text": _as_str(o)}
                    text = " ".join(_as_str(o.get("text")).split())[:500]
                    objections.append({"title": text, "text": text or "No reason given.", "kind": _as_str(o.get("kind")) or "other",
                                       "evidence_ids": [str(x) for x in _as_list(o.get("evidence_ids")) if str(x) in real],
                                       "evidence_quotes": [q for q in _as_list(o.get("evidence_quotes")) if isinstance(q, dict)]})
                self._verify_evidence_quotes(objections, real)
                claimed = {str(x) for x in _as_list(raw.get("reviewed_evidence_ids"))}
                # All IDs are in the prompt, so naming one proves nothing. A record with rows counts as read when a row of it is quoted correctly.
                proof = {"evidence_quotes": [q for q in _as_list(raw.get("reviewed_rows")) if isinstance(q, dict)] + [q for o in objections for q in o["evidence_quotes"]]}
                self._verify_evidence_quotes([proof], real)
                def whole(q: dict[str, Any]) -> bool:
                    rows = hide(real[q["evidence_id"]].get("rows") or [])
                    return q["row_index"] < len(rows) and isinstance(rows[q["row_index"]], dict) and str(rows[q["row_index"]].get(q["field"])) == q["quote"]

                quoted = {q["evidence_id"] for q in proof["evidence_quotes"] if q["field"] and (len(q["quote"]) >= 3 or whole(q))}
                unseen = [e["title"] for e in evidence if e["kind"] in ("query", "mcp") and e["id"] not in (quoted if assurance.has_data(e) else claimed | quoted)]
                usage_ch = state["usage"].get("challenge") or {}
                actual_pid = usage_ch.get("provider_id")
                result.update(status="completed", objections=objections, model=usage_ch.get("model") or result["model"],
                              provider_id=actual_pid, provider_name=usage_ch.get("provider_name") or result["provider_name"],
                              same_provider=(actual_pid is None or actual_pid == provider.get("id")), missing_queries=[
                    {"title": _as_str(q.get("title"))[:200], "query": _as_str(q.get("query"))[:4000], "why": _as_str(q.get("why"))[:500]}
                    for q in _as_list(raw.get("missing_queries")) if isinstance(q, dict) and _as_str(q.get("query"))][:5])
                result["reasons"] = [f"The independent check objects: {o['text']}" for o in objections]
                if result["missing_queries"]:
                    result["reasons"].append(f"The independent check misses {len(result['missing_queries'])} quer{'y' if len(result['missing_queries']) == 1 else 'ies'}: {'; '.join(q['title'] or 'untitled' for q in result['missing_queries'])}.")
                if unseen:
                    result["reasons"].append(f"The independent check did not review: {'; '.join(unseen[:5])}.")
                if stats.get("rows_omitted"):
                    result["reasons"].append(f"The independent check did not see {stats['rows_omitted']} row(s), because they did not fit.")
        self._emit(rid, "analyse", "challenge_completed", f"Independent check: {len(result['objections'])} objection(s)" if result["status"] == "completed" else "Independent check did not finish",
                   "completed" if result["status"] == "completed" else "failed")
        return result

    def _check_sources(self, run_id: str, connector: dict[str, Any] | None, evidence: list[dict[str, Any]], time_range: str,
                       data: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
        """For each telemetry query: was its log source able to show the answer?"""
        queries = [e for e in evidence if e["kind"] == "query" and assurance.reads_telemetry(e.get("query_text"))]
        if not connector or not queries:
            return {}
        conn, out = build_connector(connector), {}
        names, own = [value for _, value in self.store.known_identifiers()], get_ti_policy_from_store(self.store)[0]
        hosts, unread = source_checks.scope_of(data)
        if outside := source_checks.hosts_outside_scope(data, hosts):
            state["doubts"].append(f"The case text names hosts that are not in its scope: {', '.join(outside[:8])}. The log source checks do not cover them.")
            state["warnings"].append(state["doubts"][-1])
        for ev in queries:
            self._check_cancel(run_id)
            self._remaining_seconds(state)
            source_result = source_checks.check_query_source(conn, ev["query_text"], time_range=time_range, hosts=hosts, unread=unread, names=names, domains=own)
            state["counters"]["source_probes"] = int(state["counters"].get("source_probes") or 0) + len(source_result.get("probes") or [])
            out[ev["id"]] = {"title": ev["title"], "checked_at": utcnow(), **source_result}
            meta = ev.get("metadata") or {}
            win = meta.get("effective_window") if isinstance(meta.get("effective_window"), dict) else (
                meta.get("window") if isinstance(meta.get("window"), dict) else ((meta.get("api") or {}).get("window") if isinstance(meta.get("api"), dict) else {}))
            searched_from = parse_ts(win.get("start")) if isinstance(win, dict) and win.get("start") else None
            searched_to = parse_ts(win.get("end")) if isinstance(win, dict) and win.get("end") else None
            if searched_to:
                drift = int((datetime.now(timezone.utc) - searched_to).total_seconds())
                out[ev["id"]]["window_drift_seconds"] = drift
                if drift > 120:
                    note = "The log source checks ran after the query window ended, so events after the query may have kept a gap during the query from showing."
                    out[ev["id"]]["window_drift_note"] = note
                    if note not in state["doubts"]:
                        state["doubts"].append(note)
            # A test was confirmed for one hypothesis. After a change of that text it proves nothing.
            asked = data.get("hypothesis") or ""
            if tests := [t for t in data.get("known_positives") or [] if t.get("hypothesis", asked) == asked]:
                # The AI is never told about these tests, so it cannot write a query that fits them.
                results_tests = []
                for test in tests[:10]:
                    self._check_cancel(run_id)
                    self._remaining_seconds(state)
                    test_result = source_checks.find_test(conn, ev["query_text"], test, window=parse_time_range(time_range),
                                                          searched_from=searched_from, searched_to=searched_to)
                    state["counters"]["source_test_queries"] = int(state["counters"].get("source_test_queries") or 0) + int(test_result.get("queries_run") or 0)
                    results_tests.append(test_result)
                out[ev["id"]]["tests"] = results_tests
        good = sum(1 for x in out.values() if source_checks.proven(x))
        self._emit(run_id, "collect", "sources_checked", f"Log sources confirmed for {good} of {len(out)} queries", "completed" if good == len(out) else "partial")
        return out

    def _execute_mcp(self, case: dict[str, Any], run_id: str, req: dict[str, Any], budget: dict[str, Any], state: dict[str, Any],
                     *, run_key: str | None = None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        self._check_cancel(run_id)
        self._remaining_seconds(state)
        tool_name = _as_str(req.get("tool"))
        run_key = run_key or "mcp:" + json.dumps({"tool": tool_name, "arguments": _dict(req.get("arguments"))}, sort_keys=True, default=str)
        if existing := self.store.find_run_evidence(run_id, run_key):
            payload = (existing.get("rows") or [None])[0]
            state["counters"]["mcp_calls"] = int(state["counters"].get("mcp_calls") or 0) + 1
            return payload, existing
        if state["counters"]["mcp_calls"] >= budget["max_mcp_calls"]:
            state["warnings"].append("MCP call budget reached; skipped a requested tool call.")
            return None, None
        offers = self._allowed_mcp()
        allowed = {t["name"]: t for t in offers}
        if sum(t["name"] == tool_name for t in offers) > 1:
            state["warnings"].append(f"MCP tool '{tool_name}' is allowed on more than one server, so Volk cannot tell which one is meant; request refused.")
            self._emit(run_id, "collect", "mcp_blocked", f"MCP tool name is not unique: {tool_name}", "blocked", error="Allow this tool on one server only.")
            return None, None
        if tool_name not in allowed:
            state["warnings"].append(f"MCP tool '{tool_name}' is not allowed (not allow-listed or not read-only); request refused.")
            self._emit(run_id, "collect", "mcp_blocked", f"MCP call not allowed: {tool_name}", "blocked", error="Tool is not allow-listed or not read-only.")
            return None, None
        meta = allowed[tool_name]
        server = self.store.get_mcp_server(meta["server_id"], include_secret=True)
        if not server or not server.get("enabled"):
            state["warnings"].append(f"MCP server for '{tool_name}' is disabled or missing.")
            self._emit(run_id, "collect", "mcp_blocked", f"MCP server unavailable: {tool_name}", "blocked", error="Server is disabled or missing.")
            return None, None
        if not meta.get("read_only"):
            state["warnings"].append(f"MCP tool '{tool_name}' is not marked read-only; request refused.")
            self._emit(run_id, "collect", "mcp_blocked", f"MCP tool not read-only: {tool_name}", "blocked", error="Tool is not marked read-only.")
            return None, None
        args = _dict(req.get("arguments"))
        hide(args, secret := Hidden())
        if secret.values or secret.kept:
            state["warnings"].append(f"MCP call '{tool_name}' was not sent, because its arguments contain a password or key.")
            self._emit(run_id, "collect", "mcp_blocked", f"Blocked MCP call: {tool_name}", "blocked", error="The arguments contain a password or key.")
            return None, None
        decision = check_mcp_call(tool_name, args, constraints=self._constraints(case))
        if not decision["allowed"]:
            msgs = "; ".join(v["message"] for v in decision["violations"])
            state["warnings"].append(f"MCP call '{tool_name}' blocked by read-only policy: {msgs}")
            self._emit(run_id, "collect", "mcp_blocked", f"Blocked MCP call: {tool_name}", "blocked", error=msgs)
            self._audit("workflow", "policy.mcp_blocked", "case", case["id"], {"tool": tool_name, "violations": decision["violations"]})
            return None, None
        self._emit(run_id, "collect", "mcp_started", f"MCP call: {server['name']} · {tool_name}", "running")
        state["counters"]["mcp_calls"] += 1
        try:
            res = call_tool(server, tool_name, args, approved_hash=meta["approved_hash"])
        except MCPToolChanged as exc:
            self.store.withdraw_mcp_tool(meta["server_id"], tool_name)
            state["warnings"].append(str(exc))
            self._emit(run_id, "collect", "mcp_blocked", f"MCP tool changed: {tool_name}", "blocked", error=str(exc))
            self._audit("workflow", "mcp_tool.changed", "mcp_tool", f"{meta['server_id']}:{tool_name}", {"case_id": case["id"], "approved_hash": meta["approved_hash"]})
            return None, None
        except MCPError as exc:
            state["warnings"].append(f"MCP call '{tool_name}' failed: {exc}")
            self._emit(run_id, "collect", "mcp_failed", f"MCP call failed: {tool_name}", "failed", error=str(exc))
            return None, None
        if res.get("is_error"):
            state["warnings"].append(f"MCP tool '{tool_name}' returned an error result (stored as evidence).")
        result_payload = {"tool": tool_name, "server": server["name"], "arguments": args, "result": res.get("structured") or res.get("text"), "is_error": res.get("is_error")}
        ev = self.store.add_evidence(
            case["id"], kind="mcp", title=f"MCP · {server['name']} · {tool_name}", source=f"mcp:{server['name']}",
            summary=f"Read-only MCP tool '{tool_name}' returned {'an error' if res.get('is_error') else 'a result'}.",
            rows=[result_payload], row_count=1, params={"_run_key": run_key},
            metadata={"server_id": server["id"], "tool": tool_name, "arguments": args, "read_only": True}, run_id=run_id,
        )
        if res.get("is_error"):
            self._emit(run_id, "collect", "mcp_failed", f"MCP tool returned an error: {tool_name}", "failed", evidence_id=ev["id"], error="Tool returned is_error=true")
        else:
            self._emit(run_id, "collect", "mcp_completed", f"MCP call completed: {tool_name}", "completed", evidence_id=ev["id"])
        return result_payload, ev

    def _run_intel(self, case: dict[str, Any], run_id: str, indicators: list[dict[str, str]], budget: dict[str, Any], state: dict[str, Any]) -> list[dict[str, Any]]:
        providers = self._enabled_ti()
        if not providers:
            return []
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        allow_domains = self.store.get_setting("ti_auto_domains", False) is True
        withheld: set[str] = set()
        for ind in indicators:
            self._check_cancel(run_id)
            if state["counters"]["intel_lookups"] >= budget["max_intel_lookups"]:
                break
            value = _as_str(ind.get("value"))
            if not value or value.lower() in seen:
                continue
            seen.add(value.lower())
            if hide(value) != value:
                state["warnings"].append("An indicator was not looked up, because it contains a password or key.")
                continue
            kind = classify_indicator(value)
            if kind in (None, "email"):
                continue  # a name, a file or an address of a person: nothing to look up
            for p in providers:
                if not may_send_automatically(value, allow_domains=allow_domains):
                    withheld.add(value.lower())
                    continue
                provider_name = p.get("name") or p["kind"]
                run_key = f"intel:{value.lower()}:{provider_name}"
                existing = self.store.find_run_evidence(run_id, run_key)
                if existing:
                    stored_rows = existing.get("rows") or []
                    result = dict(stored_rows[0]) if stored_rows and isinstance(stored_rows[0], dict) else {"indicator": value}
                    result["provider"] = provider_name
                    result["indicator_type"] = result.get("indicator_type") or ind.get("type")
                    ev = existing
                    state["counters"]["intel_lookups"] = int(state["counters"].get("intel_lookups") or 0) + 1
                else:
                    if state["counters"]["intel_lookups"] >= budget["max_intel_lookups"]:
                        break
                    state["counters"]["intel_lookups"] += 1
                    try:
                        cached = self.store.get_intel_cache(provider_name, value)
                        if cached is not None:
                            result = dict(cached, cached=True)
                        else:
                            result = TIProvider(p).lookup(value, ind.get("type"))
                            self.store.set_intel_cache(provider_name, value, result)
                        result["provider"] = provider_name
                        result["indicator_type"] = result.get("indicator_type") or ind.get("type")
                    except TIError as exc:
                        state["warnings"].append(f"Threat intel lookup failed ({value} via {provider_name}): {exc}")
                        self._emit(run_id, "collect", "intel_failed", f"Threat-intel lookup failed: {value} via {provider_name}", "failed", error=str(exc))
                        continue
                    ev = self.store.add_evidence(
                        case["id"], kind="intel", title=f"TI · {value} · {provider_name}", source=provider_name,
                        summary=(result.get("summary") or "")[:1500], rows=[result], row_count=1, params={"_run_key": run_key},
                        metadata={"indicator": value, "indicator_type": result.get("indicator_type"), "verdict": result.get("verdict"), "score": result.get("score")}, run_id=run_id,
                    )
                    self._emit(run_id, "collect", "intel_completed", f"Threat-intel lookup: {value} via {provider_name}", "completed", evidence_id=ev["id"])
                rec = {
                    "indicator": result.get("indicator", value), "indicator_type": result.get("indicator_type"), "provider": provider_name,
                    "verdict": result.get("verdict"), "score": result.get("score"), "tags": result.get("tags") or [],
                    "summary": result.get("summary") or "", "references": result.get("references") or [], "evidence_id": ev["id"],
                    "details": result.get("details") or {}, "detection_summary": result.get("detection_summary") or {},
                    "reputation": result.get("reputation"), "verdict_source": result.get("verdict_source"),
                    "score_kind": result.get("score_kind"), "gti_verdict": result.get("gti_verdict"),
                    "gti_score": result.get("gti_score"), "gti_severity": result.get("gti_severity"),
                    "provider_verdict": result.get("provider_verdict"), "severity": result.get("severity"),
                    "top_detections": result.get("top_detections") or [],
                }
                results.append(rec)
        if withheld:
            state["warnings"].append(f"{len(withheld)} domain, URL or private address indicator(s) were not sent to outside threat-intelligence services, "
                                     "because they can reveal internal names. Look them up by hand on the Threat Intel tab if they are safe to share.")
        return results

    # ----------------------------------------------------------------- normalise
    @staticmethod
    def _keep_open(earlier: list[dict[str, Any]], findings: list[dict[str, Any]], run_id: str) -> list[str]:
        """A finding keeps the hosts and indicators it had, and an open one its status and severity, until a person decides.

        A later run may disagree. That opinion is shown next to the finding, but the AI cannot
        close what the AI raised.
        """
        notes: list[str] = []
        status_rank = {"ruled_out": 0, "inconclusive": 1, "suspected": 2, "confirmed": 3}
        severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        for f, old in zip(findings, pair_findings(earlier, findings)):
            if not old:
                continue
            for key in ("entities", "iocs"):
                kept = {str(x.get("value") or "").strip().casefold() for x in old.get(key) or []}
                f[key] = [*(old.get(key) or []), *(x for x in f.get(key) or [] if str(x.get("value") or "").strip().casefold() not in kept)]
            if not assurance.open_findings([old]):
                continue
            lower = status_rank.get(f["status"], 0) < status_rank.get(old["ai_status"], 0)
            milder = severity_rank.get(f["severity"], 0) < severity_rank.get(old["severity"], 0)
            if not lower and not milder:
                continue
            f["later_opinion"] = f"{f['status'].replace('_', ' ')}, {f['severity']} (run {run_id})"
            notes.append(f"'{old['title']}' was {old['ai_status'].replace('_', ' ')} and {old['severity']}. This run rates it {f['status'].replace('_', ' ')} and {f['severity']}. The earlier rating stays {'because a person confirmed it' if old.get('human_disposition') == 'true_positive' else 'until a person triages it'}.")
            f["title"] = old["title"]
            if lower:
                f["status"], f["confidence"] = old["ai_status"], old["confidence"]
            if milder:
                f["severity"] = old["severity"]
            for key in ("evidence_ids", "evidence_quotes"):
                f[key] = [*(old.get(key) or []), *(x for x in f.get(key) or [] if x not in (old.get(key) or []))]
        return notes

    @staticmethod
    def _techniques(item: dict[str, Any], removed: list[str] | None = None) -> list[str]:
        """Real ATT&CK IDs only. Unknown ones are listed with the other removed references."""
        valid, unknown = check_techniques(_as_list(item.get("technique_ids")))
        if removed is not None:
            removed.extend(unknown)
        return valid

    @staticmethod
    def _normalise_queries(raw: Any, hypotheses: list[dict[str, Any]], connector: dict[str, Any] | None, start: int = 0) -> list[dict[str, Any]]:
        queries: list[dict[str, Any]] = []
        lang = (connector or {}).get("query_language")  # what the connector will run; a model's own label only counts without one
        for i, q in enumerate(_as_list(raw), start):
            if not isinstance(q, dict):
                continue
            query_text = _as_str(q.get("query"))
            if not query_text:
                continue
            item = {
                "id": f"Q{i + 1}",
                "title": _as_str(q.get("title")) or f"Planned query {i + 1}",
                "hypothesis_id": _as_str(q.get("hypothesis_id")) or (hypotheses[0]["id"] if hypotheses else "H1"),
                "language": lang or _as_str(q.get("language")),
                "query": query_text,
                "rationale": _as_str(q.get("rationale")),
                "expected_observables": [str(x) for x in _as_list(q.get("expected_observables"))][:8],
                "disconfirming": _as_str(q.get("disconfirming")),
                "status": "planned",
            }
            queries.append(item)
        return queries

    def _normalise_plan(self, raw: dict[str, Any], case: dict[str, Any], connector: dict[str, Any] | None, scenario: str | None = None) -> dict[str, Any]:
        raw = dict(raw) if isinstance(raw, dict) else {}
        # Some models nest the plan as {"hypotheses": [...], "plan": {...}}. Accept both forms.
        inner = raw.get("plan") if isinstance(raw.get("plan"), dict) else {}
        if "queries" not in raw:
            raw["queries"] = raw.get("planned_queries") or inner.get("planned_queries") or inner.get("queries") or []
        if "summary" not in raw and "plan_summary" not in raw:
            raw["summary"] = inner.get("summary") or ""
        if "assumptions" not in raw:
            raw["assumptions"] = inner.get("assumptions") or []
        if "data_requirements" not in raw:
            raw["data_requirements"] = inner.get("data_requirements") or []
        if "intel_indicators" not in raw:
            raw["intel_indicators"] = raw.get("intel_requests") or inner.get("intel_requests") or inner.get("intel_indicators") or []
        if "mcp_requests" not in raw:
            raw["mcp_requests"] = inner.get("mcp_requests") or []
        if "scope_plan" not in raw:
            raw["scope_plan"] = inner.get("scope_plan") or []
        hypotheses = []
        for i, h in enumerate(_as_list(raw.get("hypotheses"))):
            if not isinstance(h, dict):
                continue
            hypotheses.append({
                "id": _as_str(h.get("id")) or f"H{i + 1}",
                "statement": _as_str(h.get("statement")) or (case.get("data") or {}).get("hypothesis") or "",
                "technique_ids": self._techniques(h)[:12],
                "data_sources": [str(x) for x in _as_list(h.get("data_sources"))][:10],
                "disproof": _as_str(h.get("disproof")),
                "status": "testing", "evidence_ids": [],
            })
        if not hypotheses:
            data = case.get("data") or {}
            hypotheses = [{
                "id": "H1", "statement": data.get("hypothesis") or case.get("title") or "",
                "technique_ids": data.get("technique_ids") or [], "data_sources": [], "disproof": data.get("disproving_condition") or "",
                "status": "testing", "evidence_ids": [],
            }]
        queries = self._normalise_queries(raw.get("queries"), hypotheses, connector)
        intel_requests = []
        for ind in _as_list(raw.get("intel_indicators")):
            if isinstance(ind, dict) and _as_str(ind.get("value")):
                intel_requests.append({"type": _as_str(ind.get("type")) or None, "value": _as_str(ind.get("value"))})
        mcp_requests = []
        for req in _as_list(raw.get("mcp_requests")):
            if isinstance(req, dict) and _as_str(req.get("tool")):
                mcp_requests.append({"tool": _as_str(req.get("tool")), "arguments": _dict(req.get("arguments")), "purpose": _as_str(req.get("purpose"))})
        return {
            "summary": _as_str(raw.get("summary") or raw.get("plan_summary")),
            "hypotheses": hypotheses,
            "assumptions": [str(x) for x in _as_list(raw.get("assumptions"))][:12],
            "data_requirements": [str(x) for x in _as_list(raw.get("data_requirements"))][:12],
            "time_range": (case.get("data") or {}).get("time_range") or "7d",
            "queries": queries,
            "intel_requests": intel_requests,
            "mcp_requests": mcp_requests,
            "scope_plan": [str(x) for x in _as_list(raw.get("scope_plan"))][:12],
            "generated_by": raw.get("_generator") or "model",
        }

    def _normalise_analysis(self, raw: dict[str, Any], case: dict[str, Any], valid_ids: set[str]) -> tuple[dict[str, Any], list[str]]:
        raw = raw if isinstance(raw, dict) else {}
        clean, removed = sanitize_citations(raw, valid_ids)
        raw = self._scrub_text_evidence_refs(clean, valid_ids, removed)
        findings = []
        for i, f in enumerate(_as_list(raw.get("findings"))):
            if not isinstance(f, dict):
                continue
            status = _as_str(f.get("status")).lower()
            if status not in FINDING_STATUSES:
                status = "inconclusive"
            severity = _as_str(f.get("severity")).lower()
            if severity not in SEVERITIES:
                severity = "medium"
            confidence = _as_str(f.get("confidence")).lower()
            if confidence not in ("high", "medium", "low"):
                confidence = "low"
            evidence_ids = [x for x in _as_list(f.get("evidence_ids")) if x in valid_ids]
            counter_evidence_ids: list[str] = []
            for x in _as_list(f.get("counter_evidence_ids")):
                if isinstance(x, str) and x in valid_ids:
                    if x not in counter_evidence_ids:
                        counter_evidence_ids.append(x)
                elif isinstance(x, str) and x:
                    removed.append(x)
            if status != "inconclusive" and not evidence_ids:
                # A finding without evidence is demoted, never silently kept as confirmed.
                status = "inconclusive"
            quotes: list[dict[str, Any]] = []
            for q in _as_list(f.get("evidence_quotes")):
                if not isinstance(q, dict):
                    continue
                qeid = _as_str(q.get("evidence_id"))
                if qeid not in valid_ids:
                    removed.append(qeid or "invalid-quote-ref")
                    continue
                try:
                    ridx = int(q.get("row_index", 0))
                except (TypeError, ValueError):
                    continue
                qtext = _as_str(q.get("quote"))[:300]
                if not qtext:
                    continue
                quotes.append({
                    "evidence_id": qeid, "row_index": ridx,
                    "field": _as_str(q.get("field"))[:80], "quote": qtext,
                })
            findings.append({
                "id": _as_str(f.get("id")) or f"F{i + 1}", "title": _as_str(f.get("title")) or "Untitled finding",
                "severity": severity, "confidence": confidence, "status": status, "summary": _as_str(f.get("summary")),
                "technique_ids": self._techniques(f, removed)[:12],
                "evidence_ids": evidence_ids,
                "counter_evidence_ids": counter_evidence_ids,
                "confidence_rationale": _as_str(f.get("confidence_rationale"))[:2000],
                "alternative_explanations": [str(x)[:500] for x in _as_list(f.get("alternative_explanations"))][:10],
                "evidence_quotes": quotes[:20],
                "entities": (entities := [e for e in _as_list(f.get("entities")) if isinstance(e, dict) and e.get("value")])[:MAX_NAMES],
                "iocs": (iocs := [x for x in _as_list(f.get("iocs")) if isinstance(x, dict) and x.get("value")])[:MAX_NAMES],
                "names_left_out": max(0, len(entities) - MAX_NAMES) + max(0, len(iocs) - MAX_NAMES),
                "recorded_at": utcnow(),
            })
        timeline = []
        for t in _as_list(raw.get("timeline")):
            if not isinstance(t, dict):
                continue
            timeline.append({
                "timestamp": _as_str(t.get("timestamp")), "description": _as_str(t.get("description")),
                "host": _as_str(t.get("host")), "actor": _as_str(t.get("actor")),
                "evidence_ids": [x for x in _as_list(t.get("evidence_ids")) if x in valid_ids],
            })
        timeline = [t for t in timeline if t["description"]]
        gaps = []
        for g in _as_list(raw.get("coverage_gaps") or raw.get("visibility_gaps")):
            if isinstance(g, dict):
                gaps.append({
                    "data_source": _as_str(g.get("data_source")) or "Unknown data source", "gap": _as_str(g.get("gap")),
                    "impact": _as_str(g.get("impact")), "recommendation": _as_str(g.get("recommendation")),
                })
        detections = []
        for d in _as_list(raw.get("detection_proposals")):
            if not isinstance(d, dict):
                continue
            dtype = _as_str(d.get("type")) or "scheduled_search"
            if dtype not in DETECTION_OUTPUT_TYPES:
                dtype = "scheduled_search"
            if not _as_str(d.get("title")) or not _as_str(d.get("rule_text")):
                continue
            detections.append({
                "type": dtype, "target_platform": _as_str(d.get("target_platform")) or "Unspecified",
                "language": _as_str(d.get("language")) or "", "title": _as_str(d.get("title")),
                "rule_text": _as_str(d.get("rule_text")), "summary": _as_str(d.get("summary")), "status": "draft",
                "source_finding_ids": [str(x) for x in _as_list(d.get("source_finding_ids") or d.get("finding_ids"))][:10],
                "technique_ids": self._techniques(d, removed)[:12],
                "validation": {"generated_by": raw.get("_generator") or "model", "needs_field_validation": True, "tested_against_tenant": False},
            })
        outcome = _as_str(raw.get("outcome_recommendation")).lower()
        if outcome not in OUTCOMES:
            outcome = "inconclusive"
        severity = _as_str(raw.get("severity_recommendation")).lower()
        if severity not in SEVERITIES:
            severity = "medium"
        response_actions = []
        rp = _dict(raw.get("response_plan"))
        for a in _as_list(rp.get("actions")):
            if not isinstance(a, dict):
                continue
            response_actions.append({
                "action": _as_str(a.get("action")) or "manual_review",
                "target": _as_str(a.get("target")), "rationale": _as_str(a.get("rationale")),
                "blast_radius": _as_str(a.get("blast_radius")), "rollback": _as_str(a.get("rollback")),
                "executed": False, "requires_human_authorisation": True,
            })
        entities = []
        seen_ent: set[tuple[str, str]] = set()
        for e in _as_list(raw.get("entities")):
            if isinstance(e, dict) and e.get("value"):
                key = (str(e.get("type") or "entity"), str(e.get("value")))
                if key not in seen_ent:
                    seen_ent.add(key)
                    entities.append({"type": key[0], "value": key[1]})
        return {
            "findings": findings, "entities": entities, "timeline": timeline, "coverage_gaps": gaps,
            "detection_proposals": detections,
            "new_hypotheses": [str(x) for x in _as_list(raw.get("new_hypotheses"))][:10],
            "outcome_recommendation": outcome, "severity_recommendation": severity,
            "root_cause": _as_str(raw.get("root_cause")), "impact": _as_str(raw.get("impact")),
            "response_plan": {"notes": _as_str(rp.get("notes")) or "Recommendations only. Volk is read-only and does not execute containment.", "actions": response_actions},
        }, removed

    @staticmethod
    def _scrub_text_evidence_refs(obj: Any, valid_ids: set[str], removed: list[str], key: str | None = None) -> Any:
        """Replace evidence-looking IDs in free-text narratives that do not exist in this run."""
        pattern = re.compile(r"\bEV-[A-Fa-f0-9]{6,12}\b")
        if isinstance(obj, dict):
            return {k: Workflow._scrub_text_evidence_refs(v, valid_ids, removed, k) for k, v in obj.items()}
        if isinstance(obj, list):
            if key in ("evidence_ids", "evidence_refs"):
                return obj
            return [Workflow._scrub_text_evidence_refs(v, valid_ids, removed, None) for v in obj]
        if isinstance(obj, str) and key not in ("evidence_ids", "evidence_refs"):
            def repl(m: re.Match[str]) -> str:
                token = m.group(0)
                if token in valid_ids:
                    return token
                removed.append(token)
                return "[unresolved-evidence-ref]"
            return pattern.sub(repl, obj)
        return obj

    @staticmethod
    def _infer_detection_sources(proposal: dict[str, Any], findings: list[dict[str, Any]]) -> list[str]:
        """Resolve which stable finding ids a detection proposal came from."""
        by_local = {str(f.get("id") or ""): str(f.get("finding_id") or f.get("id") or "") for f in findings}
        by_stable = {str(f.get("finding_id") or ""): str(f.get("finding_id") or "") for f in findings if f.get("finding_id")}
        chosen: list[str] = []

        def add_id(val: Any) -> None:
            s = str(val or "")
            fid = by_local.get(s) or by_stable.get(s)
            if fid and fid not in chosen:
                chosen.append(fid)

        for x in proposal.get("source_finding_ids") or []:
            add_id(x)
        return chosen[:10]

    @staticmethod
    def _evidence_window(ev: dict[str, Any] | None) -> tuple[datetime, datetime] | None:
        """The window a connector actually reported, not a local fallback when no time metadata exists."""
        meta = (ev or {}).get("metadata") or {}
        win = meta.get("window") if isinstance(meta.get("window"), dict) else None
        if not win and isinstance(meta.get("api"), dict):
            api = meta["api"]
            if isinstance(api.get("window"), dict):
                win = api["window"]
            elif api.get("query_start") and api.get("query_end"):
                win = {"start": api.get("query_start"), "end": api.get("query_end")}
        if not isinstance(win, dict):
            return None
        start, end = parse_ts(win.get("start")), parse_ts(win.get("end"))
        return (start, end) if start and end else None

    @staticmethod
    def _verify_timeline(timeline: list[dict[str, Any]], evidence_by_id: dict[str, dict[str, Any]]) -> int:
        """Flag timeline entries whose cited rows do not support the time, host or actor written beside them."""
        issues = 0
        for entry in timeline or []:
            if not isinstance(entry, dict):
                continue
            ids = [str(x) for x in entry.get("evidence_ids") or [] if str(x) in evidence_by_id]
            reasons: list[str] = []
            rows: list[Any] = []
            for eid in ids:
                rows.extend((evidence_by_id.get(eid) or {}).get("rows") or [])
            if not ids:
                reasons.append("No stored evidence is cited.")
            elif not rows:
                reasons.append("The cited evidence has no stored rows.")
            if ids and rows:
                ts = parse_ts(entry.get("timestamp"))
                row_times = [t for r in rows if isinstance(r, dict) for t in source_checks._times_in(r)]
                if ts and row_times and not any(abs((t - ts).total_seconds()) <= 300 for t in row_times):
                    reasons.append("The time does not match the cited rows.")
                host = str(entry.get("host") or "").strip().lower()
                if host:
                    hosts = {h.lower() for r in rows if isinstance(r, dict) for h in source_checks.hosts_in(r)}
                    if hosts and not any(host == h or h.split(".")[0] == host or host.split(".")[0] == h.split(".")[0] for h in hosts):
                        reasons.append("The host does not match the cited rows.")
                actor = str(entry.get("actor") or "").strip().lower()
                if actor and actor not in ("unknown", "attacker", "adversary", "system"):
                    users = {name for r in rows if isinstance(r, dict) for name, _ in source_checks.full_users_in(r)}
                    if users and not any(actor == u or actor.split("@")[0] == u for u in users):
                        reasons.append("The actor does not match the cited rows.")
            if reasons:
                entry["evidence_mismatch"] = list(dict.fromkeys(reasons))
                issues += 1
            elif ids:
                entry["evidence_checked"] = True
        return issues

    @staticmethod
    def _verify_evidence_quotes(findings: list[dict[str, Any]], evidence_by_id: dict[str, dict[str, Any]]) -> int:
        """Keep only quotes that occur in the cited evidence; return how many were dropped.

        A wrong row number is corrected. A quote found nowhere in the record is counted in
        ``unverified_quotes``, which costs the finding its standing.
        """
        def text(value: Any) -> str:
            value = json.dumps(value, default=str, ensure_ascii=False) if isinstance(value, (dict, list)) else "" if value is None else str(value)
            return " ".join(value.split()).lower()

        def locate(rows: list[Any], idx: int, field: str, quote: str) -> tuple[int, str] | None:
            order = ([idx] if 0 <= idx < len(rows) else []) + [i for i in range(len(rows)) if i != idx]
            for i in order:
                row = rows[i]
                if field and isinstance(row, dict) and field in row and quote in text(row[field]):
                    return i, field
            for i in order:
                row = rows[i]
                if isinstance(row, dict):
                    name = next((k for k, v in row.items() if quote in text(v)), None)
                    if name is not None:
                        return i, str(name)
                if quote in text(row):
                    return i, ""
            return None

        dropped = 0
        for f in findings or []:
            verified: list[dict[str, Any]] = []
            invented = 0
            hosts, users = finding_hosts(f), finding_users(f)
            for q in f.get("evidence_quotes") or []:
                eid = str(q.get("evidence_id") or "")
                quote, field = text(q.get("quote")), str(q.get("field") or "").strip()
                rows = (evidence_by_id.get(eid) or {}).get("rows") or []
                shown = hide(rows)  # the model quotes what it saw; the row number points to the unchanged row
                place = None
                if not proves_something(str(q.get("quote") or "")):
                    dropped += 1
                    continue
                # First the rows of the finding's own computers: the same text on another one proves nothing about them.
                # The same holds for its users.
                own = [seen if (not hosts or not (at := assurance.hosts_in(r)) or share_host(hosts, set(at))) and compare_users(users, full_users_in(r)) == "same" else {}
                       for r, seen in zip(rows, shown)]
                if quote:
                    place = locate(own, int(q.get("row_index") or 0), field, quote) or locate(shown, int(q.get("row_index") or 0), field, quote)
                if place is None:
                    invented += 1
                    continue
                item = {"evidence_id": eid, "row_index": place[0], "field": place[1], "quote": str(q.get("quote")).strip()[:300]}
                row_here = rows[place[0]] if place[0] < len(rows) else None
                if isinstance(row_here, dict):
                    win = Workflow._evidence_window(evidence_by_id.get(eid))
                    if win:
                        start, end = win
                        times = source_checks._times_in(row_here)
                        if times and all(t < start - timedelta(seconds=60) or t > end + timedelta(seconds=60) for t in times):
                            item["outside_window"] = True
                            item["row_times"] = [t.strftime("%Y-%m-%dT%H:%M:%SZ") for t in times]
                if place[0] < len(rows) and own[place[0]] == {} and rows[place[0]] != {}:
                    row = rows[place[0]]
                    if (at := assurance.hosts_in(row)) and hosts and not share_host(hosts, set(at)):
                        item["other_host"] = ", ".join(at)[:200]
                    else:
                        item["other_user" if compare_users(users, full_users_in(row)) == "other" else "user_not_compared"] = ", ".join(sorted(map(show_user, full_users_in(row))))[:200]
                if item not in verified:
                    verified.append(item)
            f["evidence_quotes"] = verified[:20]
            if invented:
                f["unverified_quotes"] = invented
                dropped += invented
        return dropped

    def _normalise_report(self, raw: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
        raw = _dict(raw)
        return {
            "generated_at": utcnow(),
            "generator": "model",
            "executive_summary": _as_str(raw.get("executive_summary")),
            "technical_summary": _as_str(raw.get("technical_summary")),
            "customer_notice": _as_str(raw.get("customer_notice")),
            "recommendations": [str(x) for x in _as_list(raw.get("recommendations"))][:10],
            "next_steps": [str(x) for x in _as_list(raw.get("next_steps"))][:10],
            "outcome_recommendation": (case.get("data") or {}).get("outcome_recommendation"),
            "severity_recommendation": (case.get("data") or {}).get("severity_recommendation"),
            "confidence": "medium",
        }

    # -------------------------------------------------------------------- run
    def _checkpoint_run(self, rid: str, stage: str, *, state: dict[str, Any] | None = None, elapsed: float | None = None,
                        **fields: Any) -> None:
        """Persist durable progress for a run so a fresh process can resume it."""
        run = self.store.get_run(rid)
        if not run:
            return
        existing = ((run.get("data") or {}).get("checkpoint") or {})
        checkpoint = dict(existing) if isinstance(existing, dict) else {}
        checkpoint.update(fields)
        checkpoint["stage"] = stage
        if state is not None:
            checkpoint["state"] = self._state_snapshot(state)
        if elapsed is not None:
            checkpoint["elapsed"] = max(0.0, float(elapsed))
        self.store.update_run_data(rid, {"checkpoint": checkpoint})

    @staticmethod
    def _state_snapshot(state: dict[str, Any]) -> dict[str, Any]:
        keys = ("counters", "warnings", "steps", "query_errors", "usage", "doubts", "token_totals", "token_calls", "budget")
        return {k: copy.deepcopy(state.get(k)) for k in keys if k in state}

    @staticmethod
    def _state_from_checkpoint(checkpoint: dict[str, Any], budget: dict[str, Any], rid: str) -> dict[str, Any]:
        saved = checkpoint.get("state") if isinstance(checkpoint.get("state"), dict) else {}
        state: dict[str, Any] = {
            "counters": {"queries": 0, "mcp_calls": 0, "intel_lookups": 0, "model_calls": 0, "source_probes": 0, "source_test_queries": 0},
            "warnings": [], "steps": [], "query_errors": [], "usage": {}, "doubts": [],
            "token_totals": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            "token_calls": [], "budget": dict(budget), "started": time.time(), "run_id": rid,
        }
        for key in ("counters", "warnings", "steps", "query_errors", "usage", "doubts", "token_totals", "token_calls"):
            if key in saved:
                state[key] = copy.deepcopy(saved[key])
        if isinstance(saved.get("budget"), dict):
            state["budget"] = {**state["budget"], **saved["budget"]}
        # Time spent down between the last checkpoint and restart does not count against the run limit.
        state["started"] = time.time() - max(0.0, float(checkpoint.get("elapsed") or 0.0))
        return state

    def run_case(self, case_id: str, *, provider_id: int | None = None, connector_id: int | None = None,
                 instruction: str = "", actor: str = "local-analyst", run_id: str | None = None,
                 skill_ids: list[str] | None = None, resume: bool = False) -> dict[str, Any]:
        case = self.store.get_case(case_id)
        if not case:
            raise WorkflowError("Case not found.")
        if case.get("status") == "closed":
            raise WorkflowError("This case is closed. Re-open it before running another AI workflow.")
        if ai_paused(self.store):
            raise WorkflowError(AI_PAUSED)
        kind = case["kind"]
        provider = self._select_provider(provider_id)
        connector = self._select_connector(case, connector_id)
        budget = dict(settings.default_budget)
        existing_run = self.store.get_run(run_id) if (resume and run_id) else None
        if resume and not existing_run:
            raise WorkflowError("Run not found.")
        fresh = existing_run is None
        if existing_run:
            run = existing_run
            rid = run["id"]
            checkpoint = (run.get("data") or {}).get("checkpoint") or {}
            if not isinstance(checkpoint, dict) or not checkpoint.get("stage"):
                raise WorkflowError("This run has no saved checkpoint to resume from.")
            state = self._state_from_checkpoint(checkpoint, budget, rid)
            resume_stage = str(checkpoint.get("stage") or "")
            saved_input = ((run.get("data") or {}).get("run_input") or {})
            if not skill_ids and saved_input.get("skill_ids"):
                skill_ids = saved_input.get("skill_ids")
        else:
            run = self.store.create_run(case_id, provider, run_id=run_id)
            rid = run["id"]
            checkpoint = {}
            resume_stage = "started"
            state = {
                "counters": {"queries": 0, "mcp_calls": 0, "intel_lookups": 0, "model_calls": 0, "source_probes": 0, "source_test_queries": 0},
                "warnings": [], "steps": [], "query_errors": [], "usage": {}, "doubts": [],
                "token_totals": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
                "token_calls": [], "budget": budget, "started": time.time(), "run_id": rid,
            }
        started = state["started"]
        if fresh:
            self._audit(actor, "workflow.run.started", "case", case_id, {"run_id": rid, "provider": provider.get("name"), "provider_kind": provider["kind"], "connector_id": (connector or {}).get("id"), "prompt_version": PROMPT_VERSION})
            self._emit(rid, "run", "run_started", "Run started", "running", data={"provider": provider.get("name"), "provider_kind": provider["kind"]})
            self.store.update_run_data(rid, {"run_input": {
                "provider_id": provider.get("id"), "connector_id": (connector or {}).get("id"),
                "instruction": instruction, "actor": actor, "skill_ids": list(skill_ids) if skill_ids else None,
            }})
            self._checkpoint_run(rid, "started", state=state, elapsed=0)
        else:
            self._emit(rid, "run", "run_resumed", f"Run resumed after restart ({resume_stage})", "running")
            self._audit(actor, "workflow.run.resumed", "case", case_id, {"run_id": rid, "stage": resume_stage})
        data: dict[str, Any] = dict(case.get("data") or {})
        challenge_failed = False
        # Until the run ends, nobody may read the older result as the current one.
        if data.get("last_run_outcome") != "running":
            data["last_run_outcome"] = "running"
            self.store.update_case(case_id, data_patch={"last_run_outcome": "running"})
        base = copy.deepcopy(data)
        question, began = assurance.question_of(data), utcnow()
        phase = case["phase"]
        chosen: dict[str, Any] = {"used": list((data.get("skills") or {}).get("used") or [])}
        if resume_stage == "started":
            try:
                chosen = skills.choose(self.store, data, connector, selected_ids=skill_ids)  # a copy: later changes to a skill do not reach this run
            except skills.SkillError as exc:
                self.store.finish_run(rid, "failed", data={"run_outcome": "error", "warnings": [str(exc)]}, usage={"run_outcome": "error"}, error=str(exc)[:2000])
                raise WorkflowError(str(exc)) from exc
            if skill_ids:
                self._audit(actor, "workflow.skills.selected", "case", case_id, {"run_id": rid, "skill_ids": [s["id"] for s in chosen["used"]]})
        try:
            self._check_cancel(rid)
            allowed_mcp = self._allowed_mcp()
            ti_list = self._enabled_ti()
            # Keep provider metadata in prompt context; never expose API keys.
            prompt_data = dict(data)
            prompt_data["_ti_providers"] = [{"name": p.get("name")} for p in ti_list]
            manual_evidence = [e for e in self.store.list_evidence(case_id, include_rows=False)
                               if e.get("run_id") in (None, "") and e.get("kind") in ("query", "mcp", "intel")][:10]
            analyst_findings = [{k: f.get(k) for k in ("title", "severity", "status", "summary", "evidence_ids", "human_disposition", "triage_reason")}
                                for f in data.get("findings") or [] if isinstance(f, dict) and f.get("source") == "analyst"][:20]
            analyst_context = {
                "manual_plan": data.get("manual_plan"),
                "analyst_findings": analyst_findings,
                "manual_evidence": [{"id": e.get("id"), "kind": e.get("kind"), "title": e.get("title"), "source": e.get("source"),
                                     "row_count": e.get("row_count"), "summary": str(e.get("summary") or "")[:500], "executed_at": e.get("executed_at")}
                                    for e in manual_evidence],
            }
            if analyst_findings or manual_evidence or data.get("manual_plan"):
                prompt_data["_analyst_context"] = analyst_context
            use_case = dict(case)
            use_case["data"] = prompt_data

            # ---------------------------------------------------------- 1. plan
            if resume_stage == "started":
                t0 = time.time()
                self._emit(rid, "plan", "plan_started", "Planning hypotheses and read-only queries", "running")
                user = build_plan_prompt(use_case, kind=kind, connector=connector, allowed_mcp_tools=allowed_mcp, prompt_extra=instruction, skills=chosen["used"])
                self._check_token_budget(state)
                with agent_activity.working("planner", f"{rid}:plan"):
                    raw_plan, plan_usage = self._llm_json(provider, SYSTEM_GUARDRAILS, user, state=state)
                raw_plan_text = plan_usage.pop("_response_text", "")
                self._record_model_usage(case_id, rid, provider, "plan", plan_usage, state)
                self._maybe_record_llm(case_id, rid, provider, "plan", SYSTEM_GUARDRAILS, user, raw_plan_text, plan_usage)
                if not _plan_usable(raw_plan):
                    raise ModelOutputError("The model returned an empty or unusable plan; no queries were run and no report was generated.")
                plan = self._normalise_plan(raw_plan, case, connector)
                plan["generated_by"] = raw_plan.get("_generator") or "model"
                plan_summary = plan.get("summary") or f"Planned {len(plan['queries'])} queries and {len(plan['hypotheses'])} hypotheses."
                state["steps"].append({"name": "plan", "at": utcnow(), "duration_ms": int((time.time() - t0) * 1000), "summary": plan_summary})
                state["usage"]["plan"] = plan_usage
                self._emit(rid, "plan", "plan_completed", plan_summary[:400], "completed")

                # Persist plan before executing tools so partial progress survives failures.
                data.update({
                    "plan": {k: plan[k] for k in ("summary", "assumptions", "data_requirements", "time_range", "scope_plan", "generated_by")},
                    "hypotheses": plan["hypotheses"],
                    "queries": plan["queries"],
                    "intel_requests": plan["intel_requests"],
                    "mcp_planned": plan["mcp_requests"],
                    "response_plan_scope": plan.get("scope_plan") or [],
                    "last_run_id": rid, "skills": skills.without_text(chosen),
                })
                self.store.add_skill_use(rid, chosen["used"])
                # Auto-advance only from the earliest phases into preparation/scoping.
                if kind == "hunt" and phase == "intake":
                    phase = "prepare"
                elif kind == "incident" and phase == "triage":
                    phase = "scope"
                case = self._save(case_id, base, data, phase)
                resume_stage = "collect"
                self._checkpoint_run(rid, "collect", plan=plan, executed_queries=[], phase=phase,
                                     state=state, elapsed=time.time() - started)
                fresh = True  # the plan was just produced in this process; collection starts from empty progress

            # ---------------------------------------------- 2. execute read-only
            if resume_stage == "collect":
                t0 = time.time()
                if not fresh:
                    case = self.store.get_case(case_id) or case
                    data = copy.deepcopy(case.get("data") or {})
                    base = copy.deepcopy(data)
                    plan = checkpoint.get("plan") if isinstance(checkpoint.get("plan"), dict) else {}
                    if not plan:
                        plan = {
                            "summary": (data.get("plan") or {}).get("summary") or "Saved plan",
                            "hypotheses": data.get("hypotheses") or [],
                            "queries": [q for q in data.get("queries") or [] if isinstance(q, dict) and not q.get("manual")],
                            "intel_requests": data.get("intel_requests") or [],
                            "mcp_requests": data.get("mcp_planned") or [],
                            "time_range": data.get("time_range") or "7d",
                            "scope_plan": data.get("response_plan_scope") or [],
                        }
                    phase = checkpoint.get("phase") or case.get("phase") or phase
                    executed_queries = list(checkpoint.get("executed_queries") or [])
                    mcp_results = list(checkpoint.get("mcp_results") or [])
                    mcp_done = int(checkpoint.get("mcp_done") or 0)
                    evidence_list = self.store.list_run_evidence(rid)
                else:
                    executed_queries = []
                    mcp_results = []
                    mcp_done = 0
                    evidence_list = []
                done_keys = {f"query:{q.get('id')}:{q.get('round', 1)}" for q in executed_queries}
                by_id = {e["id"]: e for e in evidence_list}
                for q in plan.get("queries") or []:
                    q_key = f"query:{q.get('id')}:{q.get('round', 1)}"
                    if q_key in done_keys:
                        if q.get("evidence_id") and q["evidence_id"] not in by_id:
                            if ev := self.store.get_evidence(q["evidence_id"]):
                                evidence_list.append(ev)
                                by_id[ev["id"]] = ev
                        continue
                    ev = self._execute_query(case, rid, connector, q, plan.get("time_range") or "7d", budget, state) if connector else None
                    if ev:
                        if ev["id"] not in by_id:
                            evidence_list.append(ev)
                            by_id[ev["id"]] = ev
                    else:
                        q["status"] = "skipped" if not connector else q.get("status", "planned")
                        if not connector:
                            state["warnings"].append(f"No telemetry connector selected; query skipped: {q.get('title')}")
                    executed_queries.append(q)
                    self._checkpoint_run(rid, "collect", plan=plan, executed_queries=executed_queries, phase=phase,
                                         mcp_results=mcp_results, mcp_done=mcp_done, state=state, elapsed=time.time() - started)
                if connector and evidence_list + state["query_errors"]:
                    if open_end := self._follow_up(case, rid, provider, connector, plan, executed_queries, evidence_list, budget, state):
                        state["search_open"] = open_end
                        state["warnings"].append(open_end)
                    self._checkpoint_run(rid, "collect", plan=plan, executed_queries=executed_queries, phase=phase,
                                         mcp_results=mcp_results, mcp_done=mcp_done, state=state, elapsed=time.time() - started)
                for idx, req in enumerate(plan.get("mcp_requests") or []):
                    if idx < mcp_done:
                        continue
                    payload, ev = self._execute_mcp(case, rid, req, budget, state, run_key=f"mcp:{idx}")
                    if payload and ev:
                        if ev["id"] not in by_id:
                            evidence_list.append(ev)
                            by_id[ev["id"]] = ev
                        mcp_results.append(payload)
                    if not payload or payload.get("is_error"):
                        state["doubts"].append(f"A planned tool call gave no result: {_as_str(req.get('tool')) or 'unnamed tool'}.")
                    self._checkpoint_run(rid, "collect", plan=plan, executed_queries=executed_queries, phase=phase,
                                         mcp_results=mcp_results, mcp_done=idx + 1, state=state, elapsed=time.time() - started)

                # Indicators: planned + extracted from evidence rows (bounded).
                indicators: list[dict[str, str]] = list(plan.get("intel_requests") or [])
                seen_i = {str(i.get("value", "")).lower() for i in indicators}
                for ev in evidence_list:
                    if ev["kind"] == "query":
                        for ioc in extract_iocs_from_rows(ev.get("rows") or [], max_items=8):
                            if ioc["value"].lower() not in seen_i:
                                seen_i.add(ioc["value"].lower())
                                indicators.append(ioc)
                # Also case text indicators.
                for ioc in ioc_set_from_case(data):
                    if ioc["value"].lower() not in seen_i:
                        seen_i.add(ioc["value"].lower())
                        indicators.append(ioc)
                intel = self._run_intel(case, rid, indicators, budget, state) if evidence_list or indicators else []
                intel_ev = [self.store.get_evidence(i["evidence_id"]) for i in intel if i.get("evidence_id")]
                for ev in intel_ev:
                    if ev and ev["id"] not in by_id:
                        evidence_list.append(ev)
                        by_id[ev["id"]] = ev

                data["queries"] = executed_queries
                data["mcp_results"] = mcp_results
                data["intel"] = intel
                data["coverage_gaps"] = data.get("coverage_gaps") or []
                data["last_run_id"] = rid
                covered = {q.get("hypothesis_id") for q in executed_queries if q.get("evidence_id")}
                if left := [str(h.get("id")) for h in plan.get("hypotheses") or [] if h.get("id") not in covered]:
                    note = f"No query ran for {'hypothesis' if len(left) == 1 else 'hypotheses'} {', '.join(left[:8])}, so {'that part' if len(left) == 1 else 'those parts'} of the question was not searched."
                    if note not in state["doubts"]:
                        state["doubts"].append(note)
                current_evidence_ids = {e["id"] for e in evidence_list}
                unanalysed_manual = [e for e in self.store.list_evidence(case_id, include_rows=False)
                                     if e.get("id") not in current_evidence_ids and e.get("run_id") in (None, "")
                                     and e.get("kind") in ("query", "mcp", "intel")]
                if unanalysed_manual:
                    names = "; ".join(str(e.get("title") or e.get("id")) for e in unanalysed_manual[:5])
                    note = f"{len(unanalysed_manual)} manual evidence record(s) were not analysed by this run: {names}. Read them yourself or analyse them in a new run."
                    if note not in state["doubts"]:
                        state["doubts"].append(note)
                        state["warnings"].append(note)
                sources = self._check_sources(rid, connector, evidence_list, plan.get("time_range") or "7d", data, state)
                data["source_checks"] = sources
                check = assurance.assess(evidence_list, executed_queries, state["query_errors"], source_checks=sources, search_open=state.get("search_open") or "", extra=state["doubts"])
                check["started_at"] = began
                check["assessed_at"] = utcnow()
                data["assurance"] = check
                # Queries that ran but returned nothing stay on record as evidence of what was
                # searched. They are not data an analysis or a customer notice can rest on.
                has_data = any(assurance.has_data(e) for e in evidence_list) or bool(check["supported_empty"])
                empty_queries = [e for e in evidence_list if e["kind"] == "query"] if not has_data else []
                if empty_queries:
                    gap = {
                        "data_source": (connector or {}).get("name") or "Telemetry",
                        "gap": f"{len(empty_queries)} telemetry quer{'y' if len(empty_queries) == 1 else 'ies'} ran and returned no rows or only a count of 0.",
                        "impact": "No conclusion can be drawn. A quiet network, a wrong field name and a dead sensor all look like this.",
                        "recommendation": "Confirm that this source reported data in the same time range (for example, count all events for one known host), then run again.",
                    }
                    if not any(g == gap for g in data["coverage_gaps"]):
                        data["coverage_gaps"] = list(data["coverage_gaps"]) + [gap]
                # Add a visibility gap if a run produced no evidence at all.
                if not evidence_list:
                    gap = {
                        "data_source": (connector or {}).get("name") or "No telemetry connector configured",
                        "gap": "The workflow completed planning but produced no evidence records.",
                        "impact": "No conclusion can be drawn; this is not a 'no findings' result.",
                        "recommendation": "Configure a read-only connector and/or allowed MCP tools, then run again.",
                    }
                    if not any(g == gap for g in data.get("coverage_gaps") or []):
                        data["coverage_gaps"] = list(data.get("coverage_gaps") or []) + [gap]
                collect_summary = f"Collected {len(evidence_list)} evidence record(s): {state['counters']['queries']} query, {state['counters']['mcp_calls']} MCP, {state['counters']['intel_lookups']} intel lookup(s)."
                if not any(s.get("name") == "collect" for s in state["steps"]):
                    state["steps"].append({"name": "collect", "at": utcnow(), "duration_ms": int((time.time() - t0) * 1000), "summary": collect_summary})
                self._emit(rid, "collect", "stage_completed", collect_summary, "completed", data={"evidence_count": len(evidence_list)})
                case = self._save(case_id, base, data)
                if has_data and ((kind == "hunt" and phase == "prepare") or (kind == "incident" and phase == "scope")):
                    phase = "execute" if kind == "hunt" else "analyze"
                    case = self._save(case_id, base, data, phase)
                resume_stage = "analyse"
                self._checkpoint_run(rid, "analyse", plan=plan, phase=phase, state=state, elapsed=time.time() - started)
            elif resume_stage == "analyse":
                case = self.store.get_case(case_id) or case
                data = copy.deepcopy(case.get("data") or {})
                base = copy.deepcopy(data)
                plan = checkpoint.get("plan") if isinstance(checkpoint.get("plan"), dict) else {}
                phase = checkpoint.get("phase") or case.get("phase") or phase
                executed_queries = list(data.get("queries") or [])
                evidence_list = self.store.list_run_evidence(rid)
                mcp_results = list(data.get("mcp_results") or [])
                intel = list(data.get("intel") or [])
                sources = data.get("source_checks") or {}
                check = data.get("assurance") or assurance.assess(evidence_list, executed_queries, state.get("query_errors") or [], source_checks=sources, search_open=state.get("search_open") or "", extra=state.get("doubts") or [])
                has_data = any(assurance.has_data(e) for e in evidence_list) or bool(check.get("supported_empty"))
                empty_queries = [e for e in evidence_list if e["kind"] == "query"] if not has_data else []
                current_evidence_ids = {e["id"] for e in evidence_list}
                unanalysed_manual = [e for e in self.store.list_evidence(case_id, include_rows=False)
                                     if e.get("id") not in current_evidence_ids and e.get("run_id") in (None, "")
                                     and e.get("kind") in ("query", "mcp", "intel")]

            if resume_stage == "analyse":
                # No evidence: never analyse thin air or draft a customer notice.
                self._check_cancel(rid)
                if not has_data:
                    skipped = ("The telemetry queries returned no rows or only a count of 0" if empty_queries else "No evidence was collected") + "; analysis and report generation were skipped. This is not a 'no findings' result."
                    state["warnings"].append(skipped)
                    collected_ids = sorted(e["id"] for e in evidence_list)
                    data["last_run_outcome"] = "no_data"
                    self._save(case_id, base, data)
                    total_usage = {
                        "run_outcome": "no_data",
                        "model_calls": state["counters"]["model_calls"], "queries": state["counters"]["queries"],
                        "mcp_calls": state["counters"]["mcp_calls"], "intel_lookups": state["counters"]["intel_lookups"],
                        "source_probes": state["counters"].get("source_probes", 0), "source_test_queries": state["counters"].get("source_test_queries", 0),
                        "duration_ms": int((time.time() - started) * 1000), "steps": state["usage"],
                        "tokens": state["token_totals"], "token_calls": state.get("token_calls") or [],
                    }
                    run_data = {
                        "run_outcome": "no_data", "steps": state["steps"], "warnings": state["warnings"],
                        "query_errors": state["query_errors"], "prompt_version": PROMPT_VERSION,
                        "provider_kind": provider["kind"], "connector_id": (connector or {}).get("id"),
                        "removed_citations": [], "evidence_ids": collected_ids, "detection_ids": [], "assurance": check,
                    }
                    self.store.finish_run(rid, "completed", data=run_data, usage=total_usage)
                    self._emit(rid, "run", "run_completed", "Run finished with no data (analysis and report skipped)", "completed", data={"run_outcome": "no_data"})
                    self._audit(actor, "workflow.run.completed", "case", case_id, {"run_id": rid, "run_outcome": "no_data", "evidence": len(collected_ids)})
                    return {
                        "run_id": rid, "case": self.store.get_case(case_id), "evidence": evidence_list, "intel": intel,
                        "detections": [], "warnings": state["warnings"], "usage": total_usage,
                        "removed_citations": [], "run_outcome": "no_data",
                    }

                # ------------------------------------------------------- 3. analyse
                self._check_cancel(rid)
                t0 = time.time()
                self._emit(rid, "analyse", "analyse_started", "Analysing evidence and validating citations", "running")
                evidence_ids = {e["id"] for e in evidence_list}
                removed_citations: list[str] = []
                ev_context = self._evidence_context(evidence_list, sources)
                asked = {"hypotheses": plan["hypotheses"], "plan": data["plan"], "queries": executed_queries}
                prompt_stats: dict[str, Any] = {}
                analysis_case = dict(case)
                analysis_case["data"] = {**(case.get("data") or {}), **({"_analyst_context": analyst_context} if data.get("_analyst_context") or analyst_context.get("manual_plan") or analyst_context.get("analyst_findings") or analyst_context.get("manual_evidence") else {})}
                if analyst_context.get("manual_plan") or analyst_context.get("analyst_findings") or analyst_context.get("manual_evidence"):
                    analysis_case["data"]["_analyst_context"] = analyst_context
                user_p = build_analysis_prompt(analysis_case, kind=kind, plan=asked, evidence=ev_context, intel=intel, mcp_results=mcp_results, connector=connector, prompt_extra=instruction,
                                               max_chars=settings.max_model_evidence_chars, stats=prompt_stats)
                if prompt_stats.get("rows_omitted"):
                    capped = int(prompt_stats.get("rows_capped") or 0)
                    fit_omitted = max(0, int(prompt_stats["rows_omitted"]) - capped)
                    if capped:
                        state["warnings"].append(f"{capped} evidence row(s) did not fit into the model prompt because one record holds more than {settings.max_evidence_rows_sent} rows; they were not reviewed by the model and remain stored in the case.")
                    if fit_omitted:
                        state["warnings"].append(f"{fit_omitted} evidence row(s) did not fit into the model prompt and were not reviewed by the model. They remain stored in the case.")
                    check = assurance.assess(evidence_list, executed_queries, state["query_errors"], rows_unseen=prompt_stats["rows_omitted"], source_checks=sources, search_open=state.get("search_open") or "", extra=state["doubts"])
                    check["assessed_at"] = utcnow()
                self._check_token_budget(state)
                with agent_activity.working("analyst", f"{rid}:analyse"):
                    raw_analysis, analysis_usage = self._llm_json(provider, SYSTEM_GUARDRAILS, user_p, state=state)
                raw_analysis_text = analysis_usage.pop("_response_text", "")
                self._record_model_usage(case_id, rid, provider, "analyse", analysis_usage, state)
                self._maybe_record_llm(case_id, rid, provider, "analyse", SYSTEM_GUARDRAILS, user_p, raw_analysis_text, analysis_usage)
                if not _analysis_usable(raw_analysis):
                    raise ModelOutputError("The model returned an empty or unusable analysis; findings and report were not stored.")
                analysis, removed_citations = self._normalise_analysis(raw_analysis, case, evidence_ids)
                analysis["_generator"] = "model"
                for f in analysis["findings"]:
                    if n := f.pop("names_left_out", 0):
                        state["warnings"].append(f"'{f['title']}' names {n} more computers, users or indicators than Volk keeps for one finding ({MAX_NAMES}). They are not in the case.")
                if removed_citations:
                    state["warnings"].append(f"Removed {len(removed_citations)} evidence or ATT&CK reference(s) that did not exist: {', '.join(removed_citations[:8])}")
                evidence_by_id = {e["id"]: e for e in evidence_list}
                dropped_quotes = self._verify_evidence_quotes(analysis["findings"], evidence_by_id)
                if dropped_quotes:
                    state["warnings"].append(f"Dropped {dropped_quotes} evidence quote(s) that did not match the stored rows.")
                outside_quotes = sum(1 for f in analysis["findings"] for q in f.get("evidence_quotes") or [] if q.get("outside_window"))
                if outside_quotes:
                    state["warnings"].append(f"{outside_quotes} evidence quote(s) come from rows outside the searched time window and cannot confirm a finding.")
                timeline_issues = self._verify_timeline(analysis["timeline"], evidence_by_id)
                if timeline_issues:
                    state["warnings"].append(f"{timeline_issues} timeline event(s) do not match their cited evidence; review them before relying on the timeline.")
                earlier = self.store.list_case_findings(case_id)
                check["question"], check["started_at"] = question, began
                check["reasons"] += assurance.question_changed(check, (self.store.get_case(case_id) or case)["data"])
                challenge: dict[str, Any] = {}
                prior_challenge = data.get("challenge") if isinstance(data.get("challenge"), dict) else {}
                prior_objections = [o for o in (prior_challenge.get("objections") or []) if isinstance(o, dict) and str(o.get("text") or "").strip()]
                prior_earlier = [o for o in (prior_challenge.get("earlier_objections") or []) if isinstance(o, dict) and str(o.get("text") or "").strip()]
                challenge = self._challenge(case, rid, provider, executed_queries, evidence_list, sources, state,
                                            direction=str(analysis.get("outcome_recommendation") or ""))
                check["reasons"] += [x for x in challenge["reasons"] if x not in check["reasons"]]
                state["warnings"].extend(assurance.reopen_challenged(analysis["findings"], challenge["objections"]))
                current_texts = {str(o.get("text") or "").strip().lower() for o in challenge.get("objections") or []}
                carried = []
                for old_obj in [*prior_earlier, *prior_objections]:
                    text_old = str(old_obj.get("text") or "").strip()
                    if text_old and text_old.lower() not in current_texts and all(text_old.lower() != str(x.get("text") or "").strip().lower() for x in carried):
                        carried.append(old_obj)
                if carried:
                    challenge["earlier_objections"] = carried
                    for old_obj in carried:
                        reason = f"An earlier independent check still objects: {str(old_obj.get('text') or '').strip()}"
                        if reason not in check["reasons"]:
                            check["reasons"].append(reason)
                        if reason not in state["warnings"]:
                            state["warnings"].append(reason)
                    history = list(data.get("earlier_challenges") or [])
                    if prior_challenge and prior_challenge not in history:
                        history.append(prior_challenge)
                    data["earlier_challenges"] = history[-5:]
                if challenge.get("status") == "failed":
                    challenge_failed = True
                    why = " ".join(challenge.get("reasons") or []) or "The independent check did not finish."
                    if why not in state["warnings"]:
                        state["warnings"].append(why)
                data["challenge"] = challenge
                corrections = assurance.enforce_on_analysis(analysis, evidence_list, check, carried=earlier)
                check["can_conclude_clear"] = check["can_conclude_clear"] and not check["reasons"]
                corrections += self._keep_open([f for f in earlier if f["source"] != "analyst"], analysis["findings"], rid)
                state["warnings"].extend(corrections)
                data["assurance"] = check
                analyse_summary = f"Produced {len(analysis['findings'])} finding(s), {len(analysis['timeline'])} timeline event(s), {len(analysis['coverage_gaps'])} gap(s) and {len(analysis['detection_proposals'])} detection proposal(s)."
                state["steps"].append({"name": "analyse", "at": utcnow(), "duration_ms": int((time.time() - t0) * 1000), "summary": analyse_summary})
                state["usage"]["analyse"] = analysis_usage
                self._emit(rid, "analyse", "analyse_completed", analyse_summary, "completed")

                # Persist findings first so stable FND IDs exist for detection source links and triage is preserved.
                finding_rows = self.store.replace_case_findings(case_id, rid, analysis["findings"], source="model")
                by_local = {str(r.get("local_id") or ""): r for r in finding_rows}
                for f in analysis["findings"]:
                    fr = by_local.get(str(f.get("id") or ""))
                    if not fr:
                        continue
                    f["finding_id"] = fr["id"]
                    for triage_key in ("human_disposition", "triage_reason", "triaged_by", "triaged_at", "previous_triage", "handed_to", "decided_in"):
                        if fr.get(triage_key):
                            f[triage_key] = fr[triage_key]
                current_ids = {r["id"] for r in finding_rows}
                by_stable = {r["id"]: r for r in self.store.list_case_findings(case_id)}
                rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
                dropped = [old["title"] for old in earlier if old["id"] not in by_stable]
                if dropped:
                    state["warnings"].append(f"{len(dropped)} earlier low-risk or ruled-out finding(s) not reported again were removed: {'; '.join(dropped[:5])}")
                for old in earlier:
                    row = by_stable.get(old["id"])
                    if not row or old["source"] == "analyst":  # _save keeps those
                        continue
                    if old["id"] in current_ids:
                        if rank.get(row["severity"], 2) < rank.get(old["severity"], 2) and rank.get(old["severity"], 2) >= 3:
                            state["warnings"].append(f"'{row['title']}' went from {old['severity']} to {row['severity']} in this run. Check that the evidence supports this.")
                        if old.get("human_disposition") and not row.get("human_disposition"):
                            state["warnings"].append(f"'{row['title']}' changed since it was triaged as {old['human_disposition'].replace('_', ' ')}. The earlier decision is kept for reference; please triage it again.")
                        continue
                    if not old.get("human_disposition") and not str(old.get("local_id") or "").startswith("K-"):
                        state["warnings"].append(f"'{row['title']}' ({row['severity']}) was not reproduced in run {rid}. It stays open until a person triages it.")
                    analysis["findings"].append({
                        **{k: row.get(k) for k in ("title", "severity", "confidence", "summary", "technique_ids", "evidence_ids", "counter_evidence_ids",
                                                  "confidence_rationale", "alternative_explanations", "evidence_quotes", "entities", "iocs",
                                                  "human_disposition", "triage_reason", "triaged_by", "triaged_at", "previous_triage", "not_reproduced_in", "handed_to", "decided_in")},
                        "id": row["local_id"], "finding_id": row["id"], "status": row["ai_status"], "carried_over": True,
                    })

                # Save detection rows with a source finding link. Re-runs reuse an identical
                # existing proposal so review status/history is not reset or duplicated.
                existing_dets = self.store.list_detections(case_id=case_id)
                det_by_sig = {(x.get("type"), x.get("title"), x.get("rule_text")): x for x in existing_dets}
                detection_ids: list[str] = []
                for d in analysis["detection_proposals"]:
                    source_ids = self._infer_detection_sources(d, analysis["findings"])
                    unresolved = any(not self._infer_detection_sources({"source_finding_ids": [ref]}, analysis["findings"])
                                     for ref in d.get("source_finding_ids") or [])
                    d["source_finding_ids"] = source_ids
                    sig = (d.get("type"), d.get("title"), d.get("rule_text"))
                    if sig in det_by_sig:
                        ex = det_by_sig[sig]
                        detection_ids.append(ex["id"])
                        val = dict(ex.get("validation") or {})
                        if source_ids:
                            val.update(source_finding_ids=source_ids, sources_explicit=True, unresolved_sources=unresolved)
                            self.store.update_detection(ex["id"], {"validation": val})
                        continue
                    validation = {
                        "generated_by": analysis.get("_generator") or "model",
                        "needs_field_validation": True, "tested_against_tenant": False,
                        "source_finding_ids": source_ids, "sources_explicit": True, "unresolved_sources": unresolved,
                    }
                    row = self.store.add_detection({"case_id": case_id, **d, "validation": validation})
                    det_by_sig[sig] = row
                    detection_ids.append(row["id"])
                data = dict((self.store.get_case(case_id) or case).get("data") or data)
                base = copy.deepcopy(data)
                data["hidden"] = hiding_summary(data, evidence_list)
                prior_gaps = list(data.get("coverage_gaps") or [])
                merged_gaps = list(analysis["coverage_gaps"] or [])
                if prior_gaps:
                    # Keep harness-generated gaps (e.g. no telemetry connector) even if the model returned none.
                    seen_g = {json.dumps(g, sort_keys=True, default=str) for g in merged_gaps}
                    for g in prior_gaps:
                        key = json.dumps(g, sort_keys=True, default=str)
                        if key not in seen_g:
                            merged_gaps.append(g)
                data.update({
                    "findings": analysis["findings"], "entities": analysis["entities"], "timeline": analysis["timeline"],
                    "coverage_gaps": merged_gaps, "new_hypotheses": analysis["new_hypotheses"],
                    "outcome_recommendation": analysis["outcome_recommendation"], "severity_recommendation": analysis["severity_recommendation"],
                    "root_cause": analysis["root_cause"], "impact": analysis["impact"], "response_plan": analysis["response_plan"],
                    "detection_ids": sorted(set((data.get("detection_ids") or []) + detection_ids)),
                    "intel": intel, "mcp_results": mcp_results, "last_run_id": rid, "assurance": check, "challenge": challenge,
                })
                # Keep only real evidence IDs in hypotheses references; attach matched evidence lightly.
                for h in data.get("hypotheses") or []:
                    if not h.get("evidence_ids"):
                        h["evidence_ids"] = [e["id"] for e in evidence_list if e.get("kind") in ("query", "mcp")][:6]
                data["coverage_gaps"] = [g for g in data.get("coverage_gaps") or [] if any(str(g.get(k) or "").strip() for k in ("data_source", "gap", "impact", "recommendation"))]
                # Derive ATT&CK/data-source coverage rows while preserving analyst overrides (e.g. waived).
                data["coverage_rows"] = derive_coverage_rows(
                    analysis["findings"], data.get("coverage_gaps") or [], existing=data.get("coverage_rows"),
                    evidence=evidence_list, hypotheses=data.get("hypotheses") or [], checks=sources, question=question,
                )
                # Persist analysis before report generation so partial work survives a report-stage failure or cancel.
                case = self._save(case_id, base, data)
                if not case["outcome"] and (gone := case["data"].get("outcome_withdrawn")) and gone != data.get("outcome_withdrawn"):
                    state["warnings"].append(f"The recorded benign outcome was withdrawn. {gone['reason']} Decide again.")
                resume_stage = "report"
                self._checkpoint_run(rid, "report", plan=plan, phase=phase, state=state, elapsed=time.time() - started,
                                     removed_citations=removed_citations, corrections=bool(corrections),
                                     challenge_failed=challenge_failed, rows_omitted=bool(prompt_stats.get("rows_omitted")),
                                     unanalysed_manual=bool(unanalysed_manual), detection_ids=detection_ids)
            elif resume_stage == "report":
                case = self.store.get_case(case_id) or case
                data = copy.deepcopy(case.get("data") or {})
                base = copy.deepcopy(data)
                plan = checkpoint.get("plan") if isinstance(checkpoint.get("plan"), dict) else {}
                phase = checkpoint.get("phase") or case.get("phase") or phase
                evidence_list = self.store.list_run_evidence(rid)
                evidence_ids = {e["id"] for e in evidence_list}
                mcp_results = list(data.get("mcp_results") or [])
                intel = list(data.get("intel") or [])
                sources = data.get("source_checks") or {}
                check = data.get("assurance") or {}
                removed_citations = list(checkpoint.get("removed_citations") or [])
                corrections = bool(checkpoint.get("corrections"))
                challenge_failed = bool(checkpoint.get("challenge_failed"))
                prompt_stats = {"rows_omitted": 1} if checkpoint.get("rows_omitted") else {}
                unanalysed_manual = bool(checkpoint.get("unanalysed_manual"))
                detection_ids = list(checkpoint.get("detection_ids") or [])

            # -------------------------------------------------------- 4. report
            self._check_cancel(rid)
            t0 = time.time()
            self._emit(rid, "report", "report_started", "Drafting the structured report", "running")
            report_case = dict(case)
            report_case["data"] = data
            report: dict[str, Any] | None = None
            report_usable = True
            report_input = {
                "hypotheses": data.get("hypotheses"), "findings": data.get("findings"), "timeline": data.get("timeline"),
                "coverage_gaps": data.get("coverage_gaps"), "outcome_recommendation": data.get("outcome_recommendation"),
                "severity_recommendation": data.get("severity_recommendation"), "root_cause": data.get("root_cause"),
                "impact": data.get("impact"), "response_plan": data.get("response_plan"), "intel": data.get("intel"),
                "new_hypotheses": data.get("new_hypotheses"), "evidence_ids": sorted(evidence_ids),
            }
            user_p = build_report_prompt(report_case, kind=kind, analysis=report_input)
            self._check_token_budget(state)
            with agent_activity.working("report_writer", f"{rid}:report"):
                raw_report, report_usage = self._llm_json(provider, SYSTEM_GUARDRAILS, user_p, state=state)
            raw_report_text = report_usage.pop("_response_text", "")
            self._record_model_usage(case_id, rid, provider, "report", report_usage, state)
            self._maybe_record_llm(case_id, rid, provider, "report", SYSTEM_GUARDRAILS, user_p, raw_report_text, report_usage)
            if not _report_usable(raw_report):
                report_usable = False
                state["warnings"].append("The model returned an empty or unusable report; no new report or customer notice was stored.")
                self._emit(rid, "report", "report_completed", "Report stage returned no usable content", "failed", error="Empty or unusable report from model")
            else:
                report = self._normalise_report(raw_report, report_case)
                # Keep deniable claims out of the executive summary: strip evidence IDs and query language markers.
                report["technical_summary"] = report.get("technical_summary") or ""
                self._emit(rid, "report", "report_completed", "Report drafted", "completed")
            if report is not None:
                if changed := [r for r in assurance.question_changed(check, (self.store.get_case(case_id) or case)["data"]) if r not in check["reasons"]]:
                    check["reasons"] += changed
                    check["can_conclude_clear"] = False
                    if data.get("outcome_recommendation") in assurance.CLEAR_OUTCOMES:
                        data["outcome_recommendation"] = "inconclusive"
                    state["warnings"] += changed
                state["warnings"].extend(assurance.enforce_on_report(report, check, data.get("outcome_recommendation") or ""))
            state["usage"]["report"] = report_usage
            self._check_cancel(rid)
            if report_usable and report is not None:
                data["report"] = report
                state["steps"].append({"name": "report", "at": utcnow(), "duration_ms": int((time.time() - t0) * 1000), "summary": "Generated structured report, customer notice, recommendations and next steps."})
            else:
                state["steps"].append({"name": "report", "at": utcnow(), "duration_ms": int((time.time() - t0) * 1000), "summary": "Report generation returned no usable content; no report was stored."})

            data["last_run_id"] = rid
            if report_usable and report is not None:
                data["outcome_recommendation"] = data.get("outcome_recommendation") or report.get("outcome_recommendation")
                data["severity_recommendation"] = data.get("severity_recommendation") or report.get("severity_recommendation")
            # Run outcome is separate from run status.
            if not report_usable:
                run_outcome = "invalid_model_output"
            elif (state.get("query_errors") or removed_citations or corrections or check["search_incomplete"]
                  or challenge_failed or prompt_stats.get("rows_omitted") or unanalysed_manual):
                run_outcome = "partial"
            else:
                run_outcome = "complete"
            data["last_run_outcome"] = run_outcome
            # Ensure final data is complete.
            self._save(case_id, base, data, phase)
            total_usage = {
                "run_outcome": run_outcome,
                "model_calls": state["counters"]["model_calls"], "queries": state["counters"]["queries"],
                "mcp_calls": state["counters"]["mcp_calls"], "intel_lookups": state["counters"]["intel_lookups"],
                "source_probes": state["counters"].get("source_probes", 0), "source_test_queries": state["counters"].get("source_test_queries", 0),
                "duration_ms": int((time.time() - started) * 1000), "steps": state["usage"],
                "tokens": state["token_totals"], "token_calls": state.get("token_calls") or [],
            }
            run_data = {
                "run_outcome": run_outcome,
                "steps": state["steps"], "warnings": state["warnings"], "query_errors": state["query_errors"],
                "prompt_version": PROMPT_VERSION, "provider_kind": provider["kind"],
                "connector_id": (connector or {}).get("id"), "removed_citations": removed_citations,
                "evidence_ids": sorted(evidence_ids), "detection_ids": detection_ids, "assurance": check, "skills": data.get("skills"), "hidden": data.get("hidden"),
            }
            self.store.finish_run(rid, "completed", data=run_data, usage=total_usage)
            self._emit(rid, "run", "run_completed", f"Run finished: {run_outcome}", "completed" if run_outcome in ("complete", "partial") else "failed", data={"run_outcome": run_outcome, "evidence_count": len(evidence_ids)})
            self._audit(actor, "workflow.run.completed", "case", case_id, {"run_id": rid, "run_outcome": run_outcome, "evidence": len(evidence_ids), "findings": len(data.get("findings") or []), "detections": len(detection_ids)})
            return {
                "run_id": rid, "case": self.store.get_case(case_id), "evidence": evidence_list, "intel": intel,
                "detections": [self.store.get_detection(i) for i in detection_ids], "warnings": state["warnings"],
                "usage": total_usage, "removed_citations": removed_citations, "run_outcome": run_outcome,
            }
        except Exception as exc:  # noqa: BLE001
            # After a cancel request the reason for the end is the request, whatever the model's connection did last.
            if isinstance(exc, RunCancelled) or self.store.is_run_cancel_requested(rid):
                message = "Run cancelled by user."
                state["warnings"].append(message)
                usage = {
                    "run_outcome": "cancelled", "duration_ms": int((time.time() - started) * 1000),
                    "model_calls": state["counters"]["model_calls"], "tokens": state.get("token_totals") or {},
                    "token_calls": state.get("token_calls") or [],
                }
                run_data = {
                    "run_outcome": "cancelled", "steps": state["steps"], "warnings": state["warnings"],
                    "query_errors": state.get("query_errors") or [], "prompt_version": PROMPT_VERSION,
                    "provider_kind": provider["kind"],
                }
                try:
                    self.store.finish_run(rid, "cancelled", data=run_data, usage=usage, error=message[:2000])
                    self._emit(rid, "run", "run_cancelled", "Run cancelled by user", "cancelled", error=message)
                    current = self.store.get_case(case_id)
                    if current:
                        self.store.update_case(case_id, data_patch={"last_run_outcome": "cancelled"})
                    self._audit(actor, "workflow.run.cancelled", "case", case_id, {"run_id": rid})
                except Exception:  # noqa: BLE001
                    pass
                raise WorkflowError(message) from None
            message = str(exc) or exc.__class__.__name__
            if isinstance(exc, BudgetExceeded):
                run_outcome = "budget_reached"
            elif isinstance(exc, ModelOutputError):
                run_outcome = "invalid_model_output"
            else:
                run_outcome = "error"
            error_code = str(getattr(exc, "code", "") or "")
            error_stage = str(getattr(exc, "stage", "") or "")
            http_status = getattr(exc, "status", None)
            http_status = http_status if isinstance(http_status, int) else None
            exit_code = getattr(exc, "exit_code", None)
            exit_code = exit_code if isinstance(exit_code, int) else None
            run_data = {
                "run_outcome": run_outcome, "steps": state["steps"], "warnings": state["warnings"] + [message],
                "query_errors": state.get("query_errors") or [],
                "prompt_version": PROMPT_VERSION, "provider_kind": provider["kind"],
                "provider_id": provider.get("id"), "error_code": error_code, "error_stage": error_stage,
                "http_status": http_status, "exit_code": exit_code,
            }
            try:
                self.store.finish_run(rid, "failed", data=run_data, usage={
                    "run_outcome": run_outcome,
                    "duration_ms": int((time.time() - started) * 1000), "model_calls": state["counters"]["model_calls"],
                    "tokens": state.get("token_totals") or {}, "token_calls": state.get("token_calls") or [],
                }, error=message[:2000])
                self._emit(rid, "run", "run_failed", f"Run failed: {message[:200]}", "failed", error=message,
                           data={"error_code": error_code, "error_stage": error_stage, "provider_id": provider.get("id"),
                                 "run_outcome": run_outcome, "http_status": http_status, "exit_code": exit_code})
                current = self.store.get_case(case_id)
                if current:
                    current = self.store.update_case(case_id, data_patch={"last_run_outcome": run_outcome})
                self._audit(actor, "workflow.run.failed", "case", case_id, {"run_id": rid, "run_outcome": run_outcome, "error": message[:500],
                                                                             "error_code": error_code, "error_stage": error_stage, "provider_id": provider.get("id"),
                                                                             "outcome": "failed", "http_status": http_status, "exit_code": exit_code})
                try:
                    from .notify import dispatch_event
                    dispatch_event(self.store, "run.failed", case=current, extra={"run_id": rid, "run_outcome": run_outcome, "error": message, "actor": actor})
                except Exception:  # noqa: BLE001
                    pass
            except Exception:  # noqa: BLE001
                pass
            if isinstance(exc, WorkflowError):
                raise
            if isinstance(exc, ProviderError):
                raise WorkflowError(f"AI provider error: {message}") from exc
            raise WorkflowError(f"Workflow failed: {message}") from exc

    @staticmethod
    def _phase_index(kind: str, phase: str) -> int:
        ids = phase_ids(kind)
        return ids.index(phase) if phase in ids else -1
