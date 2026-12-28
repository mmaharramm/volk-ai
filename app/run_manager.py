"""Background run manager for live/replayable workflow runs.

Runs execute in daemon worker threads so the HTTP event loop is never blocked.
Progress is persisted as numbered events in SQLite; the UI polls
``GET /api/runs/{id}/events?after=<seq>``. Cooperative cancellation/pause are
stored in SQLite and checked by the workflow between queries and stages.

Only one run may be active per case, and the total number of concurrent active
runs is capped by the ``max_concurrent_runs`` setting. The same reservation is
used by the legacy synchronous ``/run`` endpoint so the two paths cannot race.
"""
from __future__ import annotations

import threading
from typing import Any

from .config import settings
from .db import Store
from .security import new_id, utcnow
from .workflow import Workflow


class RunConflict(RuntimeError):
    """A run is already active for this case."""

    def __init__(self, run_id: str, message: str = "A run is already in progress for this case.") -> None:
        super().__init__(message)
        self.run_id = run_id


class RunLimitReached(RuntimeError):
    """The workspace concurrent-run cap has been reached."""

    def __init__(self, active: list[dict[str, Any]], message: str = "Concurrent run limit reached. Wait for an active run to finish or cancel it.") -> None:
        super().__init__(message)
        self.active = active


class RunManager:
    def __init__(self, store: Store, workflow: Workflow) -> None:
        self.store = store
        self.wf = workflow
        self._active: dict[str, dict[str, Any]] = {}
        self._by_case: dict[str, str] = {}
        self._lock = threading.Lock()

    def _concurrency_cap(self) -> int:
        try:
            raw = self.store.get_setting("max_concurrent_runs", settings.max_concurrent_runs)
            return max(1, min(int(raw if raw is not None else settings.max_concurrent_runs), 32))
        except (TypeError, ValueError):
            return max(1, min(int(settings.max_concurrent_runs or 3), 32))

    def _reserve_locked(self, case_id: str, rid: str, mode: str, actor: str) -> None:
        existing = self._by_case.get(case_id)
        if existing:
            raise RunConflict(existing)
        if len(self._active) >= self._concurrency_cap():
            raise RunLimitReached([
                {"run_id": k, "case_id": v.get("case_id"), "mode": v.get("mode")}
                for k, v in self._active.items()
            ])
        self._active[rid] = {"case_id": case_id, "started_at": utcnow(), "mode": mode, "actor": actor}
        self._by_case[case_id] = rid

    def start(self, case_id: str, *, provider_id: int | None = None, connector_id: int | None = None,
              instruction: str = "", actor: str = "local-analyst", skill_ids: list[str] | None = None) -> str:
        rid = new_id("RUN", 8)
        with self._lock:
            self._reserve_locked(case_id, rid, "background", actor)
        try:
            thread = threading.Thread(
                target=self._worker,
                kwargs={
                    "rid": rid, "case_id": case_id, "provider_id": provider_id, "connector_id": connector_id,
                    "instruction": instruction, "actor": actor, "skill_ids": skill_ids,
                },
                name=f"volk-run-{rid}", daemon=True,
            )
            thread.start()
        except Exception:
            self.release(rid)
            raise
        return rid

    def reserve_sync(self, case_id: str, *, actor: str = "local-analyst") -> str:
        """Reserve a case for a synchronous (legacy /run) workflow execution."""
        rid = new_id("RUN", 8)
        with self._lock:
            self._reserve_locked(case_id, rid, "sync", actor)
        return rid

    def resume_all(self, run_ids: list[str] | None = None) -> list[str]:
        """Start recovery workers for durable checkpoints left running by a previous process."""
        started = []
        for rid in run_ids if run_ids is not None else self.store.resumable_running_runs():
            run = self.store.get_run(rid)
            if not run or run.get("status") != "running":
                continue
            inp = (run.get("data") or {}).get("run_input") or {}
            case_id = run["case_id"]
            with self._lock:
                if case_id in self._by_case or len(self._active) >= self._concurrency_cap():
                    continue
                self._reserve_locked(case_id, rid, "resume", inp.get("actor") or "local-analyst")
            try:
                thread = threading.Thread(
                    target=self._resume_worker, args=(rid, case_id, inp),
                    name=f"volk-resume-{rid}", daemon=True,
                )
                thread.start()
                started.append(rid)
            except Exception:
                self.release(rid)
                raise
        return started

    def _resume_worker(self, rid: str, case_id: str, inp: dict[str, Any]) -> None:
        try:
            self.wf.run_case(
                case_id,
                provider_id=inp.get("provider_id"), connector_id=inp.get("connector_id"),
                instruction=str(inp.get("instruction") or ""), actor=str(inp.get("actor") or "local-analyst"),
                run_id=rid, skill_ids=inp.get("skill_ids") or None, resume=True,
            )
        except Exception as exc:  # noqa: BLE001 - a recovery failure must be recorded, not lost
            try:
                run = self.store.get_run(rid)
                if run and run.get("status") == "running":
                    msg = str(exc) or exc.__class__.__name__
                    warnings = [*((run.get("data") or {}).get("warnings") or []), msg]
                    self.store.finish_run(rid, "failed", data={**(run.get("data") or {}), "run_outcome": "error", "warnings": warnings},
                                          usage={"run_outcome": "error"}, error=msg[:2000])
                    self.store.add_run_event(rid, stage="run", type="run_failed", title=f"Recovered run failed: {msg[:200]}", status="failed", error=msg)
                    self.store.audit(inp.get("actor") or "local-analyst", "workflow.run.failed", "case", case_id, {"run_id": rid, "run_outcome": "error", "error": msg[:500]})
            except Exception:  # noqa: BLE001
                pass
        finally:
            self.release(rid)

    def release(self, run_id: str) -> None:
        with self._lock:
            entry = self._active.pop(run_id, None)
            if entry and self._by_case.get(entry["case_id"]) == run_id:
                self._by_case.pop(entry["case_id"], None)

    def _worker(self, rid: str, case_id: str, provider_id: int | None, connector_id: int | None,
                instruction: str, actor: str, skill_ids: list[str] | None = None) -> None:
        try:
            self.wf.run_case(
                case_id, provider_id=provider_id, connector_id=connector_id,
                instruction=instruction, actor=actor, run_id=rid, skill_ids=skill_ids,
            )
        except Exception as exc:  # noqa: BLE001 - record failures even before a run row exists
            try:
                if self.store.get_run(rid) is None:
                    msg = str(exc) or exc.__class__.__name__
                    self.store.create_run(case_id, None, run_id=rid)
                    run_data = {"run_outcome": "error", "warnings": [msg]}
                    self.store.finish_run(rid, "failed", data=run_data, usage={"run_outcome": "error"}, error=msg[:2000])
                    self.store.add_run_event(
                        rid, stage="run", type="run_failed", title=f"Run failed: {msg[:200]}",
                        status="failed", error=msg,
                    )
                    self.store.audit(actor, "workflow.run.failed", "case", case_id, {"run_id": rid, "error": msg[:500]})
            except Exception:  # noqa: BLE001
                pass
        finally:
            self.release(rid)

    def active_for_case(self, case_id: str) -> str | None:
        with self._lock:
            return self._by_case.get(case_id)

    def is_active(self, run_id: str) -> bool:
        with self._lock:
            return run_id in self._active

    def active_count(self) -> int:
        with self._lock:
            return len(self._active)

    def active_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"run_id": k, **v} for k, v in self._active.items()]
