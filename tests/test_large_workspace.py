"""Faults found by testing with 1,500 cases, slow models and a fresh install."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import services
from app.main import create_app
from app.workflow import Workflow, WorkflowError


def _client(store):
    client = TestClient(create_app(store))
    client.get("/")
    client.headers.update({"X-CSRF-Token": client.cookies.get("volk_csrf")})
    return client


@pytest.fixture
def busy(store):
    """One forgotten case, then 1,100 closed ones that were changed later."""
    old = store.create_case("hunt", "Forgotten", {}, phase="reporting")
    with store.connect() as conn:
        conn.execute("UPDATE cases SET updated_at='2026-01-01T00:00:00Z' WHERE id=?", (old["id"],))
        conn.executemany("INSERT INTO cases(id, kind, title, status, phase, data_json, created_at, updated_at) VALUES (?,'hunt','New','closed','reporting','{}','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')",
                         [(f"HUNT-N{i}",) for i in range(1100)])
        conn.executemany("INSERT INTO runs(id, case_id, status, started_at, data_json) VALUES (?,?,'completed','2026-12-01T00:00:00Z','{\"run_outcome\": \"complete\"}')",
                         [(f"RUN-N{i}", f"HUNT-N{i}") for i in range(300)])
        conn.execute("INSERT INTO runs(id, case_id, status, started_at, data_json) VALUES ('RUN-OLD',?,'failed','2026-01-01T00:00:00Z','{}')", (old["id"],))
        conn.execute("INSERT INTO findings(id, case_id, title, severity, created_at, updated_at) VALUES ('F-OLD',?,'Web shell','critical','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')", (old["id"],))
    return old


def test_a_forgotten_case_stays_on_the_list(store, busy):
    out = services.attention_summary(store)
    assert [f["id"] for f in out["undecided_findings"]] == ["F-OLD"] and out["undecided_findings"][0]["case_title"] == "Forgotten"
    assert [r["run_id"] for r in out["failed_runs"]] == ["RUN-OLD"]


def test_a_failed_run_needs_nobody_after_a_good_one(store, busy):
    with store.connect() as conn:
        conn.execute("INSERT INTO runs(id, case_id, status, started_at, data_json) VALUES ('RUN-GOOD',?,'completed','2026-01-02T00:00:00Z','{\"run_outcome\": \"complete\"}')", (busy["id"],))
    assert services.attention_summary(store)["failed_runs"] == []


def test_the_numbers_count_every_case(store, busy):
    assert services.dashboard_metrics(store)["closed_hunts"] == 1100


def test_a_cancelled_run_is_not_reported_as_failed(store, monkeypatch):
    from offline.seed import add_stand_ins
    add_stand_ins(store)
    case = store.create_case("hunt", "Stop me", {"hypothesis": "An adversary uses scheduled tasks on the finance workstations."}, phase="intake")

    class Unusable:
        def complete(self, system, user, *, max_tokens=None):
            store.request_run_cancel("RUN-STOP")
            raise RuntimeError("connection closed")

    pid = store.add_provider({"name": "Slow", "kind": "openai", "model": "m", "api_key": "test", "is_default": False, "config": {}})
    alerts = []
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: Unusable())
    monkeypatch.setattr("app.notify.dispatch_event", lambda s, event, **k: alerts.append(event))
    with pytest.raises(WorkflowError, match="cancelled"):
        Workflow(store).run_case(case["id"], run_id="RUN-STOP", provider_id=pid)
    assert store.get_run("RUN-STOP")["status"] == "cancelled" and "run.failed" not in alerts


@pytest.mark.parametrize("path", ["runs", "run"])
def test_without_an_ai_provider_no_run_is_started(store, path):
    case = store.create_case("hunt", "First", {"hypothesis": "x"}, phase="intake")
    out = _client(store).post(f"/api/cases/{case['id']}/{path}", json={})
    assert out.status_code == 400 and "No AI provider configured" in out.json()["error"]
    assert store.list_runs(case["id"]) == []


@pytest.mark.parametrize("body", ['{"title": ', '["a"]'])
def test_broken_json_is_called_that(store, body):
    out = _client(store).post("/api/cases", content=body, headers={"Content-Type": "application/json"})
    assert out.status_code == 400 and out.json()["error"] == "The request is not a valid JSON object."


def test_a_huge_request_is_refused(store):
    out = _client(store).post("/api/cases", content=b"x" * (10 * 1024 * 1024 + 1))
    assert out.status_code == 413
