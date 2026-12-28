"""Name replacement was removed. A workspace that relied on it must not start to send real names by itself."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import services
from app.db import Store
from app.main import create_app
from app.workflow import AI_PAUSED, Workflow, WorkflowError

ANSWER = {"plan_summary": "p", "queries": [], "answer": "FIN-WS-014 was seen.", "citations": []}


@pytest.fixture(params=["pseudonymize", "redact", "something newer"])
def old(request, tmp_path, monkeypatch):
    """A database from before the update, with a case, a run and an AI recording that ran in the old mode."""
    store = Store(tmp_path / "old.db")
    store.set_setting("privacy_mode", request.param)
    pid = store.add_provider({"name": "P", "kind": "openai", "model": "m", "api_key": "k", "is_default": True, "config": {}})
    case = store.create_case("hunt", "Old case", {"hypothesis": "x", "findings": []}, phase="intake")
    store.add_evidence(case["id"], kind="query", title="q", source="s", query_text="q", rows=[{"host": "FIN-WS-014"}])
    store.create_run(case["id"], None, run_id="RUN-OLD")
    store.finish_run("RUN-OLD", "completed", data={"run_outcome": "complete", "privacy_mode": request.param, "privacy_mapping": {"FIN-WS-014": "[HOST_1]"}})
    rid = store.add_llm_record(case_id=case["id"], run_id="RUN-OLD", stage="plan", provider_name="P", model="m", request_text="[HOST_1]", response_text="{}")["id"]
    with store.connect() as conn:
        conn.execute("UPDATE llm_records SET privacy_mode = ?", (request.param,))
    sent = []

    class LLM:
        def complete(self, system, user, *, max_tokens=None):
            from app.providers import LLMResponse
            sent.append(user)
            return LLMResponse(text=json.dumps(ANSWER), model="m", usage={})
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: LLM())
    store = Store(tmp_path / "old.db")
    client = TestClient(create_app(store))
    client.get("/")
    client.headers.update({"X-CSRF-Token": client.cookies.get("volk_csrf")})
    return store, client, case["id"], rid, sent, request.param, pid


def test_nothing_reaches_a_model_before_an_admin_confirms(old):
    store, client, cid, _, sent, mode, _ = old
    for path in ("run", "runs", "ask"):
        out = client.post(f"/api/cases/{cid}/{path}", json={"question": "Which host?"})
        assert out.status_code == 409 and out.json()["error"] == AI_PAUSED
    with pytest.raises(WorkflowError, match="An admin has to confirm"):
        Workflow(store).run_case(cid)
    with pytest.raises(WorkflowError, match="An admin has to confirm"):  # the one place that every call passes
        Workflow(store)._llm_json(store.get_provider(None, include_secret=True), "s", "u")
    assert sent == [] and [r["id"] for r in store.list_runs(cid)] == ["RUN-OLD"] and client.get("/api/settings").json()["ai_paused"] is True


def test_after_the_confirmation_it_works_and_the_log_says_who(old):
    store, client, cid, _, sent, mode, _ = old
    assert client.post("/api/settings/confirm-real-names", json={}).json()["ai_paused"] is False
    assert client.post(f"/api/cases/{cid}/ask", json={"question": "Which host?"}).status_code == 200
    assert len(sent) == 1 and "FIN-WS-014" in sent[0]
    entry = next(a for a in store.list_audit(limit=20) if a["action"] == "settings.real_names_confirmed")
    assert mode in json.dumps(entry) and entry["actor"]


def test_old_cases_and_recordings_stay_readable(old):
    store, client, cid, rid, _, mode, _ = old
    assert client.get(f"/hunts/{cid}").status_code == 200 and client.get("/settings").status_code == 200
    record = client.get(f"/api/llm-records/{rid}").json()
    assert mode in json.dumps(record) and "[HOST_1]" in json.dumps(record)
    assert store.get_run("RUN-OLD")["data"]["privacy_mode"] == mode


@pytest.mark.parametrize("body", [{"privacy_mode": "pseudonymize"}, {"privacy_mode": "redact"}, {"pseudonymize_enabled": True}])
def test_switching_the_old_protection_on_is_refused(store, body):
    client = TestClient(create_app(store))
    client.get("/")
    client.headers.update({"X-CSRF-Token": client.cookies.get("volk_csrf")})
    out = client.post("/api/settings", json={**body, "workspace_name": "Changed"})
    assert out.status_code == 400 and "removed" in out.json()["error"] and store.get_setting("workspace_name") != "Changed"
    assert client.post("/api/settings", json={"privacy_mode": "raw", "workspace_name": "Fine"}).status_code == 200
    assert client.get("/api/settings").json()["ai_paused"] is False


@pytest.mark.parametrize("body", [{"privacy_mode": "raw"}, {"pseudonymize_enabled": False}])
def test_the_old_switch_does_not_replace_the_confirmation(old, body):
    store, client, *_ = old
    assert client.post("/api/settings", json=body).status_code == 400 and client.get("/api/settings").json()["ai_paused"] is True


def test_only_an_admin_may_confirm():
    from app.users import may_change
    assert may_change("admin", "POST", "/api/settings/confirm-real-names") and not may_change("analyst", "POST", "/api/settings/confirm-real-names")


def test_a_new_workspace_is_not_paused(store):
    from app.seed import ensure_defaults
    from app.workflow import ai_paused
    ensure_defaults(store)
    assert ai_paused(store) is False and services is not None
