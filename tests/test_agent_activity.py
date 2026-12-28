"""Live role activity for the Agents page is minimal, permission-scoped and cleans up."""
from __future__ import annotations

import json
import time

import pytest

from app import agent_activity, services
from app.connectors import QueryResult
from app.providers import LLMResponse
from app.workflow import Workflow
from test_safety_answers import ROWS, ScriptedLLM, setup_case


@pytest.fixture(autouse=True)
def clear_activity():
    agent_activity.reset()
    yield
    agent_activity.reset()


def test_activity_counts_overlaps_clears_on_exit_and_expires():
    assert all(not x["working"] for x in agent_activity.snapshot()["roles"].values())
    with agent_activity.working("planner", "run1:plan"), agent_activity.working("planner", "run2:plan"), agent_activity.working("analyst", "run1:analyse"):
        snap = agent_activity.snapshot()
        assert snap["roles"]["planner"] == {"working": True, "operations": 2}
        assert snap["roles"]["analyst"]["operations"] == 1 and snap["roles"]["challenger"]["working"] is False
        assert snap["total_operations"] == 3
    assert agent_activity.snapshot()["total_operations"] == 0
    with pytest.raises(RuntimeError):
        with agent_activity.working("challenger", "bad"):
            raise RuntimeError("model failed")
    assert agent_activity.snapshot()["roles"]["challenger"]["working"] is False
    with agent_activity.working("report_writer", "long", ttl=0.01):
        time.sleep(0.02)
        assert agent_activity.snapshot()["roles"]["report_writer"]["working"] is False
    assert agent_activity.snapshot()["total_operations"] == 0
    with agent_activity.working("unknown_role", "x"):
        assert agent_activity.snapshot()["total_operations"] == 0


def test_activity_api_is_minimal_and_requires_sign_in_when_accounts_exist(store):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.users import add_user
    app = create_app(store)
    c = TestClient(app)
    with agent_activity.working("analyst", "case:1:analyse"):
        j = c.get("/api/agents/activity").json()
    assert set(j) == {"roles", "total_operations", "stale_after_seconds", "generated_at"}
    assert j["roles"]["analyst"] == {"working": True, "operations": 1} and j["total_operations"] == 1
    assert all(not j["roles"][r]["working"] for r in ("planner", "challenger", "report_writer", "case_questions"))
    text = json.dumps(j)
    assert "case:1" not in text and "prompt" not in text and "evidence" not in text
    add_user(store, "admin", "correct-horse-battery", "admin")
    c2 = TestClient(create_app(store), follow_redirects=False)
    assert c2.get("/api/agents/activity").status_code == 401


def test_workflow_marks_each_role_while_the_model_call_is_running(store, monkeypatch):
    seen: dict[str, list[bool]] = {}

    class Recorder(ScriptedLLM):
        def complete(self, system, user, *, max_tokens=None):
            if user.startswith("TASK: Build"):
                role = "planner"
            elif user.startswith("TASK: Follow"):
                role = "planner"
            elif user.startswith("TASK: Analyse"):
                role = "analyst"
            elif user.startswith("TASK: Challenge"):
                role = "challenger"
            else:
                role = "report_writer"
            snap = agent_activity.snapshot()
            seen.setdefault(role, []).append(snap["roles"][role]["working"] and snap["roles"][role]["operations"] >= 1)
            return super().complete(system, user, max_tokens=max_tokens)

    llm = Recorder(lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"})
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    out = Workflow(store).run_case(case["id"])
    for role in ("planner", "analyst", "challenger", "report_writer"):
        assert seen.get(role) and all(seen[role]), (role, seen)
    assert agent_activity.snapshot()["total_operations"] == 0
    assert out["run_outcome"] in ("complete", "partial")


def test_case_question_marks_case_questions_only_during_the_call(store, monkeypatch):
    seen = []
    store.add_provider({"name": "M", "kind": "openai", "model": "m", "base_url": "http://llm.invalid", "is_default": True})
    cid = store.create_case("hunt", "H", {"hypothesis": "h"}, phase="execute")["id"]
    ev = store.add_evidence(cid, kind="query", title="Rows", source="unit", query_text="q", rows=[{"DeviceName": "FIN-1"}], row_count=1)

    class Model:
        def complete(self, system, user, *, max_tokens=None):
            snap = agent_activity.snapshot()
            seen.append((snap["roles"]["case_questions"], snap["total_operations"]))
            return LLMResponse(text=json.dumps({"answer": f"FIN-1 appears in {ev['id']}.", "citations": [ev["id"]], "uncertainty": "Only stored evidence."}),
                               model="m", usage={"input_tokens": 1, "output_tokens": 1})

    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: Model())
    services.ask_case(store, cid, {"question": "Which host?"}, "ana")
    assert seen and seen[0][0] == {"working": True, "operations": 1} and seen[0][1] == 1
    assert agent_activity.snapshot()["total_operations"] == 0


def test_agents_page_loads_the_character_renderer_and_keeps_role_cards(client):
    html = client.get("/agents").text
    assert "volk-characters.js" in html and "data-character-host" in html and "data-character-name" in html
    assert "activityNote" in html and 'id="agents"' in html
    script = (__import__("pathlib").Path(__file__).resolve().parent.parent / "app" / "static" / "volk-characters.js").read_text()
    urls = __import__("re").findall(r"https?://[^\s\"'<>]+", script)
    assert "window.VolkCharacters" in script and set(urls) <= {"http://www.w3.org/2000/svg"}
    assert not any(word in script for word in ("fetch(", "XMLHttpRequest", "WebSocket", "EventSource"))


def test_agents_page_has_interactive_work_scene_driven_by_real_activity(client):
    html = client.get("/agents").text
    for needle in ('id="agentStage"', 'id="agentScene"', 'id="agentStageState"', 'id="agentStageDots"',
                   'id="agentPrev"', 'id="agentNext"', 'data-pick-agent', "agent-portrait-btn",
                   "agentStageKeyHint", "ArrowLeft", "ArrowRight"):
        assert needle in html, needle
    assert "{scene: true}" in html or "scene: true" in html
    assert "setWorking(confirmed" in html and "userPicked" in html
    # The scene moves only from confirmed('/api/agents/activity') operations, never from a timer or click.
    assert "Moving" not in html and "Simulated" not in html
    css = (__import__("pathlib").Path(__file__).resolve().parent.parent / "app" / "static" / "app.css").read_text()
    assert ".agent-scene > svg > svg { display: none; }" in css
    assert ".agent-stage-state.working" in css and "prefers-reduced-motion" in css
    assert "gradient" not in css[css.index(".agent-portrait-btn"):]
