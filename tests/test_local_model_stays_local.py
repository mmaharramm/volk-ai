"""Who uses a local model does so to keep the data in the house. Volk says when a fallback would take it outside."""
from __future__ import annotations

import pytest

from app.assurance import statement
from app.providers import LLMResponse, stays_local
from app.workflow import Workflow
from tests.test_safety_answers import ScriptedLLM, all_clear, setup_case
from tests.test_safety_round2 import rows_result


@pytest.mark.parametrize("provider,local", [
    ({"kind": "ollama"}, True), ({"kind": "ollama", "model": "gpt-oss:120b-cloud"}, False), ({"kind": "anthropic"}, False), ({"kind": "openai"}, False),
    ({"kind": "openai", "base_url": "http://10.1.2.3:8000/v1"}, True), ({"kind": "openai", "base_url": "http://gpu-box:8000"}, True), ({"kind": "openai", "base_url": "http://[::1]:8000"}, True),
    ({"kind": "openai", "base_url": "https://llm.corp.internal/v1"}, True), ({"kind": "openai", "base_url": "https://llm.example.com/v1"}, False),
    ({"kind": "openai", "base_url": "http://8.8.8.8/v1"}, False), ({"kind": "openai", "base_url": "localhost:8000"}, True), ({"kind": "openai", "base_url": "http://[broken"}, False),
    ({"kind": "openai", "base_url": "https://127.0.0.1.example.com"}, False), ({"kind": "openai", "base_url": "https://localhost@evil.example/v1"}, False),
])
def test_what_counts_as_local(provider, local):
    assert stays_local(provider) is local


def add(store, name, kind, **more):
    return store.add_provider({"name": name, "kind": kind, "model": "m", "api_key": "x", "failover_enabled": True, **more})


def test_the_models_page_names_who_steps_in(csrf_client, store):
    local, cloud, off = add(store, "House", "ollama"), add(store, "Cloud", "anthropic"), add(store, "Alone", "ollama", failover_enabled=False)
    rows = {p["id"]: p["steps_in_outside"] for p in csrf_client.get("/api/providers").json()["providers"]}
    assert (rows[local], rows[cloud], rows[off]) == (["Cloud"], [], [])
    assert csrf_client.get("/providers").status_code == 200


@pytest.mark.parametrize("kind,warned", [("anthropic", True), ("ollama", False)])
def test_a_run_says_that_the_data_went_outside(store, monkeypatch, kind, warned):
    first = store.get_provider(add(store, "House", "ollama"), include_secret=True)
    add(store, "Second", kind)

    class LLM:
        def __init__(self, cfg):
            self.name = cfg["name"]

        def complete(self, system, user, *, max_tokens=None):
            if self.name == "House":
                raise RuntimeError("down")
            return LLMResponse(text="{}", model="m", usage={})
    monkeypatch.setattr("app.workflow.provider_to_llm", LLM)
    state = {"warnings": []}
    for _ in range(2):
        _, used = Workflow(store)._complete_with_failover(first, "s", "u", max_tokens=5, state=state)
    assert used["name"] == "Second"
    assert len(state["warnings"]) == int(warned) and (not warned or "'Second' outside your network received the data" in state["warnings"][0])


@pytest.mark.parametrize("fails_at,ends", [("TASK: Build", "error"), ("TASK: Analyse", "error"), ("TASK: Follow", "goes on"), ("TASK: Challenge", "goes on"), ("TASK: Write", "error")])
def test_without_fallback_no_other_model_gets_the_data(store, monkeypatch, fails_at, ends):
    """The Models page promises this. Whatever fails, the second model is never asked."""
    llm = ScriptedLLM(all_clear)
    case = setup_case(store, monkeypatch, llm, [rows_result([{"DeviceName": "PC-1", "ProcessCommandLine": "cmd"}])])
    add(store, "Cloud", "anthropic")
    asked, failed = [], []

    class Named:
        def __init__(self, cfg):
            self.name = cfg["name"]

        def complete(self, system, user, *, max_tokens=None):
            asked.append(self.name)
            if user.startswith(fails_at):
                failed.append(user[:20])
                raise RuntimeError("model is down")
            return llm.complete(system, user, max_tokens=max_tokens)
    monkeypatch.setattr("app.workflow.provider_to_llm", Named)
    try:
        out = Workflow(store).run_case(case["id"])
        result = "goes on"
        assert any("model is down" in w for w in out["warnings"]), out["warnings"]
    except Exception as exc:  # noqa: BLE001
        assert "model is down" in str(exc), exc
        result = "error"
    if result == "goes on":
        now = store.get_case(case["id"])
        assert statement(now, store.list_evidence(case["id"], include_rows=True))["verdict"] != "supported"  # a missing step is no all-clear
    assert failed and set(asked) == {"Scripted"} and result == ends
