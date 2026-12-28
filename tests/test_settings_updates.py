"""A change to one setting leaves the others alone. Losing an address sends log data to another company."""
from __future__ import annotations

import pytest
from test_without_ai import client  # noqa: F401

URL = "https://llm.internal.example/v1"


@pytest.fixture
def provider(store):
    return store.add_provider({"name": "Gateway", "kind": "openai", "model": "m", "base_url": URL, "api_key": "k", "is_default": False, "config": {"temperature": 0.3}})


@pytest.mark.parametrize("body", [{"is_default": True}, {"name": "New"}, {"model": "x"}, {"failover_enabled": True}, {"kind": "anthropic"}, {"config": None}, {}])
def test_a_provider_keeps_its_address(client, store, provider, body):
    from app.providers import LLMProvider
    assert client.post(f"/api/providers/{provider}", json=body).status_code == 200
    now = store.get_provider(provider, include_secret=True)
    assert now["base_url"] == URL and now["api_key"] == "k" and now["config"]["temperature"] == 0.3
    assert LLMProvider(now).base_url.startswith("https://llm.internal.example")


def test_an_address_can_still_be_changed_and_removed(client, store, provider):
    client.post(f"/api/providers/{provider}", json={"base_url": " https://other.example/v1 "})
    assert store.get_provider(provider)["base_url"] == "https://other.example/v1"
    client.post(f"/api/providers/{provider}", json={"base_url": ""})
    assert store.get_provider(provider)["base_url"] is None


@pytest.mark.parametrize("body", [{}, {"name": "New"}, {"enabled": False}, {"config": None}])
def test_other_connections_keep_their_settings(client, store, body):
    cid = store.add_connector({"name": "C", "kind": "elastic", "config": {"base_url": "https://es.internal.example:9200"}, "secret": {"api_key": "k"}})
    tid = store.add_ti_provider({"name": "T", "kind": "virustotal", "config": {"timeout": 9}, "api_key": "k"})
    mid = store.add_mcp_server({"name": "M", "transport": "http", "url": "https://mcp.internal.example/", "headers": {"a": "b"}})
    for path in (f"connectors/{cid}", f"ti-providers/{tid}", f"mcp-servers/{mid}"):
        assert client.post(f"/api/{path}", json=body).status_code == 200, path
    c, t, m = store.get_connector(cid, include_secret=True), store.get_ti_provider(tid, include_secret=True), store.get_mcp_server(mid, include_secret=True)
    assert c["config"]["base_url"] == "https://es.internal.example:9200" and c["secret"] == {"api_key": "k"}
    assert t["config"].get("timeout") == 9 and t["api_key"] == "k" and m["url"] == "https://mcp.internal.example/" and m["headers"] == {"a": "b"}


def test_no_model_is_picked_that_nobody_chose(client, store):
    case = store.create_case("hunt", "H", {"hypothesis": "x"}, phase="intake")
    a, b, c = (store.add_provider({"name": n, "kind": "openai", "model": "m", "api_key": "k", "is_default": n == "A", "config": {}}) for n in "ABC")
    assert store.get_provider(None)["id"] == a
    store.delete_provider(a)
    for path in ("run", "runs", "ask"):
        out = client.post(f"/api/cases/{case['id']}/{path}", json={"question": "Which host?"})
        assert out.status_code == 400 and out.json()["error"] == "No default model is set. Choose one under Models."
    assert store.list_runs() == [] and client.get("/api/agents").json()["model"] is None
    from app.workflow import Workflow
    assert Workflow(store)._select_provider(b)["id"] == b  # named by the person
    store.delete_provider(c)
    assert store.get_provider(None)["id"] == b  # only one is left
