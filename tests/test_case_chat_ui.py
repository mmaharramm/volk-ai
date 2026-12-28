"""Case chat UI: the existing case Q&A API gets a visible, safe conversation panel."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app

ROOT = Path(__file__).resolve().parent.parent


def _case(store, title="Chat case"):
    return store.create_case("hunt", title, {
        "hypothesis": "An adversary is testing the case chat.",
        "disproving_condition": "No stored evidence supports it.",
        "asset_scope": "TEST-01",
    }, phase="intake")


def test_case_page_has_ask_tab_and_conversation_panel(client):
    store = client.app.state.store
    case = _case(store)
    html = client.get(f"/hunts/{case['id']}").text
    assert 'data-tab="ask"' in html and 'id="panel-ask"' in html and 'data-panel="ask"' in html
    assert "Ask about this case" in html
    assert "Answers come from this case and its stored evidence" in html
    assert 'id="qaThread"' in html and 'aria-live="polite"' in html
    assert 'id="qaForm"' in html and 'id="qaQuestion"' in html and 'id="qaAskBtn"' in html
    assert 'maxlength="2000"' in html
    assert 'id="qaAskBtn" type="submit">Ask</button>' in html


def test_case_chat_is_disabled_without_a_model_and_explains_where_to_add_one(store):
    case = _case(store)
    app = create_app(store)
    html = TestClient(app).get(f"/hunts/{case['id']}").text
    assert "Requires an AI model." in html and 'href="/providers"' in html
    assert 'id="qaForm" data-blocked="true"' in html
    assert 'id="qaAskBtn" type="submit" disabled' in html
    assert 'id="qaQuestion" name="question" rows="3" maxlength="2000" required' in html
    assert "Requires an AI provider." in html  # existing page header remains


def test_case_chat_lets_a_workspace_pick_a_model_when_no_default_is_set(store):
    store.add_provider({"name": "Model One", "kind": "openai", "model": "m1", "base_url": "http://llm.invalid", "is_default": False})
    store.add_provider({"name": "Model Two", "kind": "openai", "model": "m2", "base_url": "http://llm.invalid", "is_default": False})
    case = _case(store)
    html = TestClient(create_app(store)).get(f"/hunts/{case['id']}").text
    assert 'id="qaProvider"' in html and 'name="provider_id"' in html
    assert "Choose a model" in html and "Model One" in html and "Model Two" in html
    assert 'id="qaForm" data-blocked="false"' in html
    assert 'id="qaAskBtn" type="submit">Ask</button>' in html


def test_case_chat_with_one_model_uses_the_workspace_default_without_a_picker(client):
    store = client.app.state.store
    case = _case(store)
    html = client.get(f"/hunts/{case['id']}").text
    assert 'id="qaForm" data-blocked="false"' in html
    assert 'id="qaProvider"' not in html
    assert 'id="qaAskBtn" type="submit">Ask</button>' in html


def test_closed_case_keeps_its_chat_history_available(client):
    store = client.app.state.store
    case = _case(store, "Closed chat case")
    store.update_case(case["id"], status="closed")
    html = client.get(f"/hunts/{case['id']}").text
    assert 'id="panel-ask"' in html and 'id="qaForm" data-blocked="false"' in html
    assert 'id="qaAskBtn" type="submit">Ask</button>' in html


def test_case_chat_js_escapes_all_answer_fields_and_uses_the_existing_endpoints():
    js = (ROOT / "app" / "static" / "case.js").read_text("utf-8")
    assert "/qa'" in js and "/ask'" in js
    assert "esc(q.question || '')" in js and "esc(q.answer || '')" in js and "esc(q.uncertainty)" in js
    assert "esc(q.provider)" not in js  # provider/model are mapped through esc() in a list
    assert ".map(esc).join(' · ')" in js
    assert "qaEntry" in js
    assert "data-qa-suggest" in js and "qaThread.insertAdjacentHTML('beforeend', qaEntry(res.qa))" in js
    assert "qaError.textContent" in js and "qaBusySet(false)" in js
    assert "document.getElementById('qaForm')" in js and "Which hosts appear in the stored evidence?" in js
