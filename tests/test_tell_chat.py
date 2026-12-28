"""Tell something conversations: saved reports, owner scope, optional follow-up and sending."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app import users
from app.db import Store
from app.main import create_app
from app.providers import LLMResponse
from offline.seed import add_stand_ins
from tests.test_users import fast, signed_in, team  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
PW = "correct horse battery"


def _app(store):
    add_stand_ins(store)
    return create_app(store)


def _add_provider(store, model="tell-model"):
    return store.add_provider({"name": "Tell model", "kind": "openai", "model": model, "api_key": "test",
                               "base_url": "http://llm.invalid", "is_default": True, "config": {}})


def test_tell_page_is_a_conversation_workspace_and_script_is_local(client):
    html = client.get("/tell").text
    assert 'id="tellShell"' in html and 'id="threadList"' in html and 'id="tellTranscript"' in html
    assert 'id="tellForm"' in html and 'id="tellText"' in html and 'id="tellSend"' in html and 'id="tellSubmit"' in html
    assert 'id="tellModelRow"' in html and 'id="newThreadBtn"' in html
    assert "tell.js" in html
    script = (ROOT / "app" / "static" / "tell.js").read_text("utf-8")
    assert "/api/tell/threads" in script and "/messages" in script and "/send" in script
    assert "esc(m.text || '')" in script and "esc(t.title || 'New report')" in script
    assert "prefers-reduced-motion" in script or "tell-waves" in (ROOT / "app" / "static" / "app.css").read_text("utf-8")
    assert "http://" not in script and "https://" not in script


def test_threads_are_saved_and_scoped_to_the_reporter(store, fast):
    app = create_app(store)
    users.add_user(store, "adm", PW, "admin")
    users.add_user(store, "ana", PW, "analyst")
    users.add_user(store, "rob", PW, "analyst")
    ana, rob = signed_in(app, "ana"), signed_in(app, "rob")
    r = ana.post("/api/tell/threads", json={"title": "Odd login", "asset_scope": "FIN-WS-1"})
    assert r.status_code == 200, r.text
    tid = r.json()["thread"]["id"]
    assert tid.startswith("TELL-") and r.json()["thread"]["status"] == "draft"
    # No model is configured: the message is kept and a notice asks for a model, with no invented reply.
    r = ana.post(f"/api/tell/threads/{tid}/messages", json={"text": "A finance laptop showed a PowerShell window."})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["user_message"]["text"].startswith("A finance laptop")
    assert j["assistant_message"] is None and "No AI model" in j["notice"]
    assert j["thread"]["messages"][0]["role"] == "user"
    # The title and optional fields can change before sending.
    p = ana.patch(f"/api/tell/threads/{tid}", json={"title": "PowerShell after invoice", "asset_scope": "FIN-WS-1"})
    assert p.status_code == 200 and p.json()["thread"]["title"] == "PowerShell after invoice"
    assert p.json()["thread"]["data"]["asset_scope"] == "FIN-WS-1"
    # Another person cannot see, change, message or delete it.
    assert all(t["id"] != tid for t in rob.get("/api/tell/threads").json()["threads"])
    assert rob.get(f"/api/tell/threads/{tid}").status_code == 404
    assert rob.post(f"/api/tell/threads/{tid}/messages", json={"text": "hi"}).status_code == 404
    assert rob.delete(f"/api/tell/threads/{tid}").status_code == 404
    # Drafts can be deleted, with their messages.
    d = ana.delete(f"/api/tell/threads/{tid}")
    assert d.status_code == 200 and store.get_tell_thread(tid) is None
    assert any(a["action"] == "tell.thread.deleted" and a["object_id"] == tid for a in store.list_audit(limit=20))


def test_sending_a_conversation_creates_one_hunt_and_keeps_the_original_words(store, fast):
    app = create_app(store)
    users.add_user(store, "adm", PW, "admin")
    users.add_user(store, "ana", PW, "analyst")
    ana = signed_in(app, "ana")
    tid = ana.post("/api/tell/threads", json={}).json()["thread"]["id"]
    r = ana.post(f"/api/tell/threads/{tid}/messages", json={"text": "Someone opened an invoice attachment on FIN-WS-1."})
    assert r.status_code == 200
    r = ana.post(f"/api/tell/threads/{tid}/send", json={"text": "It showed a PowerShell window at 09:00 UTC.", "title": "PowerShell after invoice", "asset_scope": "FIN-WS-1"})
    assert r.status_code == 200, r.text
    j = r.json()
    cid = j["id"]
    assert j["redirect"] == f"/hunts/{cid}#panel-assessment"
    case = store.get_case(cid)
    assert case["kind"] == "hunt" and case["phase"] == "intake" and case["data"]["reported_by"] == "ana"
    assert case["data"]["reported_text"] == "Someone opened an invoice attachment on FIN-WS-1.\n\nIt showed a PowerShell window at 09:00 UTC."
    assert case["title"] == "PowerShell after invoice" and case["data"]["asset_scope"] == "FIN-WS-1"
    thread = store.get_tell_thread(tid)
    assert thread["status"] == "reported" and thread["hunt_id"] == cid and len(thread["messages"]) == 2
    assert any(a["action"] == "tell.thread.reported" and a["detail"]["hunt_id"] == cid for a in store.list_audit(limit=30))
    # Sending the same conversation again is idempotent; no second hunt appears.
    before = len(store.list_cases())
    again = ana.post(f"/api/tell/threads/{tid}/send", json={})
    assert again.status_code == 200 and again.json()["id"] == cid and len(store.list_cases()) == before
    # A sent conversation stays as a record and accepts no more messages or deletion.
    assert ana.post(f"/api/tell/threads/{tid}/messages", json={"text": "one more"}).status_code == 409
    assert ana.delete(f"/api/tell/threads/{tid}").status_code == 409
    assert ana.get(f"/api/tell/threads/{tid}").json()["thread"]["hunt_id"] == cid
    page = ana.get(f"/hunts/{cid}").text
    assert "Reported to Volk" in page and "PowerShell window at 09:00 UTC" in page


def test_empty_send_and_long_messages_are_refused(store):
    app = _app(store)
    c = TestClient(app)
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies.get("volk_csrf")})
    tid = c.post("/api/tell/threads", json={}).json()["thread"]["id"]
    assert c.post(f"/api/tell/threads/{tid}/messages", json={"text": "   "}).status_code == 400
    assert c.post(f"/api/tell/threads/{tid}/messages", json={"text": "x" * 4001}).status_code == 400
    assert c.post(f"/api/tell/threads/{tid}/send", json={"text": "  "}).status_code == 400
    assert c.post("/api/tell/threads", json={"title": "t" * 181}).status_code == 400
    assert c.patch(f"/api/tell/threads/{tid}", json={"asset_scope": "s" * 401}).status_code == 400
    assert c.get("/api/tell/threads/NOPE").status_code == 404


def test_follow_up_uses_selected_model_without_tools_and_records_usage(store, monkeypatch):
    class IntroLLM:
        def __init__(self):
            self.calls = []

        def complete(self, system, user, *, max_tokens=None):
            self.calls.append((system, user))
            return LLMResponse(text=json.dumps({"reply": "Which computer was affected, and when did you see it?"}),
                               model="tell-model", usage={"input_tokens": 20, "output_tokens": 9})

    llm = IntroLLM()
    app = _app(store)
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: llm)
    pid = _add_provider(store)
    c = TestClient(app)
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies.get("volk_csrf")})
    tid = c.post("/api/tell/threads", json={}).json()["thread"]["id"]
    r = c.post(f"/api/tell/threads/{tid}/messages", json={"text": "A finance laptop showed a PowerShell window after an invoice.", "provider_id": pid})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["assistant_message"]["text"] == "Which computer was affected, and when did you see it?"
    assert j["assistant_message"]["meta"]["provider"] == "Tell model" and j["assistant_message"]["meta"]["model"] == "tell-model"
    system, user = llm.calls[0]
    # The helper is read-only: no tools, no assessment, and the report is wrapped as untrusted data.
    assert "NO tools" in system and "Do not judge" in system and "untrusted_data" in user and "finance laptop" in user
    usage = c.get("/api/usage").json()
    assert any(s["stage"] == "tell" and s["calls"] == 1 for s in usage["by_stage"])
    # The conversation is saved; a reload (history) includes both turns in order.
    thread = c.get(f"/api/tell/threads/{tid}").json()["thread"]
    assert [m["role"] for m in thread["messages"]] == ["user", "assistant"]
    listed = c.get("/api/tell/threads").json()["threads"]
    assert listed and listed[0]["id"] == tid and listed[0]["preview"] == "Which computer was affected, and when did you see it?"
    # A failed model call keeps the person's message and reports why no follow-up came.
    class Broken:
        def complete(self, system, user, *, max_tokens=None):
            raise RuntimeError("endpoint unavailable")

    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: Broken())
    r = c.post(f"/api/tell/threads/{tid}/messages", json={"text": "It happened around 09:00 UTC.", "provider_id": pid})
    assert r.status_code == 200
    failed = r.json()
    assert failed["user_message"]["text"] == "It happened around 09:00 UTC."
    assert failed["assistant_message"] is None and "could not be answered" in failed["warning"]
    assert len(c.get(f"/api/tell/threads/{tid}").json()["thread"]["messages"]) == 3


def test_secret_prompt_applies_to_conversation_messages_and_the_model_never_sees_it(store, monkeypatch):
    class Capture:
        def __init__(self):
            self.users = []

        def complete(self, system, user, *, max_tokens=None):
            self.users.append(user)
            return LLMResponse(text=json.dumps({"reply": "Please do not paste passwords; remove it and send the report."}),
                               model="m", usage={"input_tokens": 1, "output_tokens": 1})

    llm = Capture()
    app = _app(store)
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: llm)
    pid = _add_provider(store)
    c = TestClient(app)
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies.get("volk_csrf")})
    tid = c.post("/api/tell/threads", json={}).json()["thread"]["id"]
    r = c.post(f"/api/tell/threads/{tid}/messages", json={"text": "The note said password=Sup3rSecretX.", "provider_id": pid})
    assert r.status_code == 409 and r.json()["code"] == "secret_in_text"
    assert c.get(f"/api/tell/threads/{tid}").json()["thread"]["messages"] == []
    r = c.post(f"/api/tell/threads/{tid}/messages", json={"text": "The note said password=Sup3rSecretX.", "provider_id": pid, "secrets": "remove"})
    assert r.status_code == 200, r.text
    thread = c.get(f"/api/tell/threads/{tid}").json()["thread"]
    assert "Sup3rSecretX" not in thread["messages"][0]["text"] and "[password hidden]" in thread["messages"][0]["text"]
    assert llm.users and "Sup3rSecretX" not in llm.users[0]
    # Sending the conversation keeps the hidden form, not the secret.
    sent = c.post(f"/api/tell/threads/{tid}/send", json={})
    assert sent.status_code == 200
    case = store.get_case(sent.json()["id"])
    assert "Sup3rSecretX" not in case["data"]["reported_text"] and "[password hidden]" in case["data"]["reported_text"]
