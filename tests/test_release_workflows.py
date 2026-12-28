"""Regression cases for intake, analyst evidence review and the dashboard."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

from app import services, tell_chat
from app.workflow import Workflow


def draft(store):
    return tell_chat.create_thread(store, {}, "ana")["thread"]["id"]


def test_overlapping_submissions_share_one_hunt(store):
    tid = draft(store)
    together = Barrier(2)

    def send():
        together.wait(timeout=10)
        return tell_chat.send_report(store, tid, {"text": "Test observation"}, "ana")["id"]

    with ThreadPoolExecutor(2) as pool:
        a, b = [pool.submit(send) for _ in range(2)]
        assert a.result() == b.result() == store.get_tell_thread(tid)["hunt_id"]
    assert len(store.list_cases()) == 1
    assert len(store.get_tell_thread(tid)["messages"]) == 1
    assert sum(x["action"] == "tell.thread.reported" for x in store.list_audit()) == 1
    with pytest.raises(services.ServiceError, match="Already reported"):
        tell_chat.send_report(store, tid, {"text": "A different observation"}, "ana")


def test_failed_link_rolls_back_hunt_message_and_audit(store, monkeypatch):
    tid = draft(store)
    head = store.audit_head()

    def unavailable(*args, **kwargs):
        raise RuntimeError("Write interrupted")

    monkeypatch.setattr(store, "update_tell_thread", unavailable)
    with pytest.raises(RuntimeError, match="Write interrupted"):
        tell_chat.send_report(store, tid, {"text": "Interrupted"}, "ana")
    assert store.audit_head() == head
    assert not store.list_cases() and not store.get_tell_thread(tid)["messages"]


def test_combined_limit_does_not_poison_draft(store):
    tid = draft(store)
    tell_chat.post_message(store, tid, {"text": "A" * 3900}, "ana")
    for action in (tell_chat.send_report, tell_chat.post_message):
        with pytest.raises(services.ServiceError, match="4,000"):
            action(store, tid, {"text": "B" * 99}, "ana")
    assert len(store.get_tell_thread(tid)["messages"]) == 1
    cid = tell_chat.send_report(store, tid, {"text": "C" * 98}, "ana")["id"]
    assert len(store.get_case(cid)["data"]["reported_text"]) == 4000


def test_submitted_conversation_follows_case_retention(store):
    tid, unsent, active = draft(store), draft(store), draft(store)
    cid = tell_chat.send_report(store, tid, {"text": "Observation"}, "ana")["id"]
    tell_chat.send_report(store, active, {"text": "Open case"}, "ana")
    now = datetime.now(timezone.utc)
    store.update_case(cid, status="closed", data_patch={"closure": {"at": now.isoformat()}})
    assert store.purge_closed_cases(7, now=now) == []
    assert store.get_tell_thread(tid)
    store.purge_closed_cases(7, now=now + timedelta(days=8))
    assert not store.get_case(cid) and not store.get_tell_thread(tid)
    with store.connect() as conn:
        assert not conn.execute("SELECT 1 FROM tell_messages WHERE thread_id=?", (tid,)).fetchone()
    assert store.get_tell_thread(unsent) and store.get_tell_thread(active)
    assert store.verify_audit()["ok"]


def test_draft_only_and_prompt_scope(store, monkeypatch):
    store.add_provider({"name": "local fixture", "kind": "openai", "model": "fixture",
                        "is_default": True, "base_url": "https://example.invalid"})
    prompts = []

    def reply(self, provider, system, user, **kwargs):
        prompts.append(user)
        return {"answer": f"Check {first} and {last}.", "uncertainty": first, "citations": [first, last]}, {}

    monkeypatch.setattr(Workflow, "_llm_json", reply)
    tid = draft(store)
    tell_chat.post_message(store, tid, {"text": "Marker OBS789", "ask_model": False}, "ana")
    cid = tell_chat.send_report(store, tid, {"title": "Observation"}, "ana")["id"]
    assert not prompts
    ids = [store.add_evidence(cid, kind="query", title=f"Sample {i}", source="fixture",
                              executed_at=f"2026-01-01T10:{i:02d}:00Z", rows=[{"value": i}])["id"]
           for i in range(31)]
    first, last = ids[0], ids[-1]
    result = services.ask_case(store, cid, {"question": "What was reported?"}, "ana")
    assert len(prompts) == 1 and "OBS789" in prompts[0]
    assert first not in prompts[0] and last in prompts[0]
    assert result["qa"]["citations"] == [last] and result["dropped_citations"] == [first]
    assert result["qa"]["corrections"]
    assert first not in result["qa"]["answer"] and first not in result["qa"]["uncertainty"]
    assert last in result["qa"]["answer"]


def test_graph_uses_recorded_relationships(store):
    cid = tell_chat.send_report(store, draft(store), {"text": "Test report"}, "ana")["id"]
    a, b = [store.add_evidence(cid, kind="query", title=t, source="fixture", rows=[{"n": t}])["id"]
            for t in ("a", "b")]
    finding = {"id": "F1", "finding_id": "FND-1", "status": "suspected", "title": "Observation",
               "evidence_ids": [a], "counter_evidence_ids": [b]}
    store.update_case(cid, data_patch={"findings": [finding]})
    store.add_detection({"case_id": cid, "title": "Unlinked", "type": "scheduled_search"})
    edges = services.case_graph(store, cid)["edges"]
    assert {"from": "ev:" + a, "to": "f:FND-1", "relation": "supports"} in edges
    assert {"from": "ev:" + b, "to": "f:FND-1", "relation": "contradicts"} in edges
    assert not any(e["relation"] == "leads_to_detection" for e in edges)
    assert Workflow._infer_detection_sources({"title": "F1"}, [finding]) == []
    assert Workflow._infer_detection_sources({"source_finding_ids": ["F1"]}, [finding]) == ["FND-1"]


def test_dashboard_prioritizes_work_and_explicit_actions(client):
    page = client.get("/").text
    assert page.index('id="attention"') < page.index("Workspace setup")
    assert 'id="closeNav"' in page and "rail-tagline" not in page
    assert 'id="attnError"' in page
    intake = client.get("/tell").text
    assert intake.index('id="tellSave"') < intake.index('id="tellSend"') < intake.index('id="tellSubmit"')
    assert "Ask model" in intake and "Save draft" in intake


def test_rows_counted_once_when_capped_and_fitted():
    from app.prompts import fit_evidence

    evidence = [{"evidence_id": "EV-1", "rows_before_cap": 5, "rows": [{"n": i} for i in range(10)]}]
    for budget in (240, 30000):
        visible, missing = fit_evidence(evidence, budget)
        assert missing == visible[0]["rows_omitted"] == 15 - len(visible[0]["rows"])


def test_draft_title_and_conflicting_retries(store):
    body = {"title": "Synthetic report 72", "asset_scope": "Host 1"}
    tid = tell_chat.create_thread(store, body, "ana")["thread"]["id"]
    assert body["title"] not in str(store.list_audit())
    sent = {**body, "text": "Test observation"}
    cid = tell_chat.send_report(store, tid, sent, "ana")["id"]
    assert tell_chat.send_report(store, tid, sent, "ana")["id"] == cid
    for changes in ({"title": "Other title"}, {"asset_scope": "Host 2"}):
        with pytest.raises(services.ServiceError, match="Already reported"):
            tell_chat.send_report(store, tid, {**sent, **changes}, "ana")
    assert len(store.list_cases()) == 1


def test_search_close_event_does_not_cancel_a_reopened_search():
    from pathlib import Path
    js = (Path(__file__).resolve().parent.parent / "app" / "static" / "app.js").read_text("utf-8")
    assert "pal.addEventListener('close', () => { if (!pal.open)" in js
