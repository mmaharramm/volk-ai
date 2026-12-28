"""A shortened list looks like a complete one. Volk keeps all of it, refuses it, or says what is missing."""
from __future__ import annotations

import pytest

from app import services
from app.workflow import Workflow
from tests.test_audit_02 import CHOICE, Q, finding, hunt, searched
from tests.test_review_findings import ATTACK
from tests.test_safety_answers import ScriptedLLM, setup_case
from tests.test_safety_critic import f
from tests.test_safety_round2 import rows_result


@pytest.mark.parametrize("count,kept", [(45, 45), (510, 500)])
def test_an_ai_finding_keeps_every_computer_up_to_the_incident(store, monkeypatch, count, kept):
    hosts = [{"type": "host", "value": f"PC-{i}"} for i in range(count)]
    llm = ScriptedLLM(lambda ids: {"findings": [f(ids[-1:], "suspected", "high", title="Odd shell", entities=hosts)], "outcome_recommendation": "suspicious"})
    case = setup_case(store, monkeypatch, llm, [rows_result([{"DeviceName": "PC-1", "ProcessCommandLine": "cmd"}])])
    out = Workflow(store).run_case(case["id"])
    assert len(out["case"]["data"]["findings"][0]["entities"]) == len(store.list_case_findings(case["id"])[0]["entities"]) == kept
    assert any(f"names {count - kept} more" in w for w in out["warnings"]) is (count > kept)
    inc = services.escalate_hunt(store, case["id"], {"severity": "high"}, "ana")
    assert len(inc["data"]["affected_assets"]) == len(store.list_case_findings(inc["id"])[0]["entities"]) == kept


def test_too_much_is_refused_and_not_shortened(store, monkeypatch):
    cid, ev = searched(store, monkeypatch)
    many = [store.add_evidence(cid, kind="query", title="q", source="S", rows=[{"a": 1}])["id"] for _ in range(51)]
    body = {"title": "t", "severity": "low", "description": "d"}
    with pytest.raises(services.ServiceError, match="50 evidence records"):
        services.record_finding(store, cid, {**body, "evidence": [{"evidence_id": e} for e in many]}, "ana")
    with pytest.raises(services.ServiceError, match="techniques are too many"):
        services.update_case_fields(store, cid, {"technique_ids": [f"T1{i:03d}" for i in (3, 5, 7, 12, 16, 18, 20, 21, 27, 33, 36, 37, 39, 40, 46, 47)]}, "ana")
    finding(store, cid, [ev["id"]])
    iid = services.escalate_hunt(store, cid, CHOICE, "ana")["id"]
    with pytest.raises(services.ServiceError, match="31 actions"):
        services.record_plan(store, iid, {"text": "Clean everything up.", "actions": [{"action": f"Step {i}"} for i in range(31)]}, "ana")
    assert not (store.get_case(iid)["data"].get("response_plan") or {}).get("actions") and not store.get_case(cid)["data"].get("manual_plan")


def test_a_question_names_what_the_ai_did_not_read(store, monkeypatch):
    cid = hunt(store)
    store.add_evidence(cid, kind="query", title="First, with the attack", source="S", query_text=Q, rows=[{"DeviceName": "PC-1", "ProcessCommandLine": f"svc {i}"} for i in range(60)] + [{"DeviceName": "FIN-9", "ProcessCommandLine": ATTACK}],
                       executed_at="2026-01-01T00:00:00+00:00")
    for i in range(40):
        store.add_evidence(cid, kind="query", title=f"Search {i}", source="S", query_text=Q, rows=[{"DeviceName": "PC-1"}], executed_at=f"2026-02-01T00:{i:02d}:00+00:00")
    store.add_provider({"name": "P", "kind": "openai", "model": "m", "base_url": "http://127.0.0.1:9", "api_key": "x", "enabled": True, "is_default": True})
    sent = []

    def answer(self, provider, system, user, **_):
        sent.append(user)
        return {"answer": "See the evidence.", "citations": [], "uncertainty": ""}, {}
    monkeypatch.setattr(Workflow, "_llm_json", answer)
    qa = services.ask_case(store, cid, {"question": "What happened?"}, "ana")["qa"]
    assert "read 30 of 41 evidence records" in qa["not_read"] and qa["uncertainty"].startswith(qa["not_read"])
    assert qa["not_read"] in sent[0] and "First, with the attack" in sent[0] and "sekurlsa" in sent[0] and "Search 39" in sent[0] and '"Search 0"' not in sent[0]
    assert '"rows_stored": 61' in sent[0]
