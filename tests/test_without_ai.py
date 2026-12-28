"""An analyst can finish a case without an AI model: the provider is down, the budget is used up, or the AI missed the attack."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import assurance
from app.main import create_app
from app.workflow import Workflow

INTAKE = {"kind": "hunt", "title": "Scheduled tasks on servers", "hypothesis": "An adversary uses scheduled tasks to keep access to the finance servers after a first intrusion.",
          "disproving_condition": "No new task was created by an unknown account in the searched time.", "asset_scope": "FIN-SRV-*",
          "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 3, "detection_gap": 2}}
FINDING = {"title": "Unknown task on FIN-SRV-1", "severity": "high", "description": "The task starts a script from a public folder.", "hosts": ["FIN-SRV-1"]}


@pytest.fixture
def client(store):
    c = TestClient(create_app(store))
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies.get("volk_csrf")})
    return c


def _ok(response, status=200):
    assert response.status_code == status, response.text
    return response.json()


def _case(client, store):
    cid = _ok(client.post("/api/cases", json=INTAKE))["id"]
    ev = store.add_evidence(cid, kind="query", title="Tasks", source="S", query_text="q", row_count=2,
                            rows=[{"host": "FIN-SRV-2", "cmd": "backup.exe"}, {"host": "FIN-SRV-1", "cmd": "schtasks /create /tn upd /tr C:\\Users\\Public\\u.ps1"}])
    return cid, ev["id"]


def test_from_a_new_hunt_to_a_closed_incident_without_a_provider(client, store):
    assert store.list_providers() == []
    cid, eid = _case(client, store)
    _ok(client.post(f"/api/cases/{cid}/phase", json={}))
    assert client.post(f"/api/cases/{cid}/phase", json={}).status_code == 400  # a plan is needed
    _ok(client.post(f"/api/cases/{cid}/plan", json={"text": "List new tasks of the last 30 days, then check who created them."}))
    _ok(client.post(f"/api/cases/{cid}/phase", json={}))
    out = _ok(client.post(f"/api/cases/{cid}/findings", json={**FINDING, "evidence": [{"evidence_id": eid, "row_index": 1}]}), 201)["finding"]
    assert out["source"] == "analyst" and "schtasks" in out["evidence_quotes"][0]["quote"]
    said = assurance.statement(store.get_case(cid), store.list_evidence(cid))
    assert said["verdict"] == "threat" and said["label"] == "Threat suspected"
    iid = _ok(client.post(f"/api/cases/{cid}/escalate", json={"severity": "high", "note": "Unknown task"}))["incident_id"]
    assert store.list_case_findings(iid)[0]["source"] == "analyst"
    # The hunt
    _ok(client.post(f"/api/cases/{cid}/phase", json={}))
    _ok(client.post(f"/api/cases/{cid}/report", json={}))
    _ok(client.post(f"/api/cases/{cid}/close", json={"reason": "Checked by hand."}))
    # The incident
    _ok(client.post(f"/api/cases/{iid}/plan", json={"text": "Isolate, remove the task, reset the account.", "actions": [{"action": "Remove the task", "target": "FIN-SRV-1"}]}))
    for _ in range(6):
        if store.get_case(iid)["phase"] == "report":
            break
        _ok(client.post(f"/api/cases/{iid}/phase", json={}))
    _ok(client.post(f"/api/cases/{iid}/report", json={}))
    text = client.get(f"/api/cases/{iid}/report?format=md&audience=analyst").text
    assert "Unknown task on FIN-SRV-1" in text and "Recorded by" in text and "AI assessment" not in text
    _ok(client.post(f"/api/cases/{iid}/close", json={"reason": "Checked by hand.", "disposition": "contained"}))
    assert store.get_case(cid)["status"] == store.get_case(iid)["status"] == "closed" and store.list_runs() == []


@pytest.mark.parametrize("change,words", [
    ({"title": " "}, "title"), ({"severity": "huge"}, "severity"), ({"description": ""}, "description"), ({"evidence": []}, "evidence"),
    ({"evidence": [{"evidence_id": "EV-OTHER"}]}, "evidence"), ({"evidence": [{"row_index": 99}]}, "row"), ({"evidence": [{"row_index": "x"}]}, "row"), ({"evidence": "text"}, "evidence"),
])
def test_a_finding_needs_what_a_reader_needs(client, store, change, words):
    cid, eid = _case(client, store)
    body = {**FINDING, "evidence": [{"evidence_id": eid}], **change}
    if isinstance(body["evidence"], list):
        body["evidence"] = [{"evidence_id": eid, **e} for e in body["evidence"]]
    out = client.post(f"/api/cases/{cid}/findings", json=body)
    assert out.status_code == 400 and words in out.json()["error"].lower()
    assert store.list_case_findings(cid) == []


def test_closed_cases_stay_as_they_are(client, store):
    cid, eid = _case(client, store)
    store.update_case(cid, status="closed")
    for path, body in (("findings", {**FINDING, "evidence": [{"evidence_id": eid}]}), ("plan", {"text": "A plan for later."}), ("report", {})):
        assert client.post(f"/api/cases/{cid}/{path}", json=body).status_code == 409


@pytest.mark.parametrize("moment", ["before", "during"])
def test_an_ai_run_cannot_change_or_remove_a_persons_finding(client, store, monkeypatch, moment):
    from app.providers import LLMResponse
    from offline.seed import add_stand_ins
    add_stand_ins(store)
    cid, eid = _case(client, store)

    def record():
        return _ok(client.post(f"/api/cases/{cid}/findings", json={**FINDING, "evidence": [{"evidence_id": eid, "row_index": 1}]}), 201)["finding"]

    made = [record()] if moment == "before" else []

    class Model:
        def complete(self, system, user, *, max_tokens=None):
            if not made and store.count_evidence(cid) > 1:
                made.append(record())
            out = {"plan_summary": "p", "queries": [{"title": "Q", "query": "#event_simpleName=ProcessRollup2 | head(2)", "language": "crowdstrike_cql"}], "outcome_recommendation": "benign_explained",
                   "findings": [{"id": "F1", "title": FINDING["title"], "severity": "low", "status": "ruled_out", "summary": "Harmless.", "entities": [{"type": "host", "value": "FIN-SRV-1"}]}],
                   "executive_summary": "x", "technical_summary": "x", "customer_notice": "x", "objections": [], "missing_queries": []}
            return LLMResponse(text=json.dumps(out), model="m", usage={"input_tokens": 1, "output_tokens": 1})

    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: Model())
    pid = store.add_provider({"name": "M", "kind": "openai", "model": "m", "api_key": "test", "is_default": False, "config": {}})
    Workflow(store).run_case(cid, provider_id=pid)
    assert made
    stored = store.get_finding(made[0]["id"])
    assert (stored["severity"], stored["ai_status"], stored["source"], stored["not_reproduced_in"]) == ("high", "suspected", "analyst", "")
    inside = [f for f in store.get_case(cid)["data"]["findings"] if f.get("finding_id") == made[0]["id"]]
    assert len(inside) == 1 and inside[0]["severity"] == "high" and inside[0]["recorded_by"]
    assert assurance.statement(store.get_case(cid), store.list_evidence(cid))["verdict"] == "threat"
    ids = [f["id"] for f in store.get_case(cid)["data"]["findings"]]
    assert len(ids) == len(set(ids))



def test_a_report_by_code_never_sounds_like_an_all_clear(client, store):
    cid, _ = _case(client, store)
    _ok(client.post(f"/api/cases/{cid}/report", json={}))
    report = store.get_case(cid)["data"]["report"]
    assert "Volk's code" in report["technical_summary"] and not assurance._ALL_CLEAR_TEXT.search(json.dumps(report))
