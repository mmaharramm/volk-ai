"""Wherever a conclusion leaves the case page, Volk's own answer about the all-clear goes with it."""
from __future__ import annotations

import json

import pytest

from app import services
from app.notify import build_event_payload

QUERY = {"queries": [{"evidence_id": "EV-1", "title": "q"}], "last_run_outcome": "completed", "assurance": {"can_conclude_clear": False, "reasons": ["Host SECRET-7 was not checked."]},
         "source_checks": {"EV-1": {"checks": [{"name": "scope", "label": "x", "status": "pass", "detail": "d", "until": "2026-12-26T09:45:00+00:00"}]}}}


def _case(store, outcome="", **data):
    case = store.create_case("hunt", "Hunt", {**QUERY, **data}, phase="reporting")
    if outcome:
        store.update_case(case["id"], outcome=outcome)
    return store.get_case(case["id"])


@pytest.mark.parametrize("outcome,verdict,said", [("", "no", "Assessment: Inconclusive, limitations remain. Assessed through 2026-12-26 09:45 UTC."), ("benign_explained", "person", "Assessment: Decided by a person, not supported by Volk's checks.")])
def test_a_message_says_whether_the_all_clear_is_justified(store, outcome, verdict, said):
    out = build_event_payload(store, "case.closed", _case(store, outcome), {"actor": "ana", "decision": "approve"})
    assert out["all_clear"]["verdict"] == verdict and out["all_clear"]["covers_until"].startswith("2026-12-26T09:45")
    assert said in out["message"]
    assert "SECRET-7" not in json.dumps(out)  # metadata only


def test_a_threat_is_not_hidden_by_a_closed_case(store):
    out = build_event_payload(store, "case.closed", _case(store, "probable_malicious"))
    assert out["all_clear"]["verdict"] == "threat" and "Assessment: Threat confirmed." in out["message"]


def test_a_message_without_a_case_makes_no_claim(store):
    out = build_event_payload(store, "run.failed", None, {"case_id": "X"})
    assert "all_clear" not in out


def test_an_answer_about_a_case_comes_with_volks_own_verdict(store, monkeypatch):
    from test_safety_round2 import ask_case_setup
    cid, ev = ask_case_setup(store, monkeypatch, lambda user: {"answer": "There are no signs of an attack.", "citations": []})
    out = services.ask_case(store, cid, {"question": "Are we safe?"}, "ana")
    assert out["all_clear"]["verdict"] != "supported" and out["all_clear"]["label"] == "Not assessed"
    assert store.get_case(cid)["data"]["qa"][0]["all_clear"] == out["all_clear"]  # what it was when somebody asked


def test_the_list_of_answers_shows_the_verdict_of_today(store):
    from app.main import create_app
    from fastapi.testclient import TestClient
    case = _case(store)
    assert TestClient(create_app(store)).get(f"/api/cases/{case['id']}/qa").json()["all_clear"]["verdict"] == "no"


def test_every_reader_gets_the_limitations(store):
    from app.reports import assessment
    case = _case(store)
    assert {tuple(assessment(case, [], a)["not_seen"]) for a in ("analyst", "lead", "manager", "executive")} == {("Host SECRET-7 was not checked.",)}


def _finding(store, case, title, severity, status="confirmed", disposition=None):
    with store.connect() as conn:
        conn.execute("INSERT INTO findings(id, case_id, title, severity, ai_status, human_disposition, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                     (f"FND-{title}", case["id"], title, severity, status, disposition, "2026-12-26T09:00:00Z", "2026-12-26T09:00:00Z"))


def test_undecided_findings_need_attention_and_urgent_ones_come_first(store):
    case = _case(store)
    _finding(store, case, "low", "low")
    _finding(store, case, "web shell", "critical")
    _finding(store, case, "open question", "high", status="inconclusive")
    _finding(store, case, "decided", "critical", disposition="true_positive")
    _finding(store, case, "ruled out", "high", status="ruled_out")
    store.add_detection({"case_id": case["id"], "title": "Draft rule", "type": "scheduled_search", "status": "draft"})
    out = services.attention_summary(store)
    assert [f["title"] for f in out["undecided_findings"]] == ["web shell", "open question"]
    assert out["counts"]["undecided_findings"] == 2 and out["counts"]["total"] == len(out["items"])
    kinds = [(i["kind"], i["title"]) for i in out["items"]]
    assert kinds[0] == ("undecided_findings", "web shell") and kinds.index(("undecided_findings", "open question")) < kinds.index(("detections_awaiting_review", "Draft rule"))
