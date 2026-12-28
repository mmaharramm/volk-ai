"""A report says what is true when it is read, and who said it."""
from __future__ import annotations

import json

import pytest
from test_without_ai import FINDING, _case, _ok, client  # noqa: F401

from app import services
from app.reports import build_report_payload


def _payload(store, cid, audience="manager"):
    return build_report_payload(store.get_case(cid), store.list_evidence(cid), store.list_detections(case_id=cid), audience)


def _record(client, cid, eid, **more):
    return _ok(client.post(f"/api/cases/{cid}/findings", json={**FINDING, "evidence": [{"evidence_id": eid}], **more}), 201)["finding"]


def test_counts_follow_the_case_not_the_day_of_the_report(client, store):
    cid, eid = _case(client, store)
    _ok(client.post(f"/api/cases/{cid}/report", json={}))
    assert "0 findings are recorded" in _payload(store, cid)["management"]["summary"]
    fid = _record(client, cid, eid)["id"]
    text = _payload(store, cid)["management"]["summary"]
    assert "1 finding is recorded, 1 of them open" in text and "0 findings" not in text
    services.triage_finding(store, fid, {"disposition": "false_positive", "reason": "IT task"}, "kim")
    text = _payload(store, cid)["management"]["summary"]
    assert "1 finding is recorded, 0 of them open" in text and "1 finding was dismissed by kim on 20" in text


def test_a_report_by_code_from_before_shows_no_old_counts(client, store):
    cid, eid = _case(client, store)
    _ok(client.post(f"/api/cases/{cid}/report", json={}))
    report = store.get_case(cid)["data"]["report"]
    store.update_case(cid, data_patch={"report": {**report, "executive_summary": "7 searches are stored in this case. 0 findings are recorded, 0 of them open."}})
    _record(client, cid, eid)
    assert "7 searches" not in json.dumps(_payload(store, cid))


def test_ai_text_older_than_a_decision_says_so(client, store):
    cid, eid = _case(client, store)
    store.update_case(cid, data_patch={"report": {"executive_summary": "The server was compromised.", "technical_summary": "t", "generated_at": "2020-01-01T00:00:00Z"}})
    assert "before the latest" not in _payload(store, cid, "analyst")["ai_description_source"]
    _record(client, cid, eid)
    assert "before the latest finding or decision" in _payload(store, cid, "analyst")["ai_description_source"]


def test_a_persons_finding_waits_for_a_decision(client, store):
    cid, eid = _case(client, store)
    _record(client, cid, eid)
    text = _payload(store, cid)["management"]["summary"]
    assert "Decision pending." in text and "No analyst has confirmed" not in text


def test_managers_get_no_ai_paragraph_but_know_whose_steps_they_read(client, store):
    cid, eid = _case(client, store)
    _record(client, cid, eid)
    store.update_case(cid, data_patch={"report": {"executive_summary": "The hunt confirmed a break-in.", "recommendations": ["Search the mail logs."], "next_steps": []}, "impact": "Payments may stop."})
    m = _payload(store, cid)["management"]
    assert "confirmed a break-in" not in json.dumps(m) and m["impact"]["text"] == "Payments may stop."
    assert m["next_steps_heading"] == "Next steps suggested by the AI" and m["next_steps"] == ["Search the mail logs."]
    assert "confirmed a break-in" in _payload(store, cid, "analyst")["ai_description"]


def test_searches_by_hand_are_named(client, store):
    cid, _ = _case(client, store)
    m = _payload(store, cid)["management"]
    said = "The searches were run by hand and Volk has not validated them."
    assert m["facts"][0]["value"] == f"Not assessed. {said}" and said in m["limitations"]


def test_severity_comes_from_the_findings_until_somebody_sets_it(client, store):
    cid, eid = _case(client, store)
    store.update_case(cid, severity=None)
    _record(client, cid, eid)
    _record(client, cid, eid, title="Another", severity="low")
    assert _payload(store, cid)["severity_label"] == "High (from findings)"
    store.update_case(cid, severity="low")
    assert _payload(store, cid)["severity_label"] == "Low"


@pytest.mark.parametrize("hosts", [["FIN-1", 1], [None], [{"a": 1}], "FIN-1"])
def test_computer_names_are_text(client, store, hosts):
    cid, eid = _case(client, store)
    out = client.post(f"/api/cases/{cid}/findings", json={**FINDING, "hosts": hosts, "evidence": [{"evidence_id": eid}]})
    assert out.status_code == 400 and "hosts" in out.json()["error"].lower() and store.list_case_findings(cid) == []


def _incident(store):
    case = store.create_case("incident", "I", {}, phase="triage")
    ev = store.add_evidence(case["id"], kind="query", title="T", source="S", query_text="q", rows=[{"a": "b"}], row_count=1)
    return case["id"], ev["id"]


def test_managers_see_the_recommended_response_actions(client, store):
    cid, eid = _incident(store)
    _record(client, cid, eid)
    store.update_case(cid, data_patch={"response_plan": {"actions": [{"action": "isolate_host", "target": "FIN-SRV-1", "executed": True}]}})
    _ok(client.post(f"/api/cases/{cid}/plan", json={"text": "Isolate and clean.", "actions": [{"action": "Remove the task", "target": "FIN-SRV-1"}]}))
    m = _payload(store, cid, "executive")["management"]
    assert m["actions"] == [{"text": "Isolate host: FIN-SRV-1", "by": "AI"}, {"text": "Remove the task: FIN-SRV-1", "by": "analyst"}]
    assert m["actions_note"] == "Volk has carried out none of these actions."
    text = client.get(f"/api/cases/{cid}/report?format=md&audience=manager").text
    assert "Isolate host: FIN-SRV-1 (suggested by the AI)" in text and m["actions_note"] in text


def test_ai_actions_disappear_with_the_threat(client, store):
    cid, eid = _incident(store)
    fid = _record(client, cid, eid)["id"]
    store.update_case(cid, data_patch={"response_plan": {"actions": [{"action": "isolate_host", "target": "FIN-SRV-1"}]}})
    services.triage_finding(store, fid, {"disposition": "false_positive", "reason": "IT task"}, "kim")
    assert _payload(store, cid)["management"]["actions"] == []


def test_an_ai_run_keeps_the_actions_of_a_person(client, store, monkeypatch):
    from app.providers import LLMResponse
    from app.workflow import Workflow
    from offline.seed import add_stand_ins
    add_stand_ins(store)
    cid, _ = _incident(store)
    _ok(client.post(f"/api/cases/{cid}/plan", json={"text": "Isolate and clean.", "actions": [{"action": "Remove the task", "target": "FIN-SRV-1"}]}))

    class Model:
        def complete(self, system, user, *, max_tokens=None):
            out = {"plan_summary": "p", "queries": [{"title": "Q", "query": "#event_simpleName=ProcessRollup2 | head(2)", "language": "crowdstrike_cql"}], "outcome_recommendation": "inconclusive", "findings": [],
                   "response_plan": {"actions": [{"action": "isolate_host", "target": "X"}]}, "executive_summary": "x", "technical_summary": "x", "customer_notice": "x", "objections": [], "missing_queries": []}
            return LLMResponse(text=json.dumps(out), model="m", usage={"input_tokens": 1, "output_tokens": 1})
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: Model())
    pid = store.add_provider({"name": "M", "kind": "openai", "model": "m", "api_key": "test", "is_default": False, "config": {}})
    for _ in range(2):
        Workflow(store).run_case(cid, provider_id=pid)
    actions = store.get_case(cid)["data"]["response_plan"]["actions"]
    assert [a["action"] for a in actions if a.get("source") == "analyst"] == ["Remove the task"] and len(actions) == 2


@pytest.mark.parametrize("audience", ["manager", "executive"])
def test_the_case_page_always_has_the_full_assessment(client, store, monkeypatch, audience):
    cid, _ = _case(client, store)
    seen = {}
    from starlette.templating import Jinja2Templates
    real = Jinja2Templates.TemplateResponse

    def spy(self, request, name, context=None, *a, **k):
        seen.update(context or {})
        return real(self, request, name, context, *a, **k)
    monkeypatch.setattr(Jinja2Templates, "TemplateResponse", spy)
    store.update_case(cid, data_patch={"queries": [{"title": "Not run", "query": "q", "status": "blocked"}]})
    client.get(f"/hunts/{cid}?audience={audience}")
    assert seen["all_clear"]["not_run"] and not seen["report"]["all_clear"]["not_run"]


def test_detections_come_in_pages_without_the_rule(client, store):
    cid, _ = _case(client, store)
    ids = [store.add_detection({"case_id": cid, "type": "scheduled_search", "title": f"Rule {i:03}", "rule_text": "SECRET-RULE", "status": "draft" if i % 2 else "in_review"})["id"] for i in range(60)]
    out = _ok(client.get("/api/detections?page_size=25&page=3"))
    assert (out["total"], out["pages"], len(out["detections"])) == (60, 3, 10) and "SECRET-RULE" not in json.dumps(out)
    assert out["detections"][0]["case_title"] and out["detections"][0]["case_kind"] == "hunt"
    pages = [d["id"] for n in (1, 2, 3) for d in _ok(client.get(f"/api/detections?page_size=25&page={n}"))["detections"]]
    assert sorted(pages) == sorted(ids)
    assert _ok(client.get("/api/detections?status=draft"))["total"] == 30 and _ok(client.get("/api/detections?q=rule 00"))["total"] == 10
    assert _ok(client.get("/api/detections?q=%25"))["total"] == 0
    one = _ok(client.get(f"/api/detections/{ids[0]}"))["detection"]
    assert one["rule_text"] == "SECRET-RULE" and one["case_title"] and client.get("/api/detections/DET-NONE").status_code == 404
    assert client.get("/detections").status_code == 200


def test_an_old_business_impact_is_left_out_for_managers(client, store):
    cid, eid = _case(client, store)
    store.update_case(cid, data_patch={"impact": "Confirmed code execution on a workstation.", "report": {"executive_summary": "x", "generated_at": "2020-01-01T00:00:00Z"}})
    _record(client, cid, eid)
    m = _payload(store, cid)["management"]
    note = "The business impact has not been reassessed since the latest decision."
    assert m["impact"] is None and m["impact_note"] == note
    text = client.get(f"/api/cases/{cid}/report?format=md&audience=manager").text
    assert note in text and "Confirmed code execution" not in text
    assert "Confirmed code execution" in client.get(f"/api/cases/{cid}/report?format=md&audience=analyst").text


@pytest.mark.parametrize("target,shown", [
    ("cdn-sync-update.com", "cdn-sync-update[.]com"), ("https://evil-update.com/a.php", "hxxps://evil-update[.]com/a[.]php"), ("203.0.113.7", "203[.]0[.]113[.]7"),
    ("evil[.]com", "evil[.]com"), ("invoice.exe", "invoice.exe"), ("FIN-SRV-1.corp.local", "FIN-SRV-1.corp.local"), ("j.miller", "j.miller"),
])
def test_no_address_in_a_report_can_be_clicked(client, store, target, shown):
    cid, eid = _incident(store)
    _record(client, cid, eid, title=f"Contact with {target} seen")
    store.update_case(cid, data_patch={"response_plan": {"actions": [{"action": "block_it", "target": target}]}, "impact": f"Data went to {target}, perhaps."})
    m = _payload(store, cid)["management"]
    assert m["actions"][0]["text"] == f"Block it: {shown}"
    for audience in ("manager", "executive", "analyst"):
        text = client.get(f"/api/cases/{cid}/report?format=md&audience={audience}").text
        assert f": {shown}" in text.replace("`", "") or audience == "analyst"
        if shown != target:
            assert target not in text, audience


@pytest.mark.parametrize("field", ["process.name", "host.name", "user.name", "process.parent.name", "user.id", "agent.id", "user.email", "dns.question.name"])
def test_field_names_are_not_addresses(field):
    from app.iocs import defang_text
    assert defang_text(f"Alert when {field} is new.") == f"Alert when {field} is new."
    assert defang_text(f"Contact with evil.{field} seen") != f"Contact with evil.{field} seen"


def test_a_blocked_file_can_be_recognised(client, store):
    cid, eid = _incident(store)
    _record(client, cid, eid)
    store.update_case(cid, data_patch={"response_plan": {"actions": [{"action": "block_hash", "target": "8f14e45fceea167a5a36dedd4bea2543c0f4f7a4f1c7b1e2c9e1e6d1a2b3c4d5"}]}})
    assert _payload(store, cid)["management"]["actions"][0]["text"] == "Block hash: 8f14e45fceea…"
