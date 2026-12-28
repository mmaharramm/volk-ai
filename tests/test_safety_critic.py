"""Ways to a false all-clear that an independent review found. None of them may end as "benign"."""
from __future__ import annotations

import json

import pytest

from app import assurance, services
from app.attack import check_techniques
from app.connectors import DefenderConnector
from app.coverage import derive_coverage_rows
from app.reports import build_report_payload, render_markdown
from app.workflow import Workflow
from datetime import timedelta
from tests.test_safety_answers import ROWS, ScriptedLLM, all_clear, setup_case
from tests.test_safety_round2 import finding, rows_result

pytestmark = pytest.mark.usefixtures("sources_proven")

TOOL = [{"DeviceName": "A", "FileName": "tool.exe"}]


def run(store, monkeypatch, analysis, rows=TOOL, query="DeviceProcessEvents | where Step == {i}", queries=2):
    case = setup_case(store, monkeypatch, ScriptedLLM(analysis, queries=queries, query=query), [rows_result(rows)])
    return Workflow(store).run_case(case["id"])["case"]["data"]


def f(ids, status, severity, n=1, **extra):
    return {"id": f"F{n}", "title": f"Finding {n}", "severity": severity, "confidence": "high", "status": status, "summary": "s", "evidence_ids": ids, **extra}


def benign(*findings, **extra):
    return {"findings": list(findings), "outcome_recommendation": "benign_explained", "severity_recommendation": "info", **extra}


CONTRADICTIONS = {
    "confirmed medium": lambda ids: benign(f(ids, "confirmed", "medium")),
    "three suspected mediums": lambda ids: benign(*(f(ids, "suspected", "medium", n) for n in (1, 2, 3))),
    "suspected low": lambda ids: benign(f(ids, "suspected", "low")),
    "inconclusive critical": lambda ids: benign(f(ids, "inconclusive", "critical"), f(ids, "ruled_out", "info", 2)),
    "critical ruled out without a quote": lambda ids: benign(f(ids, "ruled_out", "critical")),
    "one result never explained": lambda ids: benign(f(ids[:1], "ruled_out", "info")),
    "gap named by the model": lambda ids: benign(f(ids, "ruled_out", "info"), coverage_gaps=[{"data_source": "Sysmon", "gap": "not collected"}]),
    "gap under another key": lambda ids: benign(f(ids, "ruled_out", "info"), visibility_gaps=[{"data_source": "Sysmon", "gap": "not collected"}]),
}


@pytest.mark.parametrize("name", CONTRADICTIONS)
def test_contradicting_analysis_is_never_benign(store, monkeypatch, name):
    data = run(store, monkeypatch, CONTRADICTIONS[name])
    assert data["outcome_recommendation"] == "inconclusive"
    assert data["assurance"]["can_conclude_clear"] is False and data["assurance"]["reasons"]
    assert "No threat" not in json.dumps(data["report"])


def test_fully_explained_case_can_still_be_benign(store, monkeypatch):
    """The rules must not make a clear verdict impossible."""
    assert run(store, monkeypatch, all_clear)["outcome_recommendation"] == "benign_explained"


@pytest.mark.parametrize("query,rows", [
    ("print x=1", [{"x": 1}]),
    ("datatable(a:string)['ok']", [{"a": "ok"}]),
    ("let T = datatable(a:string)['ok']; T | where a == 'ok'", [{"a": "ok"}]),
    ("DeviceInfo", [{"error": "access denied"}]),
    ("union isfuzzy=true NoSuchTable, DeviceInfo", ROWS),
    ("DeviceProcessEvents | summarize hits=countif(FileName=='x'), total=count()", [{"hits": 0, "total": 90000}]),
    ("union withsource=T A,B | summarize c=count() by T", [{"T": "DeviceProcessEvents", "c": 0}, {"T": "DeviceInfo", "c": 5}]),
    ("T | make-series n=count() on Timestamp step 1d", [{"n": [0, 0, 0], "Timestamp": ["a", "b", "c"]}]),
    ("T | summarize make_set(FileName)", [{"set_FileName": "[]"}]),
    ("T | summarize avg(x)", [{"avg_x": "NaN"}]),
    ("let n=10; T | take n", ROWS * 10),
    ("T | take toint(10)", ROWS * 10),
    ("search index=main | head 10", ROWS * 10),
    ("search index=main | head", ROWS * 10),
])
def test_result_that_proves_nothing_is_never_benign(store, monkeypatch, query, rows):
    data = run(store, monkeypatch, all_clear, rows=rows, query=query, queries=1)
    assert data.get("outcome_recommendation") != "benign_explained"
    assert data["assurance"]["can_conclude_clear"] is False


@pytest.mark.parametrize("query,rows", [
    ("let n=100; DeviceProcessEvents | take n", ROWS), ("let T = DeviceProcessEvents; T | where 1 == 1", ROWS),
    ("print x=1 | union DeviceProcessEvents", ROWS), ("T | summarize count() by DeviceName", [{"DeviceName": "FIN-1", "count_": 4}]),
])
def test_sound_queries_are_not_flagged(query, rows):
    ev = {"id": "EV-1", "kind": "query", "query_text": query, "rows": rows, "row_count": len(rows)}
    assert assurance.assess([ev], [{}], [])["reasons"] == []


@pytest.mark.parametrize("query,limited", [
    ("T | where Timestamp > ago(1h)", True), ("let t=ago(1h); T | where Timestamp > t", True),
    ("T | where Timestamp between (datetime(2026-12-01) .. datetime(2026-12-02))", True),
    ("T | where Timestamp > now() - 1h", True), ("T | where Timestamp > startofday(now())", True),
    ("T | where Timestamp > ago(1.5h)", True), ("T | where Timestamp > ago(7d)", False), ("T | where FileName == 'x'", False),
])
def test_defender_time_filters_inside_the_query(query, limited):
    conn = DefenderConnector({"kind": "defender", "read_only": True, "secret": {}, "config": {}})
    assert bool(conn._limitations(query, timedelta(days=7))) is limited


@pytest.mark.parametrize("notice", [
    "We found no evidence of attacker activity.", "No malware detected.", "The environment is not at risk.", "There is no sign of an attacker.",
    "Everything checked out fine; you can close the ticket.", "The alert was a false positive.", "Keine Bedrohung gefunden. Ihre Systeme sind sicher.",
])
def test_customers_only_get_the_fixed_statement(notice):
    report = {"customer_notice": notice, "executive_summary": "x"}
    assurance.enforce_on_report(report, {"can_conclude_clear": False, "reasons": ["r"]}, "inconclusive")
    assert notice not in report["customer_notice"] and "not finished" in report["customer_notice"]


# ------------------------------------------------------------------ remaining brief items
def test_made_up_technique_ids_are_removed(store, monkeypatch):
    assert check_techniques(["t1059.001", "T9999.999", "T1574.002", "PowerShell"]) == (["T1059.001", "T1574.001"], ["T9999.999", "POWERSHELL"])
    data = run(store, monkeypatch, lambda ids: benign(f(ids, "suspected", "high", technique_ids=["T9999.999", "T1059.001"])))
    assert data["findings"][0]["technique_ids"] == ["T1059.001"]
    with pytest.raises(services.ServiceError, match="T9999.999"):
        services._parse_technique_ids("T1059.001, T9999.999")


def test_confirmed_needs_a_quote(store, monkeypatch):
    data = run(store, monkeypatch, lambda ids: {"findings": [f(ids, "confirmed", "high")], "outcome_recommendation": "probable_malicious"})
    assert data["findings"][0]["status"] == "suspected"


def test_missing_finding_names_the_run(store, monkeypatch):
    llm = ScriptedLLM(lambda ids: {"findings": [finding(ids)], "outcome_recommendation": "escalated"})
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    Workflow(store).run_case(case["id"])
    llm.analysis = all_clear
    out = Workflow(store).run_case(case["id"])
    old = next(x for x in out["case"]["data"]["findings"] if x.get("carried_over"))
    assert old["not_reproduced_in"] == out["run_id"] and any(f"not reproduced in run {out['run_id']}" in w for w in out["warnings"])
    assert out["case"]["data"]["outcome_recommendation"] == "inconclusive"


def test_cleared_decision_stays_visible(store, monkeypatch):
    first = lambda ids: {"findings": [f(ids, "suspected", "medium", title="Odd login")], "outcome_recommendation": "suspicious"}
    llm = ScriptedLLM(first)
    case = setup_case(store, monkeypatch, llm, [rows_result([{"RemoteIP": "10.0.0.5"}])])
    Workflow(store).run_case(case["id"])
    fid = store.list_case_findings(case["id"])[0]["id"]
    services.triage_finding(store, fid, {"disposition": "false_positive", "reason": "Backup job"}, "ana")
    setup_case(store, monkeypatch, llm, [rows_result([{"RemoteIP": "185.220.101.42"}])])
    data = Workflow(store).run_case(case["id"])["case"]["data"]
    again = next(x for x in data["findings"] if x["finding_id"] == fid)
    assert not again.get("human_disposition")
    assert again["previous_triage"]["reason"] == "Backup job" and again["previous_triage"]["reopened_because"]


def test_resolved_findings_stop_blocking_benign(store):
    data = {"assurance": {"can_conclude_clear": False, "reasons": ["A finding is still open."], "finding_reasons": ["A finding is still open."]},
            "findings": [{"title": "x", "status": "suspected", "severity": "high", "human_disposition": "false_positive"}]}
    assert services._check_benign({"data": data}, "benign_explained", {"note": "Backup job"}, "ana") is None
    del data["findings"][0]["human_disposition"]
    with pytest.raises(services.ServiceError, match="still open"):
        services._check_benign({"data": data}, "benign_explained", {"note": "Backup job"}, "ana")


def test_override_is_shown_in_every_report(store):
    case = store.create_case("hunt", "H", {"outcome_override": {"by": "ana", "at": "2026-12-25T10:00:00", "note": "Ticket 4711", "reasons": ["No telemetry query ran."]}}, phase="report")
    for audience in ("analyst", "manager", "executive"):
        text = render_markdown(build_report_payload(case, [], [], audience))
        assert "do not support" in text and "ana" in text and "Ticket 4711" in text and "No telemetry query ran." in text


def test_coverage_comes_from_queries_not_from_claims():
    def ev(eid, rows, **extra):
        return {"id": eid, "kind": "query", "source": "Defender", "query_text": "T", "rows": rows, "row_count": len(rows), "params": {"hypothesis_id": "H1"}, **extra}
    claim = [{"id": "F1", "status": "confirmed", "technique_ids": ["T1059.001"], "evidence_ids": ["EV-1"]}]
    status = lambda **kw: {r["technique"]: r["status"] for r in derive_coverage_rows(claim, [], **kw)}
    assert status() == {"T1059.001": "blind"}
    from app.source_checks import NAMES
    passed = {"EV-1": {"checks": [{"name": n, "label": t, "status": "pass"} for n, t in NAMES.items() if n != "case"], "tests": [{"found": True, "detail": "The known test was found."}]}}
    assert status(evidence=[ev("EV-1", ROWS)], checks=passed) == {"T1059.001": "covered"}
    assert status(evidence=[ev("EV-1", ROWS)]) == {"T1059.001": "partial"}  # rows alone do not prove that the source shows the technique
    for name in ("fields", "scope", "receiving", "query", "source", "complete"):
        failed = {"EV-1": {"checks": [{**c, "status": "fail"} if c["name"] == name else c for c in passed["EV-1"]["checks"]]}}
        assert status(evidence=[ev("EV-1", ROWS)], checks=failed) == {"T1059.001": "partial"}, name
    assert status(evidence=[ev("EV-1", [])]) == {"T1059.001": "partial"}
    assert status(evidence=[ev("EV-1", ROWS, metadata={"complete": False})]) == {"T1059.001": "partial"}
    # A row from an earlier run is worked out again; an analyst's row is kept.
    old = {"technique": "T1059.001", "data_source": "Defender", "status": "covered", "source": "analysis"}
    assert status(evidence=[ev("EV-1", [])], existing=[old]) == {"T1059.001": "partial"}
    assert status(evidence=[ev("EV-1", [])], existing=[{**old, "source": "manual"}]) == {"T1059.001": "covered"}


def test_coverage_stored_by_an_older_version_is_not_taken_on_trust(store):
    from app.services import case_coverage, workspace_coverage
    row = {"technique": "T1053.005", "data_source": "Defender", "status": "covered", "reason": "1 query tested this.", "evidence_ids": ["EV-1"], "source": "analysis"}
    case = store.create_case("hunt", "H", {"hypothesis": "x", "coverage_rows": [row, {**row, "technique": "T1", "source": "manual"}]}, phase="report")
    assert [r["status"] for r in case_coverage(store, case["id"])["rows"]] == ["partial", "covered"]
    assert workspace_coverage(store)["counts"]["covered"] == 1  # only the row that a person set


def test_a_person_may_say_covered_but_the_missing_proof_is_shown(store):
    from app.services import case_coverage
    from app.source_checks import NAMES
    good = {"checks": [{"name": n, "label": t, "status": "pass"} for n, t in NAMES.items() if n != "case"], "tests": [{"found": True, "detail": "The known test was found."}]}
    bad = {"checks": [{**c, "status": "fail"} if c["name"] == "fields" else c for c in good["checks"]]}
    row = lambda tech, *ids: {"technique": tech, "data_source": "Defender", "status": "covered", "evidence_ids": list(ids), "source": "manual", "updated_by": "ben"}
    case = store.create_case("hunt", "H", {"hypothesis": "x", "source_checks": {"EV-1": good, "EV-2": bad}, "coverage_rows": [row("T1", "EV-1"), row("T2", "EV-2"), row("T3")]}, phase="report")
    rows = case_coverage(store, case["id"])["rows"]
    assert [r["status"] for r in rows] == ["covered"] * 3 and rows[0]["conflict"] == ""
    assert rows[1]["conflict"] == "Covered (set by ben). Volk's checks do not confirm this: a filtered field may hold no data."
    assert rows[2]["conflict"].endswith("no evidence was named.")
    from app.services import workspace_coverage
    everything = workspace_coverage(store)
    assert everything["counts"]["covered"] == 3 and everything["covered_not_confirmed"] == 2 and sum(bool(c["conflict"]) for r in everything["rows"] for c in r["cases"]) == 2
    assert "- Coverage of 2 techniques was confirmed by a person, not by Volk's checks." in render_markdown(build_report_payload(case, [], [], "manager"))
    text = render_markdown(build_report_payload(case, [], [], "analyst"))
    assert "Coverage that Volk could not confirm" in text and "T2, Defender: Covered (set by ben)" in text and "T1, Defender" not in text


@pytest.mark.parametrize("damaged", ["text", [1], None, 5, {"EV-1": "text"}, {"EV-1": None}, {"EV-1": {"checks": "text"}}, {"EV-1": {"checks": ["text", None]}}, {"EV-1": {"checks": [{}]}}])
def test_damaged_checks_never_mean_covered(store, damaged):
    from app.coverage import recheck
    row = {"technique": "T1", "data_source": "Defender", "status": "covered", "evidence_ids": ["EV-1"], "source": "analysis"}
    assert recheck([row], damaged)[0]["status"] == "partial"
    assert recheck([{**row, "source": "manual"}], damaged)[0]["conflict"]


@pytest.mark.parametrize("damaged", ["text", [1], {"EV-1": "text"}])
def test_a_case_with_damaged_checks_still_opens(client, store, damaged):
    case = store.create_case("hunt", "H", {"hypothesis": "x", "source_checks": damaged, "coverage_rows": [{"technique": "T1", "data_source": "D", "status": "covered", "evidence_ids": ["EV-1"], "source": "analysis"}]}, phase="report")
    for path in (f"/hunts/{case['id']}", f"/api/cases/{case['id']}/coverage", "/", *(f"/api/cases/{case['id']}/report?format=md&audience={a}" for a in ("analyst", "manager"))):
        assert client.get(path).status_code == 200, path
