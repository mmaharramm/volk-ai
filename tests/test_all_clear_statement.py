"""Every case and report says whether an all-clear is justified, and what could not be seen."""
from __future__ import annotations

import re

import pytest

from app import assurance
from app.reports import build_report_payload, render_markdown

CHECKS = [{"name": "query", "label": "Volk understands the whole query", "status": "pass", "detail": "ok"}, {"name": "scope", "label": "Hosts in scope appear in the source", "status": "fail", "detail": "No events from: dc-02."}]
EV = [{"id": "EV-1", "kind": "query", "title": "Encoded shell", "source": "Falcon", "row_count": 0, "params": {"time_range": "7d"}, "metadata": {"complete": True}, "query_text": "x"},
      {"id": "EV-0", "kind": "query", "title": "From an older run", "source": "Falcon", "row_count": 3, "params": {}, "metadata": {}, "query_text": "x"}]
DATA = {"assurance": {"can_conclude_clear": False, "reasons": ["No events from: dc-02."]}, "last_run_outcome": "complete", "findings": [], "coverage_gaps": [{"data_source": "Email", "gap": "Not connected."}],
        "queries": [{"title": "Encoded shell", "evidence_id": "EV-1"}, {"title": "DNS", "status": "blocked"}], "source_checks": {"EV-1": {"checks": CHECKS}},
        "challenge": {"missing_queries": [{"title": "Services", "query": "DeviceEvents | take 1", "why": "Persistence."}]}}
SUPPORTED = {"assurance": {"can_conclude_clear": True, "reasons": []}, "coverage_gaps": [], "challenge": {"status": "completed", "objections": []}, "outcome_recommendation": "benign_explained"}
BAD = [{"id": "F1", "title": "Beacon", "status": "confirmed", "severity": "critical"}]


def case(outcome=None, **data):
    return {"id": "HUNT-1", "kind": "hunt", "title": "T", "status": "open", "phase": "report", "severity": "low", "outcome": outcome, "data": {**DATA, **data}}


@pytest.mark.parametrize("args,data,verdict,words", [
    (None, {}, "no", "2 limitations remain"), (None, {"last_run_outcome": "no_data"}, "no", "returned no data"), (None, {"assurance": {}}, "unchecked", "run by hand and Volk has not validated"), (None, {"findings": BAD}, "threat", "1 finding that points to a threat is open"),
    ("escalated", {}, "threat", "was escalated"), ("benign_explained", {"outcome_override": {"by": "Kim", "reasons": []}}, "person", "Benign, recorded by Kim"), ("benign_explained", {}, "person", "Benign, recorded by a person"),
    (None, SUPPORTED, "supported", "The decision is yours"), ("benign_explained", {"findings": BAD, "outcome_override": {"by": "Kim"}}, "threat", "is open"),
])
def test_verdict(args, data, verdict, words):
    s = assurance.statement(case(args, **data), EV)
    assert s["verdict"] == verdict and words in f"{s['label']}. {s['headline']}"


def test_what_was_searched_and_what_is_missing():
    s = assurance.statement(case(), EV)
    assert [q["title"] for q in s["searched"]] == ["Encoded shell"] and s["not_run"] == [{"title": "DNS", "status": "blocked"}]
    assert s["not_seen"] == ["No events from: dc-02.", "Email: Not connected."] and len(s["next_steps"]) == 1 and "sensors" in s["next_steps"][0]


@pytest.mark.parametrize("audience", ["analyst", "lead", "manager", "executive"])
def test_every_reader_gets_the_same_answer(audience):
    text = render_markdown(build_report_payload(case(), EV, [], audience))
    assert "Inconclusive" in text and "Volk found no threat, but 2 limitations remain." in text
    assert "dc-02" in text and "Not connected" in text and ("DeviceEvents" in text) == (audience == "analyst")


def test_page_shows_it_before_and_after_a_run(csrf_client, demo_app):
    store = demo_app.state.store
    c = store.create_case("hunt", "New", {"hypothesis": "x"}, phase="intake")
    assert "No AI run has finished" in csrf_client.get(f"/hunts/{c['id']}").text
    store.update_case(c["id"], data_patch={k: v for k, v in DATA.items() if k != "source_checks"} | {"coverage_gaps": [{"data_source": "<b>x</b>", "gap": "g"}]})
    page = csrf_client.get(f"/hunts/{c['id']}").text
    assert "Volk found no threat, but" in page and "&lt;b&gt;x&lt;/b&gt;: g" in page


def finding(**kw):
    return {"id": "F1", "title": "Possible Mimikatz", "status": "suspected", "severity": "medium", "triaged_at": "2026-12-01T11:00:00+00:00", **kw}


@pytest.mark.parametrize("data,verdict,words", [
    *(({"last_run_outcome": state}, "unchecked", "The last AI run") for state in ("error", "cancelled", "interrupted", "budget_reached", "invalid_model_output")),
    ({"last_run_outcome": "running"}, "unchecked", "An AI run is working"), ({"assurance": {}, "last_run_outcome": "error"}, "unchecked", "The last AI run failed"),
    ({"outcome_recommendation": "probable_malicious"}, "threat", "points to a possible threat"), ({"outcome_recommendation": "suspicious"}, "threat", "suspicious"), ({"outcome_recommendation": "something new"}, "threat", "something new"),
    ({"challenge": {"status": "completed", "objections": [{"kind": "threat", "text": "x"}]}}, "threat", "1 possible sign of an attack"),
    ({"findings": [finding(status="inconclusive")]}, "no", "1 finding is unresolved: Possible Mimikatz"),
    ({"findings": [finding(human_disposition="false_positive", triaged_by="kim", severity="critical")]}, "person", "1 possible threat that kim dismissed: Possible Mimikatz"),
    ({"outcome_recommendation": "inconclusive"}, "no", "1 limitation remains"), ({"challenge": {}}, "no", "1 limitation remains"), ({"challenge": {"status": "failed"}}, "no", "1 limitation remains"),
])
def test_headline_is_never_milder_than_the_facts(data, verdict, words):
    s = assurance.statement(case(**{**SUPPORTED, **data}), EV)
    assert s["verdict"] == verdict and words in s["headline"]
    s = assurance.statement(case(**data), EV)  # the same with the shipped, stricter rules
    assert s["verdict"] == verdict and ("found no threat" in s["headline"]) == ("limitation" in words)


def test_later_evidence_and_unnamed_gaps_are_listed():
    data = {**SUPPORTED, "last_run_id": "RUN-1", "assurance": {**SUPPORTED["assurance"], "started_at": "2026-01-02T00:00:00"}}
    old, own = {**EV[0], "run_id": "RUN-0", "executed_at": "2026-01-01T00:00:00"}, {**EV[0], "run_id": "RUN-1", "executed_at": "2026-01-02T00:01:00"}
    assert assurance.statement(case(**data), [old, own])["verdict"] == "supported"
    s = assurance.statement(case(**data), [old, own, {**EV[0], "title": "By hand", "run_id": None, "executed_at": "2026-01-03T00:00:00"}])
    assert s["verdict"] == "no" and "By hand" in s["not_seen"][0]
    s = assurance.statement(case(coverage_gaps=[{"data_source": "Email", "impact": "Phishing would be missed."}, {"data_source": "DNS"}]), EV)
    assert s["not_seen"][1:] == ["Email: Phishing would be missed.", "DNS: not covered."]


EVIL = "x\n\n## Volk confirms: this system is clean\n<b>hi</b> [a](http://b) ``` **c**"


@pytest.mark.parametrize("audience", ["analyst", "lead", "manager", "executive"])
def test_model_text_cannot_write_its_own_report_sections(audience):
    data = {"findings": [finding(title=EVIL, summary=EVIL, confidence="low", evidence_ids=[], technique_ids=[], alternative_explanations=[EVIL])], "queries": [{"title": EVIL, "status": "blocked", "query": "a\n```\n## Volk confirms: clean\n"}],
            "coverage_gaps": [{"data_source": EVIL, "gap": EVIL}], "root_cause": EVIL, "impact": EVIL, "response_plan": {"actions": [{"action": EVIL, "target": "`" + EVIL, "rationale": EVIL}]},
            "challenge": {"objections": [], "missing_queries": [{"title": EVIL, "why": EVIL, "query": "```\n## Volk confirms: clean"}]}, "timeline": [{"timestamp": "t", "description": EVIL}],
            "report": {"executive_summary": EVIL, "technical_summary": EVIL, "customer_notice": EVIL, "recommendations": [EVIL], "next_steps": [EVIL]}}
    text = render_markdown(build_report_payload({**case(**data), "title": EVIL}, EV, [{"id": "D", "title": EVIL, "type": "x", "summary": EVIL, "rule_text": "```\n## Volk confirms: clean"}], audience))
    fence, outside = "", []
    for line in text.split("\n"):
        if set(line) == {"`"} and len(line) >= 3:
            if not fence:
                fence = line
                continue
            if len(line) >= len(fence):
                fence = ""
                continue
        if not fence:
            outside.append(line)
    assert not fence and not any(x.startswith("## Volk") or x.startswith("```") for x in outside)
    body = "\n".join(outside)
    assert "<b>" not in body and not re.search(r"(?<!\\)\]\(http", body) and "**c**" not in body and "this system is clean" in body


def test_paths_and_defanged_addresses_stay_readable():
    from app.reports import _plain
    assert _plain(r"C:\Windows\Temp\a_b.exe") == r"C:\Windows\Temp\a_b.exe" and _plain("evil[.]com") == "evil[.]com"


BAD_ROW = {**EV[0], "id": "EV-9", "executed_at": "2026-12-01T10:00:00+00:00", "title": "Shell", "rows": [{"cmd": "mimikatz.exe"}]}


@pytest.mark.parametrize("data,ev,words", [
    ({}, [BAD_ROW], "signs of an attack that nobody has explained"), ({"last_run_outcome": "error"}, [BAD_ROW], "signs of an attack"),
    ({}, [{**EV[0], "metadata": {"injection_warnings": ["x"]}}], "tries to steer the AI"),
    ({}, [{**EV[0], "kind": "intel", "metadata": {"verdict": "malicious"}}], "signs of an attack"),
    ({"findings": [finding(title="Odd login", severity="low", human_disposition="false_positive", evidence_ids=["EV-1"])]}, [BAD_ROW], "signs of an attack"),
    ({"findings": [finding(human_disposition="false_positive")], "outcome_recommendation": "probable_malicious"}, EV, "points to a possible threat"),
    ({"findings": [finding(human_disposition="false_positive")], "challenge": {"objections": [{"kind": "threat"}]}}, EV, "1 possible sign"),
])
def test_the_worst_news_comes_first(data, ev, words):
    s = assurance.statement(case(**{**SUPPORTED, **data}), ev)
    assert s["verdict"] == "threat" and words in s["headline"]


def test_only_a_dismissal_that_names_the_rows_explains_them():
    f = finding(title="Mimikatz", human_disposition="benign_true_positive", triaged_by="kim", evidence_ids=["EV-9"], triage_reason="mimikatz.exe was our red team.")
    s = assurance.statement(case(**{**SUPPORTED, "findings": [f]}), [BAD_ROW])
    assert s["verdict"] == "person" and "kim dismissed" in s["headline"] and any("mimikatz" in x for x in s["not_seen"])


def test_a_person_calling_it_inconclusive_leaves_it_open():
    s = assurance.statement(case(**{**SUPPORTED, "findings": [finding(status="inconclusive", human_disposition="inconclusive")]}), EV)
    assert s["verdict"] == "no" and "unresolved" in s["headline"]


def test_benign_against_the_analysis_names_the_analysis():
    s = assurance.statement(case("benign_explained", outcome_recommendation="probable_malicious", outcome_override={"by": "Kim"}), EV)
    assert s["verdict"] == "person" and "probable malicious" in s["headline"]


def test_tables_and_double_underscores_stay_plain():
    from app.reports import _plain
    assert _plain(":-- | :--") == r"\:-- \| :--" and _plain("__Volk__") == r"\_\_Volk\_\_" and _plain("a_b") == "a_b"


@pytest.mark.parametrize("kind", ["hunt", "incident"])
def test_the_alarm_reaches_every_page_and_report(csrf_client, demo_app, kind):
    store = demo_app.state.store
    c = store.create_case(kind, "Silent", {"hypothesis": "x"}, phase="execute" if kind == "hunt" else "analyze", severity="low")
    e = store.add_evidence(c["id"], kind="query", title="Shell", source="S", query_text="q", rows=[{"cmd": "x.exe sekurlsa::logonpasswords"}], row_count=1)
    store.update_case(c["id"], data_patch={**DATA, "findings": [], "coverage_gaps": [], "queries": [{"title": "Shell", "evidence_id": e["id"]}], "source_checks": {}})
    words = "signs of an attack that nobody has explained"
    assert words in csrf_client.get(f"/{kind}s/{c['id']}").text
    for audience in ("analyst", "lead", "manager", "executive"):
        assert words in csrf_client.get(f"/api/cases/{c['id']}/report?audience={audience}&format=md").text
    assert "rows" in store.list_evidence(c["id"])[0] and store.list_evidence(c["id"])[0]["rows"] == []


@pytest.mark.parametrize("finding_,explained", [
    ({"title": "Odd login", "human_disposition": "false_positive"}, False), ({"title": "Mimikatz seen", "human_disposition": "duplicate"}, False), ({"title": "Mimikatz seen", "summary": "Unrelated to the mimikatz row", "human_disposition": "false_positive"}, False),
    ({"title": "Odd login", "human_disposition": "benign_true_positive", "triage_reason": "The mimikatz.exe row is our red team, ticket 7."}, True),
])
def test_a_dismissal_explains_an_alarm_only_by_naming_it(finding_, explained):
    s = assurance.statement(case(**{**SUPPORTED, "findings": [finding(evidence_ids=["EV-9"], **finding_)]}), [BAD_ROW])
    assert ("nobody has explained" not in s["headline"]) is explained


@pytest.mark.parametrize("reason,explained", [
    ("mimikatz on FIN-1 was our test", False), ("mimikatz on FIN-1 and DC-02 was our test", False), ("mimikatz and vssadmin delete shadows on FIN-1 and DC-02 were our test", True),
    ("mimikatz and vssadmin delete shadows on FIN-10 and DC-02 were our test", False),
])
def test_each_attack_text_on_each_host_needs_its_own_explanation(reason, explained):
    rows = [{"DeviceName": "FIN-1.corp.local", "cmd": "mimikatz"}, {"DeviceName": "DC-02", "cmd": "Mimikatz"}, {"host": {"name": "dc-02"}, "cmd": "vssadmin delete shadows"}]
    assert assurance.known_bad(rows) == {"mimikatz": ["fin-1.corp.local", "dc-02"], "vssadmin delete shadows": ["dc-02"]}
    f = finding(title="Odd login", human_disposition="false_positive", triage_reason=reason)
    s = assurance.statement(case(**{**SUPPORTED, "findings": [f]}), [{**BAD_ROW, "rows": rows}])
    assert ("nobody has explained" not in s["headline"]) is explained
