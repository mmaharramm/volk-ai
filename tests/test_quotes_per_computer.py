"""A finding about one computer is not proven by a row of another one."""
from __future__ import annotations

import pytest

from app import assurance, source_checks
from app.workflow import Workflow

ROWS = [{"DeviceName": "FIN-WS-014.corp.local", "cmd": "excel.exe /dde Invoice.xlsm"}, {"DeviceName": "IT-WS-002", "cmd": "excel.exe /dde Invoice.xlsm"}, {"DeviceName": "FIN-WS-014", "cmd": "whoami /all"}]
EV = {"EV-1": {"id": "EV-1", "kind": "query", "rows": ROWS, "row_count": 3}}


def _check(quote, host="IT-WS-002", status="confirmed", severity="high", row=0):
    f = {"title": "Office macro", "status": status, "severity": severity, "confidence": "high", "evidence_ids": ["EV-1"], "entities": [{"type": "host", "value": host}] if host else [],
         "evidence_quotes": [{"evidence_id": "EV-1", "row_index": row, "field": "cmd", "quote": quote}]}
    Workflow._verify_evidence_quotes([f], EV)
    notes = assurance.enforce_on_analysis({"findings": [f], "outcome_recommendation": "probable_malicious"}, list(EV.values()), {"reasons": []})
    return f, notes


def test_the_row_of_the_findings_own_computer_is_used():
    f, _ = _check("Invoice.xlsm")
    assert f["evidence_quotes"][0]["row_index"] == 1 and "other_host" not in f["evidence_quotes"][0] and f["status"] == "confirmed"


@pytest.mark.parametrize("status,after", [("confirmed", "suspected"), ("ruled_out", "inconclusive")])
def test_a_row_of_another_computer_alone_proves_nothing(status, after):
    f, notes = _check("whoami /all", status=status, row=2)
    assert f["evidence_quotes"][0]["other_host"] == "fin-ws-014" and f["status"] == after and any("another computer" in n for n in notes)


@pytest.mark.parametrize("host", ["FIN-WS-014", "fin-ws-014.corp.local", ""])
def test_short_and_full_names_and_findings_without_a_computer(host):
    f, _ = _check("whoami /all", host=host)
    assert "other_host" not in f["evidence_quotes"][0] and f["status"] == "confirmed"


def _fact(seen, known=(), **kw):
    return {"source": "s", "records_hosts": True, "expected": ["d"], "seen": {h: {"last_age": age} for h, age in seen.items()}, "known": list(known), **kw}


@pytest.mark.parametrize("facts,hosts,counts", [
    ([_fact({"a": 5, "b": 5})], ["a", "b"], (2, 2)), ([_fact({"a": 5})], ["a", "b"], (1, 2)), ([_fact({"a": 5, "b": 9999})], ["a", "b"], (1, 2)),
    ([_fact({"fin-1": 5}, known=["fin-1", "fin-2"])], ["fin-*"], (1, 2)), ([_fact({"a": 5}), _fact({"b": 5})], ["a", "b"], (0, 2)),
    ([_fact({})], ["fin-*"], None), ([_fact({"a": 5}, records_hosts=False)], ["a"], None), ([_fact({"a": 5})], [], None), ([_fact({"a": None})], ["a"], (0, 1)),
])
def test_counted_computers(facts, hosts, counts):
    assert source_checks._host_counts(facts, hosts) == (counts and {"reporting": counts[0], "known": counts[1]})


def test_findings_of_closed_cases_wait_for_nobody_and_can_be_sorted(store):
    for status, name in (("open", "O"), ("closed", "C")):
        case = store.create_case("hunt", name, {}, phase="report")
        for severity in ("low", "critical", "medium"):
            store.add_case_finding(case["id"], {"title": f"{name} {severity}", "severity": severity, "confidence": "low", "status": "suspected", "summary": "", "evidence_ids": [], "entities": [], "evidence_quotes": [], "confidence_rationale": ""})
        store.update_case(case["id"], status=status)
    waiting = store.list_findings(disposition="untriaged", sort="severity")
    assert [f["title"] for f in waiting["findings"]] == ["O critical", "O medium", "O low"] and waiting["total"] == 3
    assert {f["case_status"] for f in store.list_findings()["findings"]} == {"open", "closed"}
