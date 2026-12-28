"""The management report: one page, nothing technical, and nothing called confirmed that no person has confirmed."""
from __future__ import annotations

import re

import pytest

from app import assurance
from app.reports import build_report_payload, render_markdown

HASH, TEXT = "a" * 64, "word " * 200
FINDING = {"id": "F1", "title": "Web shell on the public server (T1505.003)", "status": "confirmed", "severity": "critical", "summary": "x", "evidence_ids": ["EV-1"], "entities": [{"type": "host", "value": h} for h in ("WEB-01", "WEB-02", "WEB-03", "WEB-04")]}
REPORT = {"executive_summary": f"The hunt confirmed that WEB-01 was compromised. The file {HASH} was loaded from 203.0.113.7 (T1105), see EV-ABC-1. {TEXT}", "recommendations": [TEXT] * 5, "next_steps": [TEXT] * 5, "customer_notice": "Notice"}
DATA = {"findings": [FINDING], "report": REPORT, "impact": TEXT, "last_run_outcome": "complete", "assurance": {"can_conclude_clear": False, "reasons": [f"Limit {i}. {TEXT}" for i in range(9)]},
        "queries": [{"title": "Shell", "query": "DeviceEvents"}]}


def report(audience="manager", outcome=None, **data):
    case = {"id": "HUNT-1", "kind": "hunt", "title": f"Web shell {HASH} on 10.0.0.1", "status": "open", "phase": "report", "severity": "critical", "outcome": outcome, "data": {**DATA, **data}}
    return render_markdown(build_report_payload(case, [], [], audience))


@pytest.mark.parametrize("audience", ["manager", "executive"])
def test_it_is_one_page_without_technical_detail(audience):
    text = report(audience)
    assert len(text.split()) <= 330, len(text.split())  # the longest texts that a model could write
    assert not re.search(r"[0-9a-f]{32}|\b\d+\.\d+\.\d+\.\d+\b|\bT\d{4}|EV-|DeviceEvents|row \d", text)
    assert "The finding names WEB-01, WEB-02, WEB-03 and 1 more. Which of them are affected is not established." in text and "Affected" not in text and "## Decision needed" in text and "6 more in the technical report" in text


def test_a_usual_report_is_short():
    text = report(impact="Customer data on this server may have been read.", assurance={"can_conclude_clear": False, "reasons": ["Mail logs are not connected."]},
                  report={"executive_summary": "A file on the web server gave outsiders control. It was uploaded on 3 December.", "recommendations": ["Isolate the server."], "next_steps": ["Search the other web servers."]})
    assert len(text.split()) <= 190 and "Mail logs are not connected." in text


CLAIMS = ["The attacker stole the customer database.", "This is a ransomware attack.", "Analysts verified the attack.", "There is no doubt the server was compromised.", "Der Server wurde gehackt."]
ALL_CLEARS = ["We can rule out an attack.", "All activity was harmless.", "The hypothesis was disproved.", "Alles ist in Ordnung."]


@pytest.mark.parametrize("audience", ["analyst", "lead", "manager", "executive"])
@pytest.mark.parametrize("claim", CLAIMS)
def test_a_models_claim_is_always_labelled_as_one(audience, claim):
    """No word list knows every wording or language, so the source of a text is named instead."""
    text = report(audience, report={"executive_summary": claim}, impact=claim)
    parts = [line for line in text.splitlines() if claim in line or claim.rstrip(".") in line]
    assert parts and "The AI analysis reports a possible threat: Web shell" in text and "No analyst has confirmed this." in text
    for line in parts:
        before = text[:text.index(line)].splitlines()[-1:] or [""]
        assert "AI description, not confirmed by an analyst." in line + before[0], line


def test_a_confirmation_names_the_person():
    text = report(findings=[{**FINDING, "human_disposition": "true_positive", "triaged_by": "kim", "triaged_at": "2026-12-26T09:00:00Z"}])
    assert "Threat confirmed" in text and "Confirmed by kim on 2026-12-26." in text and "not every detail" in text and "Decision needed" not in text


@pytest.mark.parametrize("claim", ALL_CLEARS)
def test_without_a_result_a_manager_reads_no_model_text_about_it(claim):
    text = report(findings=[], report={"executive_summary": claim}, impact=claim)
    assert "Inconclusive" in text and claim not in text and "AI description" not in text


def test_sentences_are_never_cut():
    from app.reports import _brief
    long = "Do this only after the backup is " + "very " * 80 + "complete, and not before."
    assert _brief(f"First step. {long}", 2, 40) == "First step." and _brief(long, 2, 40) == "Too long for this page, see the technical report."


def test_the_limitations_that_could_hide_a_threat_come_first():
    source = "The log source of '{}' is not confirmed. No events."
    data = {"assurance": {"can_conclude_clear": False, "reasons": [assurance.NOT_AUTOMATIC, source.format("A"), source.format("B"), source.format("C"), "1 of 4 planned queries did not run."]},
            "coverage_gaps": [{"data_source": "Mail", "gap": "Not connected."}], "findings": []}
    lines = [x for x in report(**data).split("## Limitations")[1].splitlines() if x.startswith("- ")]
    assert lines[0] == "- Mail: Not connected." and "3 searches" in lines[1] and "planned queries" in lines[2] and lines[3] == "- 1 more in the technical report."


def test_a_limitation_is_never_lost_in_the_short_report():
    assert "Limit 0." in report() and "## Limitations" in report(outcome="benign_explained", outcome_override={"by": "Kim", "at": "2026-12-26T00:00", "note": "Ticket 1", "reasons": ["x"]})


def test_only_computers_that_are_known_to_be_affected_are_called_that():
    one = {**FINDING, "entities": FINDING["entities"][:1]}
    assert "**Affected:** WEB-01" in report(findings=[one]) and "threat on WEB-01:" in report(findings=[one])
    assert "WEB-03 and 1 more" in report(findings=[{**FINDING, "source": "analyst", "recorded_by": "ana"}]).split("**Affected:**")[1].splitlines()[0]


def test_page_and_download_show_the_same_texts():
    case = {"id": "HUNT-1", "kind": "hunt", "title": "T", "status": "open", "phase": "report", "severity": "high", "outcome": None, "data": DATA}
    payload = build_report_payload(case, [], [], "manager")
    text, m = render_markdown(payload), payload["management"]
    assert all(x in text for x in (m["title"], m["summary"], m["decision_needed"].split(" (")[0], *m["limitations"], *(f["value"] for f in m["facts"])))


@__import__("pytest").mark.parametrize("text,enough", [
    ("An attacker uses encoded PowerShell on finance laptops.", True), ("Someone hacked us", False), ("", False), ("a - b - c - d", False),
    ("攻撃者が経理部門の端末で難読化されたPowerShellを実行している。", True), ("攻撃者在财务部门的电脑上运行经过编码的脚本。", True), ("ผู้โจมตีใช้ PowerShell ที่เข้ารหัสบนเครื่องของฝ่ายการเงิน", True),
    ("공격자가 재무팀 노트북에서 인코딩된 PowerShell을 실행하고 있다.", True), ("Злоумышленник запускает закодированный PowerShell на компьютерах бухгалтерии.", True), ("المهاجم يستخدم أوامر مشفرة على أجهزة قسم المالية", True),
    ("攻撃された", False), ("不正アクセス", False)])
def test_a_hypothesis_counts_in_every_language(text, enough):
    from app.methodology import hypothesis_standard_errors
    errors = hypothesis_standard_errors({"hypothesis": text, "disproving_condition": "x", "asset_scope": "x"})
    assert (errors == []) is enough


def test_short_texts_in_languages_without_spaces():
    from app.reports import _brief
    one, two = "経理部門の端末で不審な処理が見つかりました。", "被害は確認されていません。"
    assert _brief(one + two, 1) == one and _brief(one + two, 2) == f"{one} {two}"
    assert _brief("長" * 200 + "。", 2, 60) == "Too long for this page, see the technical report."
    assert _brief("Nothing was found. It is not over.", 1) == "Nothing was found."
