from __future__ import annotations

import json

import pytest

from app.action_guard import ActionGuard, ActionRequest
from offline.suite import run_benchmark
from offline import MockConnector
from app.connectors import CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector
from offline.data import SCENARIOS
from app.iocs import classify_indicator, defang, extract_iocs, refang
from app.methodology import (
    OUTCOMES,
    compute_priority,
    gate_checks,
    hypothesis_standard_errors,
    next_phase,
    priority_band,
)
from app.workflow import Workflow


def test_priority_scoring_and_bands():
    score, clean, errors = compute_priority({"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 3})
    assert (score, errors) == (11, [])
    assert clean["asset_impact"] == 3
    assert priority_band(score)["id"] == "next_cycle"
    assert priority_band(8)["id"] == "this_quarter"
    assert priority_band(6)["id"] == "backlog"
    bad, _, errs = compute_priority({"asset_impact": 9})
    assert errs and bad <= 12


def test_hypothesis_standard_errors():
    assert hypothesis_standard_errors({"hypothesis": "too short", "disproving_condition": "", "asset_scope": ""})
    good = {
        "hypothesis": "An adversary is using rundll32 to load libraries from user directories on finance workstations.",
        "disproving_condition": "Every load maps to the signed vendor binary.",
        "asset_scope": "Finance workstations",
    }
    assert hypothesis_standard_errors(good) == []


def test_phase_sequences_are_linear():
    assert next_phase("hunt", "intake") == "prepare"
    assert next_phase("hunt", "report") is None
    assert next_phase("incident", "triage") == "scope"
    assert next_phase("incident", "respond") == "report"


def test_ioc_extraction_defang_and_private_filter():
    text = (
        "Beacon to hxxps://evil-update[.]com/gate and 185.220.101.42; ignore 127.0.0.1 and 10.0.0.5. "
        "Hash 8f14e45fceea167a5a36dedd4bea2543c0f4f7a4f1c7b1e2c9e1e6d1a2b3c4d5. "
        "Contact analyst@corp.example. Vendor update from microsoft.com is benign."
    )
    iocs = extract_iocs(text)
    vals = {i["value"] for i in iocs}
    assert "https://evil-update.com/gate" in vals
    assert "185.220.101.42" in vals
    assert "8f14e45fceea167a5a36dedd4bea2543c0f4f7a4f1c7b1e2c9e1e6d1a2b3c4d5" in vals
    assert "127.0.0.1" not in vals and "10.0.0.5" not in vals and "microsoft.com" not in vals
    assert defang("https://evil-update.com/a") == "hxxps://evil-update[.]com/a"
    assert refang("hxxps://evil-update[.]com/a") == "https://evil-update.com/a"
    assert classify_indicator("185.220.101.42") == "ip"
    assert classify_indicator("evil-update.com") == "domain"
    assert classify_indicator("not an indicator") is None


def _request(**change):
    from datetime import datetime, timezone
    return ActionRequest(**{**dict(
        action="isolate_host", target_type="host", target_value="FIN-WS-014", case_id="INC-1", reason="Confirmed credential dumping on host", requested_by="alice", requested_by_role="analyst",
        target_in_evidence=True, dry_run_completed=True, rollback_note="Release isolation after capture", approval_ids=("APR-1",), approved_by=(("alice", "analyst"),), created_at=datetime.now(timezone.utc)), **change})


def test_read_only_mode_refuses_every_action():
    d = ActionGuard("read_only").evaluate(_request())
    assert d["allowed"] is False and d["stage"] == "read_only_mode" and d["executed"] is False


@pytest.mark.parametrize("change", [
    {"approval_ids": (), "approved_by": ()}, {"approved_by": (("ai", "ai_agent"),)}, {"requested_by_role": "ai_agent"}, {"requested_by": " "}, {"approved_by": (("", "admin"),)},
    {"target_in_evidence": False}, {"dry_run_completed": False}, {"reason": "short"}, {"created_at": None}, {"target_type": "user"}])
def test_one_person_decides_alone_but_never_an_ai_and_never_without_grounds(change):
    guard = ActionGuard("response_enabled")
    assert guard.evaluate(_request())["stage"] == "approved_for_manual_execution"
    assert guard.evaluate(_request(**change))["allowed"] is False


def test_a_team_can_ask_for_approval_by_others():
    guard, two = ActionGuard("response_enabled"), {"mode": "team", "approvals": 2, "roles": ["manager", "admin"]}
    ok = lambda *by: guard.evaluate(_request(approved_by=by, approval_ids=("A1", "A2")), policy=two)["allowed"]  # noqa: E731
    assert ok(("bob", "manager"), ("eve", "admin"))
    assert not ok(("bob", "manager")) and not ok(("bob", "manager"), ("BOB ", "manager")) and not ok(("bob", "manager"), ("eve", "analyst"))
    assert not ok(("alice", "admin"), ("bob", "manager")) and not ok(("Alice", "admin"), ("bob", "manager")) and not ok(("bob", "manager"), ("ai", "ai_agent"))
    assert not guard.evaluate(_request(approved_by=(("bob", "manager"), ("eve", "admin")), approval_ids=("A1", "A1")), policy=two)["allowed"]


def test_response_enabled_mode_summary_is_clear():
    s = ActionGuard("response_enabled").summary()
    assert s["execution_mode"] == "response_enabled" and s["policy_checks_enabled"] is True
    assert s["writes_enabled"] is False and s["read_only"] is True
    assert s["registered_write_capabilities"] == 0 and "no write capabilities" in s["note"].lower()
    assert ActionGuard("response_enabled").evaluate(_request())["executed"] is False


def test_connectors_have_no_write_methods():
    for cls in (MockConnector, CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector):
        public = {name for name in dir(cls) if not name.startswith("_")}
        for forbidden in ("isolate", "isolate_host", "block", "quarantine", "delete", "update", "write", "kill", "disable_user"):
            assert forbidden not in public
    for cls in (MockConnector, CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector):
        assert hasattr(cls, "run_query") and hasattr(cls, "test")


def test_demo_workflow_end_to_end(store):
    from offline.seed import add_stand_ins, seed_demo_cases

    add_stand_ins(store)
    wf = Workflow(store)
    created = seed_demo_cases(store, wf)
    assert created
    hunts = [c for c in store.list_cases(kind="hunt") if c["data"].get("findings")]
    h = hunts[0]
    d = h["data"]
    assert h["phase"] == "execute"
    assert d["outcome_recommendation"] == "escalated"
    findings = d["findings"]
    assert findings[0]["status"] == "confirmed" and findings[0]["evidence_ids"]
    ev_ids = {e["id"] for e in store.list_evidence(h["id"])}
    assert set(findings[0]["evidence_ids"]).issubset(ev_ids)
    # MCP read-only call and TI enrichment both produced evidence.
    kinds = {e["kind"] for e in store.list_evidence(h["id"])}
    assert {"query", "mcp", "intel"}.issubset(kinds)
    # Response actions are recommendations only.
    actions = d["response_plan"]["actions"]
    assert actions and all(a["executed"] is False and a["requires_human_authorisation"] is True for a in actions)
    # Detection drafts exist and are never auto-approved.
    dets = store.list_detections(case_id=h["id"])
    assert dets and all(x["status"] == "draft" for x in dets)


def test_offline_benchmark_passes_all_cases():
    rep = run_benchmark()
    assert rep["total"] == 7 and rep["passed"] == 7, json.dumps(rep, indent=2)[:3000]
    assert rep["pass_rate"] == 100.0


def test_analysis_normalizer_removes_invalid_citations(store):
    wf = Workflow(store)
    valid = {"EV-AAAA"}
    raw = {
        "findings": [
            {"id": "F1", "title": "Invented", "severity": "high", "confidence": "high", "status": "confirmed",
             "summary": "Claim", "evidence_ids": ["EV-AAAA", "EV-FAKE"]},
            {"id": "F2", "title": "No evidence", "severity": "critical", "confidence": "high", "status": "confirmed",
             "summary": "No citation", "evidence_ids": []},
        ],
        "timeline": [{"timestamp": "2026-01-01T00:00:00Z", "description": "x", "evidence_ids": ["EV-FAKE", "EV-AAAA"]}],
        "outcome_recommendation": "escalated", "severity_recommendation": "bogus",
    }
    clean, removed = wf._normalise_analysis(raw, {"kind": "hunt", "data": {}}, valid)
    assert removed == ["EV-FAKE", "EV-FAKE"]
    assert clean["findings"][0]["evidence_ids"] == ["EV-AAAA"]
    # Finding with no valid evidence is demoted to inconclusive, not kept confirmed.
    assert clean["findings"][1]["status"] == "inconclusive"
    assert clean["timeline"][0]["evidence_ids"] == ["EV-AAAA"]
    assert clean["severity_recommendation"] in ("medium", "high", "low", "critical", "info")


def test_report_audience_filtering(store):
    from app.reports import build_report_payload
    from offline.seed import add_stand_ins, seed_demo_cases

    add_stand_ins(store)
    created = seed_demo_cases(store, Workflow(store))
    hunt = next(c for c in store.list_cases(kind="hunt") if c["data"].get("findings"))
    ev = store.list_evidence(hunt["id"])
    dets = store.list_detections(case_id=hunt["id"])
    analyst = build_report_payload(hunt, ev, dets, "analyst")
    manager = build_report_payload(hunt, ev, dets, "manager")
    executive = build_report_payload(hunt, ev, dets, "executive")
    assert analyst["queries"] and analyst["evidence"]
    assert manager["queries"] == [] and manager["can_see_query_syntax"] is False
    assert executive["queries"] == [] and executive["evidence"] == []
    assert all(f["technique_ids"] == [] and f["evidence_ids"] == [] for f in executive["findings"])
    assert all(d["rule_text"] == "" for d in executive["detections"])
    assert executive["findings"] and executive["executive_summary"]
    assert manager["can_see_technique_ids"] is True


def test_scenarios_have_benign_controls_and_iocs():
    for name, sc in SCENARIOS.items():
        assert len(sc["events"]) >= 4, name
        assert sc["technique_ids"], name
        assert sc["hypothesis"] and sc["disproving_condition"], name
        # Each scenario includes at least one benign/control event not on the primary malicious host.
        hosts = {e.get("hostname") or e.get("device_name") for e in sc["events"]}
        assert len(hosts) >= 2, name
