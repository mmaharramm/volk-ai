"""Regression tests for SOC review items 2-8, using synthetic stand-ins only."""
from __future__ import annotations

import json

import pytest

from app import assurance, services
from app.connectors import QueryResult
from app.providers import LLMResponse
from app.workflow import Workflow
from test_safety_answers import ROWS, ScriptedLLM, all_clear, quoted_rows, setup_case
from test_safety_second_look import LLM

pytestmark = pytest.mark.usefixtures("sources_proven")


# --------------------------------------------------------------------- item 2
def test_manual_evidence_before_a_later_run_is_flagged_and_makes_the_run_partial(store, monkeypatch):
    llm = ScriptedLLM(lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"})
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    manual = store.add_evidence(case["id"], kind="query", title="Manual check before run", source="By hand",
                                query_text="manual", summary="one row", rows=ROWS, row_count=1)
    out = Workflow(store).run_case(case["id"])
    data = out["case"]["data"]
    assert out["run_outcome"] == "partial"
    assert any("manual evidence record" in r.lower() and "Manual check before run" in r for r in data["assurance"]["reasons"])
    assert any("Manual check before run" in r for r in assurance.statement(store.get_case(case["id"]), store.list_evidence(case["id"], include_rows=True))["not_seen"])
    assert manual["id"] in [e["id"] for e in store.list_evidence(case["id"])]


def test_a_failed_independent_check_and_omitted_rows_make_the_run_partial(store, monkeypatch):
    from app.config import settings
    # Failed challenger on an inconclusive/suspicious result is a limitation of the run, not "complete".
    llm = LLM(analysis=lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"},
              challenge=RuntimeError("challenger down"))
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    out = Workflow(store).run_case(case["id"])
    assert out["run_outcome"] == "partial"
    assert any("independent check" in w.lower() for w in out["warnings"])
    # Omitted rows are named in warnings and also make the outcome partial.
    big = [{"DeviceName": "FIN-1", "Field": f"row {i} " + "X" * 300} for i in range(40)]
    llm2 = LLM(analysis=lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"})
    case2 = setup_case(store, monkeypatch, llm2, [QueryResult(rows=big, row_count=len(big))])
    before = settings.max_model_evidence_chars
    object.__setattr__(settings, "max_model_evidence_chars", 1500)
    try:
        out2 = Workflow(store).run_case(case2["id"])
    finally:
        object.__setattr__(settings, "max_model_evidence_chars", before)
    assert out2["run_outcome"] == "partial"
    assert any("did not fit" in w and "not reviewed" in w for w in out2["warnings"])


# --------------------------------------------------------------------- item 3
def test_coverage_requires_a_passed_known_event_test_not_only_source_checks():
    from app.coverage import derive_coverage_rows, recheck
    from app.source_checks import NAMES
    checks = {"EV-1": {"checks": [{"name": n, "label": t, "status": "pass"} for n, t in NAMES.items() if n != "case"]}}
    ev = {"id": "EV-1", "kind": "query", "source": "Defender", "query_text": "DeviceProcessEvents",
          "rows": [{"DeviceName": "FIN-1"}], "row_count": 1, "params": {"hypothesis_id": "H1"}}
    q = {"asset_scope": "FIN-1", "time_range": "7d", "hypothesis": "H", "technique_ids": ["T1059"], "scope_notes": "", "affected_identities": []}
    rows = derive_coverage_rows([], [], evidence=[ev], question=q, checks=checks, hypotheses=[{"id": "H1", "technique_ids": ["T1059"]}])
    assert rows[0]["status"] == "partial" and "test" in rows[0]["reason"].lower()
    checks["EV-1"]["tests"] = [{"found": True, "detail": "The known test was found."}]
    rows = derive_coverage_rows([], [], evidence=[ev], question=q, checks=checks, hypotheses=[{"id": "H1", "technique_ids": ["T1059"]}])
    assert rows[0]["status"] == "covered"
    manual = {**rows[0], "source": "manual", "updated_by": "ana"}
    assert recheck([manual], {"EV-1": checks["EV-1"]}, q)[0].get("conflict", "") == ""
    no_test = {"EV-1": {"checks": checks["EV-1"]["checks"]}}
    assert recheck([manual], no_test, q)[0]["conflict"] and "test" in recheck([manual], no_test, q)[0]["conflict"].lower()


# --------------------------------------------------------------------- item 4
def test_incident_closure_requires_a_disposition_and_reason(store):
    cid = store.create_case("incident", "Suspicious sign-in", {"alert_source": "EDR", "description": "Synthetic alert"}, phase="respond", severity="high")["id"]
    with pytest.raises(services.ServiceError) as err:
        services.close_case(store, cid, {"reason": "Duplicate alert"}, "ana")
    assert err.value.code == "disposition_needed" and "disposition" in str(err.value).lower()
    assert store.get_case(cid)["status"] == "open"
    with pytest.raises(services.ServiceError, match="Disposition must be one of"):
        services.close_case(store, cid, {"reason": "Duplicate alert", "disposition": "bogus"}, "ana")
    with pytest.raises(services.ServiceError, match="reason"):
        services.close_case(store, cid, {"reason": " ", "disposition": "no_action"}, "ana")
    done = services.close_case(store, cid, {"reason": "Duplicate alert; no response needed.", "disposition": "no_action"}, "ana")
    assert done["status"] == "closed" and done["data"]["closure"]["disposition"] == "no_action"
    assert "No action needed" in done["data"]["closure"]["disposition_label"]
    assert any(a["action"] == "case.closed" and a["detail"].get("disposition") == "no_action" for a in store.list_audit(limit=30, object_id=cid))
    # A hunt does not take an incident disposition.
    hid = store.create_case("hunt", "Hunt", {"hypothesis": "x"}, phase="act")["id"]
    with pytest.raises(services.ServiceError, match="Only incidents"):
        services.close_case(store, hid, {"reason": "Done", "outcome": "inconclusive", "disposition": "no_action"}, "ana")


def test_incident_close_page_has_the_disposition_select(csrf_client, store):
    cid = store.create_case("incident", "Suspicious sign-in", {"alert_source": "EDR", "description": "Synthetic alert"}, phase="respond", severity="high")["id"]
    html = csrf_client.get(f"/incidents/{cid}").text
    assert 'id="closeDisposition"' in html and 'name="disposition"' in html and "Accepted risk" in html
    r = csrf_client.post(f"/api/cases/{cid}/close", json={"reason": "Done"})
    assert r.status_code == 400 and r.json()["code"] == "disposition_needed"
    r = csrf_client.post(f"/api/cases/{cid}/close", json={"reason": "Done", "disposition": "accepted_risk"})
    assert r.status_code == 200 and r.json()["ok"] is True


# --------------------------------------------------------------------- item 5
def test_find_test_uses_the_original_query_window_after_delay():
    from datetime import datetime, timedelta, timezone
    from app.source_checks import find_test
    now = datetime.now(timezone.utc)
    end = now - timedelta(hours=2)
    start = end - timedelta(days=7)
    test_at = (start + timedelta(hours=1)).isoformat()

    class Conn:
        shape_language = "kql"
        calls = []

        def run_query(self, query, **kw):
            self.calls.append(query)
            return QueryResult(rows=[], row_count=1)

    conn = Conn()
    out = find_test(conn, 'DeviceProcessEvents | where FileName =~ "x"',
                    {"host": "FIN-1", "at": test_at, "text": "x"}, window=timedelta(days=7),
                    searched_from=start, searched_to=end)
    assert out["found"] is False and "inside the searched time" in out["detail"]
    assert conn.calls == []


def test_query_evidence_records_windows_and_assessment_cutoff(store, monkeypatch):
    llm = ScriptedLLM(lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"})
    result = QueryResult(rows=ROWS, row_count=1, metadata={"window": {"start": "2026-12-20T00:00:00Z", "end": "2026-12-27T00:00:00Z"}})
    case = setup_case(store, monkeypatch, llm, [result])
    out = Workflow(store).run_case(case["id"])
    ev = out["evidence"][0]
    meta = ev["metadata"]
    assert meta["requested_window"]["start"] and meta["requested_window"]["end"]
    assert meta["effective_window"] == {"start": "2026-12-20T00:00:00Z", "end": "2026-12-27T00:00:00Z"}
    assert meta["query_started_at"] and meta["query_finished_at"]
    assert out["case"]["data"]["assurance"]["assessed_at"]


def test_source_checks_receive_the_recorded_query_window(store, monkeypatch):
    from app import source_checks
    llm = ScriptedLLM(lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"})
    result = QueryResult(rows=ROWS, row_count=1, metadata={"window": {"start": "2026-12-20T00:00:00Z", "end": "2026-12-27T00:00:00Z"}})
    case = setup_case(store, monkeypatch, llm, [result])
    store.update_case(case["id"], data_patch={"known_positives": [{"host": "FIN-1", "at": "2026-12-26T10:00:00Z", "text": "powershell.exe", "hypothesis": "S"}]})
    captured = []
    monkeypatch.setattr(source_checks, "find_test", lambda conn, query, test, **kw: captured.append(kw) or {"found": False, "detail": "not found"})
    Workflow(store).run_case(case["id"])
    assert captured and captured[0]["searched_from"].isoformat().startswith("2026-12-20")
    assert captured[0]["searched_to"].isoformat().startswith("2026-12-27")


# --------------------------------------------------------------------- item 6a
def test_a_threat_recommendation_is_challenged_and_overclaim_is_recorded(store, monkeypatch):
    def analysis(ids):
        return {"findings": [{"id": "F1", "title": "Bob dumped credentials", "severity": "critical", "confidence": "high", "status": "confirmed",
                              "summary": "Claim", "evidence_ids": ids, "evidence_quotes": [{"evidence_id": ids[0], "row_index": 0, "field": "FileName", "quote": "powershell.exe"}]}],
                "outcome_recommendation": "probable_malicious", "severity_recommendation": "critical"}
    challenge = lambda ids: {"reviewed_evidence_ids": ids, "reviewed_rows": quoted_rows_from_ids(ids),
                             "objections": [{"kind": "overclaim", "text": "The row names nobody; the user claim is unsupported.", "evidence_ids": ids, "evidence_quotes": []}]}
    llm = LLM(analysis=analysis, challenge=challenge)
    out, data = run_threat(store, monkeypatch, llm)
    assert any(u.startswith("TASK: Challenge") for _, u in llm.prompts)
    assert data["challenge"]["status"] == "completed" and data["challenge"]["objections"][0]["kind"] == "overclaim"
    assert any("overclaim" in str(x).lower() or "names nobody" in str(x) for x in data["assurance"]["reasons"])
    assert data["challenge"]["same_provider"] is True
    said = assurance.statement(store.get_case(out["case"]["id"]), store.list_evidence(out["case"]["id"]))
    assert any("same AI provider" in x["text"] for x in said["main_limitations"])


def quoted_rows_from_ids(ids):
    return [{"evidence_id": i, "row_index": 0, "field": "FileName", "quote": "powershell.exe"} for i in ids]


def run_threat(store, monkeypatch, llm):
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    out = Workflow(store).run_case(case["id"])
    return out, out["case"]["data"]


# --------------------------------------------------------------------- item 6b
def test_a_quote_outside_the_evidence_window_cannot_confirm(store):
    wf = Workflow(store)
    ev = {"id": "EV-1", "kind": "query", "query_text": "q", "row_count": 1,
          "rows": [{"FileName": "whoami", "DeviceName": "FIN-1", "Timestamp": "2026-12-20T11:30:00Z"}],
          "metadata": {"window": {"start": "2026-12-20T09:00:00Z", "end": "2026-12-20T10:30:00Z"}}}
    finding = {"id": "F1", "title": "Credential dump", "status": "confirmed", "confidence": "high", "severity": "high",
               "evidence_ids": ["EV-1"], "evidence_quotes": [{"evidence_id": "EV-1", "row_index": 0, "field": "FileName", "quote": "whoami"}],
               "entities": [], "iocs": []}
    wf._verify_evidence_quotes([finding], {"EV-1": ev})
    assert finding["evidence_quotes"][0].get("outside_window") is True
    check = {"reasons": [], "supported_empty": []}
    notes = assurance.enforce_on_analysis({"findings": [finding], "outcome_recommendation": "suspicious", "coverage_gaps": []}, [ev], check)
    assert finding["status"] == "suspected" and finding["confidence"] in ("low", "medium")
    assert any("outside the searched time" in n for n in notes)


def test_timeline_must_match_its_cited_rows(store):
    wf = Workflow(store)
    ev = {"id": "EV-1", "kind": "query", "rows": [{"DeviceName": "FIN-1", "AccountName": "bob", "Timestamp": "2026-12-20T10:00:00Z"}], "metadata": {}}
    wrong = [{"timestamp": "2026-12-20T11:30:00Z", "description": "Login", "host": "FIN-1", "actor": "alice", "evidence_ids": ["EV-1"]}]
    assert wf._verify_timeline(wrong, {"EV-1": ev}) == 1
    assert any("time does not match" in x for x in wrong[0]["evidence_mismatch"])
    assert any("actor does not match" in x for x in wrong[0]["evidence_mismatch"])
    missing = [{"timestamp": "2026-12-20T10:00:00Z", "description": "Login", "evidence_ids": []}]
    assert wf._verify_timeline(missing, {"EV-1": ev}) == 1 and "No stored evidence" in missing[0]["evidence_mismatch"][0]
    good = [{"timestamp": "2026-12-20T10:00:00Z", "description": "Login", "host": "FIN-1", "actor": "bob", "evidence_ids": ["EV-1"]}]
    assert wf._verify_timeline(good, {"EV-1": ev}) == 0 and good[0].get("evidence_checked") is True


# --------------------------------------------------------------------- item 6c
def test_later_ai_prompts_see_manual_plan_analyst_finding_and_manual_evidence(store, monkeypatch):
    from app import services
    llm = ScriptedLLM(lambda ids: {"findings": [], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"})
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    cid = case["id"]
    services.record_plan(store, cid, {"text": "MANUAL-PLAN-MARKER: check DNS and proxy logs first."}, "ana")
    manual = store.add_evidence(cid, kind="query", title="MANUAL-EVIDENCE-MARKER", source="By hand", query_text="manual", summary="manual row", rows=ROWS, row_count=1)
    services.record_finding(store, cid, {"title": "MANUAL-FINDING-MARKER", "severity": "high", "description": "A person saw this on FIN-1.",
                                          "hosts": ["FIN-1"], "evidence": [{"evidence_id": manual["id"], "row_index": 0}]}, "ana")
    out = Workflow(store).run_case(cid)
    plan_prompt = llm.prompt("TASK: Build")
    analysis_prompt = llm.prompt("TASK: Analyse")
    for marker in ("MANUAL-PLAN-MARKER", "MANUAL-FINDING-MARKER", "MANUAL-EVIDENCE-MARKER"):
        assert marker in plan_prompt and marker in analysis_prompt
    assert "<untrusted_data" in plan_prompt and "analyst recorded context" in plan_prompt
    assert "<untrusted_data" in analysis_prompt and "analyst recorded context" in analysis_prompt
    data = out["case"]["data"]
    assert data["manual_plan"]["text"].startswith("MANUAL-PLAN-MARKER")
    stored = store.list_case_findings(cid)
    assert any(f["title"] == "MANUAL-FINDING-MARKER" and f["source"] == "analyst" for f in stored)
    assert any(e["title"] == "MANUAL-EVIDENCE-MARKER" for e in store.list_evidence(cid))


def test_unresolved_challenge_objection_survives_a_rerun(store, monkeypatch):
    first = lambda ids: {"reviewed_evidence_ids": ids, "reviewed_rows": quoted_rows_from_ids(ids),
                         "objections": [{"kind": "not_searched", "text": "UNIQUE-OBJECTION: DC-02 was not searched.", "evidence_ids": ids, "evidence_quotes": []}]}
    llm = LLM(challenge=first)
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    Workflow(store).run_case(case["id"])
    assert "UNIQUE-OBJECTION" in json.dumps(store.get_case(case["id"])["data"]["challenge"])
    llm.challenge = lambda ids: {"objections": [], "reviewed_evidence_ids": ids, "reviewed_rows": quoted_rows_from_ids(ids)}
    out = Workflow(store).run_case(case["id"])
    data = out["case"]["data"]
    assert any("UNIQUE-OBJECTION" in str(o.get("text")) for o in data["challenge"].get("earlier_objections") or [])
    assert any("UNIQUE-OBJECTION" in str(r) for r in data["assurance"]["reasons"])
    said = assurance.statement(store.get_case(case["id"]), store.list_evidence(case["id"]))
    assert any("UNIQUE-OBJECTION" in str(x) for x in said["not_seen"])


# --------------------------------------------------------------------- item 7
def test_rows_past_the_40_row_cap_are_reported_as_unreviewed(store, monkeypatch):
    llm = ScriptedLLM(lambda ids: {"findings": [], "outcome_recommendation": "inconclusive", "severity_recommendation": "medium"})
    rows = [{"DeviceName": "FIN-1", "CommandLine": f"row {i}"} for i in range(60)]
    rows[40]["CommandLine"] = "mimikatz sekurlsa::logonpasswords"
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=rows, row_count=60)])
    out = Workflow(store).run_case(case["id"])
    prompt = llm.prompt("TASK: Analyse")
    assert '"row_count": 60' in prompt and '"rows_stored": 60' in prompt
    assert '"rows_included": 40' in prompt and '"rows_omitted": 20' in prompt
    assert any("20 evidence row(s)" in w and "more than 40 rows" in w and "not reviewed" in w for w in out["warnings"])
    assert out["run_outcome"] == "partial"
    assert out["case"]["data"]["assurance"]["can_conclude_clear"] is False
    assert "Not every matching row was reviewed." in out["case"]["data"]["assurance"]["reasons"]


def test_source_probes_and_known_tests_are_counted_separately(store, monkeypatch):
    from app import source_checks
    llm = ScriptedLLM(lambda ids: {"findings": [], "outcome_recommendation": "inconclusive", "severity_recommendation": "medium"})
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=ROWS, row_count=1)])
    store.update_case(case["id"], data_patch={"known_positives": [{"host": "FIN-1", "at": "2026-12-20T10:00:00Z", "text": "powershell.exe", "hypothesis": "S"}]})
    monkeypatch.setattr(source_checks, "check_query_source", lambda *a, **k: {"checks": [], "probes": ["probe one", "probe two"]})
    monkeypatch.setattr(source_checks, "find_test", lambda *a, **k: {"found": False, "detail": "not found", "queries_run": 2})
    out = Workflow(store).run_case(case["id"])
    assert out["usage"]["queries"] == 1 and out["usage"]["source_probes"] == 2 and out["usage"]["source_test_queries"] == 2
    run = store.list_runs(case_id=case["id"])[0]
    assert run["usage"]["source_probes"] == 2 and run["usage"]["source_test_queries"] == 2


# --------------------------------------------------------------------- item 8a
def test_cloud_to_cloud_failover_warns_and_local_to_local_stays_quiet(store, monkeypatch):
    from app.providers import LLMResponse
    for name, kind, failover in (("Primary Co", "anthropic", True), ("Backup Co", "anthropic", True)):
        store.add_provider({"name": name, "kind": kind, "model": "m", "api_key": "x", "is_default": name == "Primary Co", "failover_enabled": failover})
    primary = store.get_provider(None, include_secret=True)

    class LLM:
        def __init__(self, cfg): self.name = cfg["name"]
        def complete(self, system, user, *, max_tokens=None):
            if self.name == "Primary Co":
                raise RuntimeError("primary down")
            return LLMResponse(text="{}", model="m", usage={})

    monkeypatch.setattr("app.workflow.provider_to_llm", LLM)
    state = {"warnings": []}
    _, used = Workflow(store)._complete_with_failover(primary, "s", "u", max_tokens=5, state=state)
    assert used["name"] == "Backup Co"
    assert any("'Backup Co' outside your network received the data" in w for w in state["warnings"])
    # Local to local stays quiet.
    local1 = store.add_provider({"name": "Local One", "kind": "ollama", "model": "m", "api_key": "x", "is_default": True, "failover_enabled": True})
    local2 = store.add_provider({"name": "Local Two", "kind": "ollama", "model": "m", "api_key": "x", "failover_enabled": True, "failover_priority": 1})
    primary_local = store.get_provider(local1, include_secret=True)

    class LocalLLM:
        def __init__(self, cfg): self.name = cfg["name"]
        def complete(self, system, user, *, max_tokens=None):
            if self.name == "Local One":
                raise RuntimeError("local down")
            return LLMResponse(text="{}", model="m", usage={})

    monkeypatch.setattr("app.workflow.provider_to_llm", LocalLLM)
    local_state = {"warnings": []}
    _, used_local = Workflow(store)._complete_with_failover(primary_local, "s", "u", max_tokens=5, state=local_state)
    assert used_local["name"] == "Local Two" and local_state["warnings"] == []


def test_ask_reports_the_fallback_provider_and_warning(store, monkeypatch):
    from app.providers import LLMResponse
    from app import services
    store.add_provider({"name": "House", "kind": "ollama", "model": "local", "api_key": "x", "is_default": True, "failover_enabled": True})
    store.add_provider({"name": "Cloud", "kind": "anthropic", "model": "cloud-model", "api_key": "x", "failover_enabled": True})
    cid = store.create_case("hunt", "H", {"hypothesis": "h"}, phase="execute")["id"]
    ev = store.add_evidence(cid, kind="query", title="Rows", source="unit", query_text="q", rows=[{"DeviceName": "FIN-1"}], row_count=1)

    class AskLLM:
        def __init__(self, cfg): self.name = cfg["name"]
        def complete(self, system, user, *, max_tokens=None):
            if self.name == "House":
                raise RuntimeError("local down")
            return LLMResponse(text=json.dumps({"answer": f"FIN-1 appears in {ev['id']} [EV-{ev['id'][3:]}].", "citations": [ev["id"]], "uncertainty": "Only stored evidence was reviewed."}),
                               model="cloud-model", usage={"input_tokens": 2, "output_tokens": 2})

    monkeypatch.setattr("app.workflow.provider_to_llm", AskLLM)
    out = services.ask_case(store, cid, {"question": "Which host?"}, "ana")
    qa = out["qa"]
    assert qa["provider"] == "Cloud" and qa["model"] == "cloud-model"
    assert qa["warnings"] and any("Cloud" in w and "outside your network" in w for w in qa["warnings"])
    assert "outside your network" in qa["uncertainty"]
    audit = next(a for a in store.list_audit(limit=30, object_id=cid) if a["action"] == "case.asked")
    assert audit["detail"].get("provider") == "Cloud" and audit["detail"].get("warnings")
