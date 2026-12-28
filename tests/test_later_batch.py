"""Tests for the later-batch backend: counterevidence/quotes, recheck, case Q&A,
optional encrypted LLM recording, coverage rows/matrix and built-in templates."""
from __future__ import annotations

import json
import re

from fastapi.testclient import TestClient

from app.connectors import QueryResult
from app.db import Store
from app.main import create_app
from app.methodology import hypothesis_standard_errors
from app.providers import LLMResponse
from offline.seed import add_stand_ins


def _make_hunt(store, title="Later batch test"):
    return store.create_case("hunt", title, {
        "hypothesis": "An adversary is testing later batch features on finance workstations in a bounded exercise.",
        "disproving_condition": "No evidence is found in the bounded dataset.",
        "asset_scope": "Finance workstations",
        "priority_factors": {"asset_impact": 2, "threat_relevance": 2, "data_availability": 2, "detection_gap": 2},
    }, phase="intake")


def _fresh(tmp_path, monkeypatch, llm):
    store = Store(tmp_path / "later.db")
    add_stand_ins(store)
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: llm)
    app = create_app(store)
    client = TestClient(app)
    client.get("/")
    token = client.cookies.get("volk_csrf")
    client.headers.update({"X-CSRF-Token": token})
    return store, client


def _add_provider(store, name="Fake OpenAI", model="counter-model", kind="openai", **extra):
    data = {"name": name, "kind": kind, "model": model, "api_key": "test", "is_default": True, "config": {}}
    data.update(extra)
    return store.add_provider(data)


def _demo_hunt(store):
    return [c for c in store.list_cases(kind="hunt") if c["data"].get("findings")][0]


class CounterEvidenceLLM:
    def __init__(self):
        self.prompts = []

    def complete(self, system, user, *, max_tokens=None):
        self.prompts.append((system, user))
        if "Build the threat hunt plan" in user:
            payload = {
                "plan_summary": "One query", "hypotheses": [], "mcp_requests": [], "intel_indicators": [],
                "queries": [{"title": "Encoded PS", "query": "#event_simpleName=ProcessRollup2 powershell",
                             "language": "crowdstrike_cql"}],
            }
        elif "Analyse the collected evidence" in user:
            ids = re.findall(r"EV-[A-F0-9]{6,12}", user)
            ev_id = ids[0]
            payload = {
                "findings": [{
                    "id": "F1", "title": "Encoded PowerShell from Excel", "severity": "high", "confidence": "high",
                    "status": "confirmed", "summary": "Confirmed by process telemetry.",
                    "technique_ids": ["T1059.001"], "evidence_ids": [ev_id], "counter_evidence_ids": [ev_id],
                    "confidence_rationale": "Direct process lineage and encoded command in the same row.",
                    "alternative_explanations": ["Benign IT automation — rejected because the parent is EXCEL.EXE."],
                    "evidence_quotes": [
                        {"evidence_id": ev_id, "row_index": 0, "field": "command_line", "quote": "Invoice_Dec2026.xlsm"},
                        {"evidence_id": ev_id, "row_index": 0, "field": "command_line", "quote": "text-not-in-row"},
                        {"evidence_id": ev_id, "row_index": 99, "field": "command_line", "quote": "Invoice_Dec2026.xlsm"},
                    ],
                    "entities": [], "iocs": [],
                }],
                "entities": [], "timeline": [], "coverage_gaps": [], "detection_proposals": [],
                "new_hypotheses": [], "outcome_recommendation": "escalated", "severity_recommendation": "high",
                "response_plan": {"notes": "", "actions": []},
            }
        else:
            payload = {"executive_summary": "Summary", "technical_summary": "Technical summary",
                       "customer_notice": "Notice", "recommendations": ["Review"], "next_steps": ["Next"]}
        return LLMResponse(text=json.dumps(payload), model="counter-model",
                           usage={"input_tokens": 10, "output_tokens": 5})


def test_counterevidence_rationale_and_verified_evidence_quotes(tmp_path, monkeypatch):
    llm = CounterEvidenceLLM()
    store, client = _fresh(tmp_path, monkeypatch, llm)
    pid = _add_provider(store)
    case = _make_hunt(store, "Counterevidence run")
    r = client.post(f"/api/cases/{case['id']}/run", json={"provider_id": pid})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["run_outcome"] == "partial"  # one quote is not in the evidence
    run = store.get_run(j["run_id"])
    assert any("Dropped 1 evidence quote(s)" in w for w in run["data"]["warnings"])
    findings = client.get("/api/findings", params={"case_id": case["id"]}).json()["findings"]
    assert len(findings) == 1
    f = findings[0]
    ev_id = f["evidence_ids"][0]
    assert f["counter_evidence_ids"] == [ev_id]
    assert f["confidence_rationale"].startswith("Direct process lineage")
    assert f["alternative_explanations"] and "EXCEL.EXE" in f["alternative_explanations"][0]
    # Only the quote that verbatim matches the stored row/field survives.
    assert len(f["evidence_quotes"]) == 1
    q = f["evidence_quotes"][0]
    assert q["evidence_id"] == ev_id and q["row_index"] == 0 and q["field"] == "command_line"
    assert "Invoice_Dec2026.xlsm" in q["quote"]
    ev = store.get_evidence(ev_id)
    assert q["quote"].lower() in str(ev["rows"][0]["command_line"]).lower()
    # Single-finding endpoint exposes the same fields.
    one = client.get(f"/api/findings/{f['id']}").json()["finding"]
    assert one["counter_evidence_ids"] == [ev_id] and one["evidence_quotes"] == f["evidence_quotes"]
    # Report payload carries them for analyst/reviewer and hides them from executives;
    # Markdown renders rationale, alternatives, counter-evidence and quotes.
    analyst = client.get(f"/api/cases/{case['id']}/report?format=json&audience=analyst").json()
    af = analyst["findings"][0]
    assert af["counter_evidence_ids"] == [ev_id] and af["confidence_rationale"] and af["evidence_quotes"]
    execu = client.get(f"/api/cases/{case['id']}/report?format=json&audience=executive").json()
    ef = execu["findings"][0]
    assert ef["counter_evidence_ids"] == [] and ef["confidence_rationale"] == "" and ef["evidence_quotes"] == []
    md = client.get(f"/api/cases/{case['id']}/report?format=md&audience=analyst").text
    for needle in ("**Confidence rationale:**", "**Alternative explanations considered:**", "**Counter-evidence:**",
                   "**Evidence quotes:**", "Invoice_Dec2026.xlsm"):
        assert needle in md, needle
    md_exec = client.get(f"/api/cases/{case['id']}/report?format=md&audience=executive").text
    assert "Invoice_Dec2026.xlsm" not in md_exec
    # Invalid counter-evidence IDs are removed and reported like other bad citations.
    wf = client.app.state.workflow
    clean, removed = wf._normalise_analysis({"findings": [{"id": "F9", "title": "x", "status": "inconclusive",
                                                           "counter_evidence_ids": ["EV-NOPE-1"]}]}, {"kind": "hunt", "data": {}}, set())
    assert clean["findings"][0]["counter_evidence_ids"] == [] and "EV-NOPE-1" in removed


def test_finding_recheck_verdicts_and_history(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    hunt = _demo_hunt(store)
    cid = hunt["id"]
    findings = csrf_client.get("/api/findings", params={"case_id": cid}).json()["findings"]
    f = findings[0]
    before_ev = len(store.list_evidence(cid))
    before_status, before_disp = f["ai_status"], f["human_disposition"]
    r = csrf_client.post(f"/api/findings/{f['id']}/recheck", json={"time_range": "30d"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["ok"] and j["verdict"] == "still_reproducible"
    assert j["evidence_ids"] and all(x.startswith("EV-") for x in j["evidence_ids"])
    assert any(x["status"] == "ran" and x["row_count"] > 0 for x in j["results"])
    after_ev = store.list_evidence(cid)
    assert len(after_ev) == before_ev + len(j["evidence_ids"])
    new_ev = store.get_evidence(j["evidence_ids"][0])
    assert new_ev["metadata"].get("recheck") is True and new_ev["metadata"].get("finding_id") == f["id"]
    assert new_ev["params"].get("time_range") == "30d"
    hist = csrf_client.get(f"/api/findings/{f['id']}/rechecks").json()
    assert hist["count"] == 1 and hist["rechecks"][0]["verdict"] == "still_reproducible"
    one = csrf_client.get(f"/api/findings/{f['id']}").json()["finding"]
    assert one["ai_status"] == before_status and one["human_disposition"] == before_disp  # never overwritten
    assert len(one["rechecks"]) == 1
    mirror = next(x for x in store.get_case(cid)["data"]["findings"] if x.get("finding_id") == f["id"])
    assert mirror["last_recheck"]["verdict"] == "still_reproducible"
    assert any(a["action"] == "finding.rechecked" and a["object_id"] == f["id"] for a in store.list_audit(limit=100))
    assert csrf_client.post("/api/findings/FND-NOPE/recheck", json={}).status_code == 404

    # No rows returned -> not_observed (monkeypatch connector result); recorded as evidence.
    class EmptyConnector:
        query_language = "crowdstrike_cql"

        def run_query(self, query, *, time_range="7d", limit=None, metadata=None):
            return QueryResult(rows=[], columns=[], row_count=0, truncated=False, metadata={})

    monkeypatch.setattr("app.services.build_connector", lambda cfg: EmptyConnector())
    r = csrf_client.post(f"/api/findings/{f['id']}/recheck", json={"time_range": "24h"})
    assert r.status_code == 200 and r.json()["verdict"] == "not_observed"
    fixed_ev = store.get_evidence(r.json()["evidence_ids"][0])
    assert fixed_ev["row_count"] == 0 and fixed_ev["kind"] == "query"

    # A cited query blocked by the policy guard cannot be re-run -> inconclusive.
    monkeypatch.undo()
    blk = _make_hunt(store, "Blocked recheck")
    ev = store.add_evidence(blk["id"], kind="query", title="Blocked query evidence", source="unit", metadata={"connector_id": store.get_connector(None)["id"], "connector_kind": store.get_connector(None)["kind"]},
                            query_text="index=main | collect index=evil", rows=[{"hostname": "FIN-WS-014"}], row_count=1)
    rows = store.replace_case_findings(blk["id"], None, [{
        "id": "F1", "title": "Blocked finding", "severity": "medium", "confidence": "low", "status": "suspected",
        "summary": "x", "technique_ids": [], "evidence_ids": [ev["id"]],
    }])
    data = dict(store.get_case(blk["id"])["data"])
    data["findings"] = [{**rows[0], "id": "F1", "finding_id": rows[0]["id"], "status": "suspected", "evidence_ids": [ev["id"]]}]
    data["queries"] = [{"id": "Q1", "title": "Bad query", "query": "index=main | collect index=evil", "evidence_id": ev["id"], "status": "completed"}]
    store.update_case(blk["id"], data=data)
    r = csrf_client.post(f"/api/findings/{rows[0]['id']}/recheck", json={})
    assert r.status_code == 200 and r.json()["verdict"] == "inconclusive"
    assert r.json()["results"][0]["status"] == "blocked"

    # Finding with no cited query -> inconclusive with no new evidence.
    inc_case = _make_hunt(store, "No query recheck")
    iev = store.add_evidence(inc_case["id"], kind="intel", title="Intel evidence", source="unit", summary="s", rows=[{"indicator": "x"}], row_count=1)
    irows = store.replace_case_findings(inc_case["id"], None, [{
        "id": "F1", "title": "Intel-only finding", "severity": "low", "confidence": "low", "status": "inconclusive",
        "summary": "x", "technique_ids": [], "evidence_ids": [iev["id"]],
    }])
    r = csrf_client.post(f"/api/findings/{irows[0]['id']}/recheck", json={})
    assert r.status_code == 200 and r.json()["verdict"] == "inconclusive" and r.json()["evidence_ids"] == []
    # Closed cases are read-only for recheck too.
    closed = store.create_case("hunt", "Closed case", {"hypothesis": "h", "disproving_condition": "d", "asset_scope": "s"}, phase="report")
    ev2 = store.add_evidence(closed["id"], kind="query", title="q", source="unit", query_text="x", rows=[], row_count=0)
    crows = store.replace_case_findings(closed["id"], None, [{"id": "F1", "title": "t", "severity": "low", "confidence": "low", "status": "inconclusive", "evidence_ids": [ev2["id"]]}])
    store.update_case(closed["id"], status="closed")
    r = csrf_client.post(f"/api/findings/{crows[0]['id']}/recheck", json={})
    assert r.status_code == 409 and r.json()["code"] == "case_closed"


def test_case_ask_demo_and_real_provider(csrf_client, demo_app, tmp_path, monkeypatch):
    store = demo_app.state.store
    hunt = _demo_hunt(store)
    cid = hunt["id"]
    ev_before = len(store.list_evidence(cid))
    runs_before = len(store.list_runs(case_id=cid))
    r = csrf_client.post(f"/api/cases/{cid}/ask", json={"question": "What is confirmed by the stored evidence?"})
    assert r.status_code == 200, r.text
    j = r.json()
    qa = j["qa"]
    assert j["ok"] and qa["answer"] and qa["citations"]
    assert set(qa["citations"]) <= {e["id"] for e in store.list_evidence(cid)}
    assert qa["provider"] == "Demo provider (offline)"
    assert len(store.list_evidence(cid)) == ev_before and len(store.list_runs(case_id=cid)) == runs_before  # no tools/runs
    hist = csrf_client.get(f"/api/cases/{cid}/qa").json()
    assert hist["count"] == 1 and hist["qa"][0]["id"] == qa["id"]
    assert any(a["action"] == "case.asked" and a["object_id"] == cid for a in store.list_audit(limit=50))
    assert csrf_client.post(f"/api/cases/{cid}/ask", json={"question": ""}).status_code == 400
    assert csrf_client.post("/api/cases/NOPE/ask", json={"question": "hi"}).status_code == 404

    # Real provider: citations validated, invalid ones dropped.
    class AskLLM:
        def __init__(self):
            self.user = ""

        def complete(self, system, user, *, max_tokens=None):
            self.user = user
            ids = re.findall(r"EV-[A-F0-9]{6,12}", user)
            ev_id = ids[0] if ids else "EV-NONE"
            return LLMResponse(
                text=json.dumps({"answer": "Host FIN-WS-014 was observed; see " + ev_id + ".", "citations": [ev_id, "EV-FAKE-99"],
                                 "uncertainty": "Only stored evidence was reviewed."}),
                model="ask-model", usage={"input_tokens": 42, "output_tokens": 12},
            )

    ask_llm = AskLLM()
    store2, client2 = _fresh(tmp_path, monkeypatch, ask_llm)
    pid = _add_provider(store2, model="ask-model")
    c = _make_hunt(store2, "Ask real provider")
    ev = store2.add_evidence(c["id"], kind="query", title="Process evidence", source="unit",
                             query_text="q", rows=[{"hostname": "FIN-WS-014", "command_line": "powershell -enc"}], row_count=1)
    r = client2.post(f"/api/cases/{c['id']}/ask", json={"question": "Which host is involved?", "provider_id": pid})
    assert r.status_code == 200, r.text
    q = r.json()["qa"]
    assert "FIN-WS-014" in q["answer"]
    assert q["citations"] == [ev["id"]] and r.json()["dropped_citations"] == ["EV-FAKE-99"]
    assert "FIN-WS-014" in ask_llm.user
    assert q["uncertainty"].startswith("Only stored evidence was reviewed.") and "do not support calling this case clean" in q["uncertainty"] and q["model"] == "ask-model"
    assert any(a["action"] == "case.asked" for a in store2.list_audit(limit=20))
    usage = client2.get(f"/api/cases/{c['id']}/usage").json()
    assert usage["by_stage"] and usage["by_stage"][0]["stage"] == "ask" and usage["totals"]["calls"] == 1


def test_llm_recording_off_by_default_encrypted_and_retention(tmp_path, monkeypatch):
    class StageLLM:
        def complete(self, system, user, *, max_tokens=None):
            if "Build the threat hunt plan" in user:
                payload = {"plan_summary": "Recorded plan", "hypotheses": [], "mcp_requests": [], "intel_indicators": [],
                           "queries": [{"title": "q", "query": "#event_simpleName=ProcessRollup2 powershell",
                                        "language": "crowdstrike_cql"}]}
            elif "Analyse the collected evidence" in user:
                payload = {"findings": [], "timeline": [], "coverage_gaps": [
                    {"data_source": "EDR", "gap": "partial", "impact": "limited", "recommendation": "collect more"}],
                    "response_plan": {"notes": "", "actions": []}}
            elif user.startswith("TASK: Follow"):
                payload = {"done": True, "queries": []}
            elif user.startswith("TASK: Challenge"):
                payload = {"objections": [], "reviewed_evidence_ids": []}
            else:
                payload = {"executive_summary": "Summary", "technical_summary": "Tech", "customer_notice": "Notice"}
            return LLMResponse(text=json.dumps(payload), model="record-model", usage={"input_tokens": 11, "output_tokens": 7})

    store, client = _fresh(tmp_path, monkeypatch, StageLLM())
    pid = _add_provider(store, model="record-model")
    assert client.get("/api/settings").json()["llm_record_enabled"] is False
    c1 = _make_hunt(store, "Recording off")
    r = client.post(f"/api/cases/{c1['id']}/run", json={"provider_id": pid})
    assert r.status_code == 200 and r.json()["run_outcome"] == "complete"
    lst = client.get("/api/llm-records", params={"case_id": c1["id"]}).json()
    assert lst["enabled"] is False and lst["total"] == 0 and lst["records"] == []

    # Enable recording; run again on a new case.
    r = client.post("/api/settings", json={"llm_record_enabled": True, "llm_record_retention_days": 30})
    assert r.status_code == 200 and r.json()["changes"]["llm_record_enabled"] is True
    assert client.post("/api/settings", json={"llm_record_retention_days": -1}).status_code == 400
    c2 = _make_hunt(store, "Recording on")
    r = client.post(f"/api/cases/{c2['id']}/run", json={"provider_id": pid})
    assert r.status_code == 200 and r.json()["run_outcome"] == "complete"
    lst = client.get("/api/llm-records", params={"case_id": c2["id"]}).json()
    assert lst["enabled"] is True and lst["total"] == 5
    assert sorted(x["stage"] for x in lst["records"]) == ["analyse", "challenge", "follow_up", "plan", "report"]
    assert all("request" not in x and "response" not in x for x in lst["records"])
    assert all(x["request_chars"] > 0 and x["response_chars"] > 0 for x in lst["records"])
    rec_id = next(x["id"] for x in lst["records"] if x["stage"] == "plan")
    # At rest the request/response are encrypted (ciphertext does not contain plaintext prompt text).
    import sqlite3
    with sqlite3.connect(store.path) as conn:
        row = conn.execute("SELECT request_enc, response_enc FROM llm_records WHERE id = ?", (rec_id,)).fetchone()
    assert row and "Build the threat hunt plan" not in (row[0] or "") and "Recorded plan" not in (row[1] or "")
    detail = client.get(f"/api/llm-records/{rec_id}").json()["record"]
    assert "Build the threat hunt plan" in detail["request"] and "Recorded plan" in detail["response"]
    assert detail["model"] == "record-model" and detail["provider_name"] == "Fake OpenAI"
    # Retention purge uses the stored timestamp.
    with sqlite3.connect(store.path) as conn:
        conn.execute("UPDATE llm_records SET ts = '2020-01-01T00:00:00Z' WHERE id = ?", (rec_id,))
        conn.commit()
    r = client.post("/api/llm-records/purge")
    assert r.status_code == 200 and r.json()["deleted"] == 1 and r.json()["retention_days"] == 30
    assert client.get(f"/api/llm-records/{rec_id}").status_code == 404
    # Manual delete.
    remaining = client.get("/api/llm-records", params={"case_id": c2["id"]}).json()["records"]
    assert len(remaining) == 4
    assert client.delete(f"/api/llm-records/{remaining[0]['id']}").status_code == 200
    # Disabling stops further recording.
    client.post("/api/settings", json={"llm_record_enabled": False})
    c3 = _make_hunt(store, "Recording disabled again")
    client.post(f"/api/cases/{c3['id']}/run", json={"provider_id": pid})
    assert client.get("/api/llm-records", params={"case_id": c3["id"]}).json()["total"] == 0


def test_coverage_rows_derived_overrides_and_workspace_matrix(csrf_client, demo_app):
    store = demo_app.state.store
    hunt = _demo_hunt(store)
    cid = hunt["id"]
    r = csrf_client.get(f"/api/cases/{cid}/coverage")
    assert r.status_code == 200
    cov = r.json()
    assert cov["counts"]["total"] >= 2 and cov["rows"]
    assert {x["status"] for x in cov["rows"]} <= {"covered", "partial", "blind", "waived"}
    # The queries returned data, but nothing checked whether the demo source can show the technique.
    assert any(x["status"] == "partial" and x["technique"] and "Volk could not check the log source" in x["reason"] for x in cov["rows"])
    assert not any(x["status"] == "covered" for x in cov["rows"])
    assert any(x["status"] == "blind" for x in cov["rows"])

    # Replace rows: valid overrides persist; validation errors rejected without changing data.
    first_ev = store.list_evidence(cid)[0]["id"]
    rows = [
        {"technique": "T1059.001", "data_source": "Cited evidence", "status": "waived", "reason": "Covered by another control owner.", "evidence_ids": []},
        {"technique": "T1059.001", "data_source": "EDR process telemetry", "status": "covered", "evidence_ids": [first_ev]},
        {"technique": "T1204.002", "data_source": "Email telemetry", "status": "blind", "reason": "Mailbox telemetry is not ingested."},
    ]
    bad_calls = [
        {"rows": [{"technique": "T1", "data_source": "x", "status": "bogus"}]},
        {"rows": [{"technique": "T1", "data_source": "x", "status": "waived"}]},
        {"rows": [{"technique": "T1", "data_source": "x", "status": "blind"}]},
        {"rows": [{"technique": "T1", "data_source": "x", "status": "covered", "evidence_ids": ["EV-NOPE"]}]},
        {"rows": [{"technique": "T1", "data_source": "x", "status": "covered"}, {"technique": "T1", "data_source": "X", "status": "partial"}]},
        {"rows": [{"technique": "", "data_source": "", "status": "covered"}]},
        {"rows": "not-a-list"},
    ]
    for body in bad_calls:
        resp = csrf_client.put(f"/api/cases/{cid}/coverage", json=body)
        assert resp.status_code == 400, body
    assert csrf_client.get(f"/api/cases/{cid}/coverage").json()["counts"]["total"] == cov["counts"]["total"]  # unchanged

    r = csrf_client.put(f"/api/cases/{cid}/coverage", json={"rows": rows})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ok"] and out["counts"] == {"covered": 1, "partial": 0, "blind": 1, "waived": 1, "total": 3}
    saved = csrf_client.get(f"/api/cases/{cid}/coverage").json()
    assert saved["rows"] == out["rows"] and all(x["source"] == "manual" for x in saved["rows"])
    assert any(a["action"] == "coverage.updated" for a in store.list_audit(limit=50, object_id=cid))

    # Workspace matrix aggregates rows across cases with case links and mixed status detection.
    ws = csrf_client.get("/api/coverage").json()
    assert ws["rows"] and ws["counts"]["total"] >= 3
    t1059 = next(x for x in ws["rows"] if x["technique"] == "T1059.001" and x["data_source"] == "Cited evidence")
    assert t1059["status"] == "waived" and any(c["case_id"] == cid and c["status"] == "waived" for c in t1059["cases"])
    assert any(x["status"] == "blind" for x in ws["rows"])

    # A workflow re-run preserves analyst-maintained rows (manual wins over analysis).
    rr = csrf_client.post(f"/api/cases/{cid}/run", json={})
    assert rr.status_code == 200
    after = csrf_client.get(f"/api/cases/{cid}/coverage").json()["rows"]
    manual = [x for x in after if x["source"] == "manual"]
    assert any(x["technique"] == "T1059.001" and x["data_source"] == "Cited evidence" and x["status"] == "waived" for x in manual)
    assert any(x["data_source"] == "EDR process telemetry" and x["status"] == "covered" for x in manual)


def test_builtin_and_custom_templates_api(csrf_client):
    r = csrf_client.get("/api/templates")
    assert r.status_code == 200
    j = r.json()
    builtins = [t for t in j["templates"] if t["builtin"]]
    assert len(builtins) >= 8 and j["count"] == len(j["templates"])
    for t in builtins:
        assert {"id", "name", "kind", "description", "data", "builtin"} <= set(t)
    hunts = csrf_client.get("/api/templates", params={"kind": "hunt"}).json()["templates"]
    assert hunts and all(t["kind"] == "hunt" for t in hunts)
    for t in hunts:
        data = t["data"]
        assert hypothesis_standard_errors({k: data.get(k) for k in ("hypothesis", "disproving_condition", "asset_scope")}) == []
        assert data.get("title") and data.get("technique_ids") and data.get("priority_factors")
    assert csrf_client.get("/api/templates", params={"kind": "bogus"}).status_code == 400
    # A built-in template can be submitted directly to POST /api/cases.
    tpl = hunts[0]
    created = csrf_client.post("/api/cases", json={**tpl["data"], "kind": "hunt"})
    assert created.status_code == 200, created.text
    assert csrf_client.get(f"/api/templates/{tpl['id']}").json()["template"]["id"] == tpl["id"]

    # Validation failures.
    assert csrf_client.post("/api/templates", json={"name": "", "kind": "hunt", "data": tpl["data"]}).status_code == 400
    assert csrf_client.post("/api/templates", json={"name": "No hypothesis", "kind": "hunt", "data": {"asset_scope": "x"}}).status_code == 400
    assert csrf_client.post("/api/templates", json={"name": "Bad kind", "kind": "other", "data": {}}).status_code == 400
    assert csrf_client.post("/api/templates", json={"name": "Bad incident", "kind": "incident", "data": {}}).status_code == 400

    # Create, read, update, delete user templates; built-ins are read-only.
    payload = {"name": "My custom hunt", "kind": "hunt", "description": "Custom", "data": {
        "title": "Custom hunt", "hypothesis": "An adversary is using a custom technique on test systems for detection coverage purposes.",
        "disproving_condition": "No unusual activity is observed in the test telemetry.", "asset_scope": "Test systems",
        "technique_ids": "T1059.001", "priority_factors": {"asset_impact": 3, "threat_relevance": 2, "data_availability": 2, "detection_gap": 2},
    }}
    r = csrf_client.post("/api/templates", json=payload)
    assert r.status_code == 200, r.text
    user_tpl = r.json()["template"]
    assert user_tpl["builtin"] is False and user_tpl["name"] == "My custom hunt" and user_tpl["data"]["asset_scope"] == "Test systems"
    tid = user_tpl["id"]
    assert csrf_client.patch(f"/api/templates/{tid}", json={"name": "Renamed custom hunt", "description": "Updated"}).json()["template"]["name"] == "Renamed custom hunt"
    assert csrf_client.patch(f"/api/templates/{builtins[0]['id']}", json={"name": "hack"}).status_code == 400
    assert csrf_client.delete(f"/api/templates/{builtins[0]['id']}").status_code == 400
    assert csrf_client.patch("/api/templates/TPL-NOPE", json={"name": "x"}).status_code == 404
    assert csrf_client.delete(f"/api/templates/{tid}").status_code == 200
    assert csrf_client.get(f"/api/templates/{tid}").status_code == 404
