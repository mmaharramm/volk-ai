"""Tests for list and search items: page routes, /api/search, nav counts, list filter/sort/page,
case PATCH, per-case run conflict (409) and concurrent-run cap (429)."""
from __future__ import annotations

import json
import time

import pytest

from app.providers import LLMResponse


def _backlog_hunt(store):
    return [c for c in store.list_cases(kind="hunt") if not c["data"].get("findings") and c["status"] == "open"][0]


def _case_with_findings(store):
    return [c for c in store.list_cases(kind="hunt") if c["data"].get("findings")][0]


def test_page_routes_nav_counts_and_search(csrf_client, demo_app):
    store = demo_app.state.store
    for path in ("/findings", "/entities", "/usage"):
        r = csrf_client.get(path)
        assert r.status_code == 200, path
        assert "Volk" in r.text
    # nav_counts additions are rendered in the sidebar.
    html = csrf_client.get("/findings").text
    assert "Findings without a human decision" in html
    assert 'title="Items that need attention"' in html
    # Case detail page renders with the new active_run_id / last_run_outcome context.
    hunt = _case_with_findings(store)
    r = csrf_client.get(f"/hunts/{hunt['id']}")
    assert r.status_code == 200 and "window.VOLK_CASE" in r.text
    inc = store.list_cases(kind="incident")[0]
    assert csrf_client.get(f"/incidents/{inc['id']}").status_code == 200

    empty = csrf_client.get("/api/search", params={"q": ""}).json()
    assert empty["q"] == "" and empty["cases"] == [] and empty["findings"] == [] and empty["entities"] == []
    res = csrf_client.get("/api/search", params={"q": "FIN-WS-014", "limit": 5}).json()
    assert res["q"] == "FIN-WS-014"
    assert any(e["value"] == "FIN-WS-014" and e["case_count"] >= 1 for e in res["entities"])
    assert res["entities"][0] and {"type", "value", "case_count"} <= set(res["entities"][0])
    cases = csrf_client.get("/api/search", params={"q": hunt["id"]}).json()["cases"]
    assert any(c["id"] == hunt["id"] and c["kind"] == "hunt" and c["status"] == "open" for c in cases)
    findings = csrf_client.get("/api/search", params={"q": "FND-"}).json()["findings"]
    assert findings and {"id", "title", "severity", "case_id", "case_kind"} <= set(findings[0])
    ev0 = store.list_evidence(hunt["id"])[0]
    ev = csrf_client.get("/api/search", params={"q": ev0["id"]}).json()
    assert ev["evidence"] and {"id", "title", "case_id", "case_kind"} <= set(ev["evidence"][0])
    assert any(e["id"] == ev0["id"] and e["case_id"] == hunt["id"] and e["case_kind"] == "hunt" for e in ev["evidence"])
    det = csrf_client.get("/api/search", params={"q": "PowerShell"}).json()
    assert det["findings"] or det["detections"] or det["evidence"]
    if det["detections"]:
        assert {"id", "title", "case_id"} <= set(det["detections"][0])
    # limit is applied per category and clamped.
    assert len(csrf_client.get("/api/search", params={"q": "e", "limit": 1}).json()["entities"]) <= 1


def test_list_cases_filter_sort_page_api_and_pages(csrf_client, demo_app):
    store = demo_app.state.store
    all_cases = csrf_client.get("/api/cases").json()
    assert all_cases["total"] >= 3 and all_cases["page"] == 1 and all_cases["page_size"] == 50
    assert all_cases["cases"]
    c0 = all_cases["cases"][0]
    assert {"id", "title", "kind", "status", "phase_label", "priority_score"} <= set(c0)

    hunts = csrf_client.get("/api/cases", params={"kind": "hunt"}).json()
    assert hunts["total"] >= 2 and all(c["kind"] == "hunt" for c in hunts["cases"])
    assert csrf_client.get("/api/cases", params={"kind": "bogus"}).status_code == 400

    search = csrf_client.get("/api/cases", params={"kind": "hunt", "q": "PowerShell"}).json()
    assert search["total"] >= 1 and all("powershell" in c["title"].lower() or "powershell" in json.dumps(c["data"]).lower() for c in search["cases"])
    closed = csrf_client.get("/api/cases", params={"status": "closed"}).json()
    assert closed["total"] == 0
    phase = csrf_client.get("/api/cases", params={"kind": "incident", "phase": "analyze"}).json()
    assert phase["total"] >= 1 and all(c["phase"] == "analyze" for c in phase["cases"])

    prio = csrf_client.get("/api/cases", params={"kind": "hunt", "sort": "priority_desc"}).json()["cases"]
    scores = [c.get("priority_score") or 0 for c in prio]
    assert scores == sorted(scores, reverse=True)
    by_title = csrf_client.get("/api/cases", params={"sort": "title_asc"}).json()["cases"]
    titles = [c["title"].lower() for c in by_title]
    assert titles == sorted(titles)

    p1 = csrf_client.get("/api/cases", params={"page": 1, "page_size": 1, "sort": "title_asc"}).json()
    p2 = csrf_client.get("/api/cases", params={"page": 2, "page_size": 1, "sort": "title_asc"}).json()
    assert p1["page"] == 1 and p1["pages"] == all_cases["total"] and len(p1["cases"]) == 1
    assert p2["page"] == 2 and len(p2["cases"]) == 1 and p2["cases"][0]["id"] != p1["cases"][0]["id"]
    assert p1["filters"]["sort"] == "title_asc" and p1["generated_at"]

    # Page routes accept the same q / sort / page params and still render.
    r = csrf_client.get("/hunts", params={"q": "PowerShell", "sort": "title_asc", "page": 1, "page_size": 10})
    assert r.status_code == 200 and "PowerShell" in r.text and "Impossible travel" not in r.text
    r2 = csrf_client.get("/incidents", params={"q": "web", "status": "open"})
    assert r2.status_code == 200 and "web server" in r2.text.lower()
    assert csrf_client.get("/hunts", params={"status": "closed", "q": "zzzzzz"}).status_code == 200


def test_case_patch_validation_audit_and_protected_fields(csrf_client, demo_app):
    store = demo_app.state.store
    hunt = _backlog_hunt(store)
    cid = hunt["id"]
    old_phase, old_status = hunt["phase"], hunt["status"]
    payload = {
        "title": "Corrected impossible travel hypothesis", "owner": "B. Reviewer", "severity": "high",
        "tags": ["identity", "T1078.004"], "notes": "Scope corrected after asset inventory check.",
        "hypothesis": "An adversary is using stolen finance credentials to sign in from an unusual location and create an inbox rule.",
        "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 2},
        # Protected fields must be ignored by PATCH.
        "phase": "report", "status": "closed", "outcome": "escalated", "findings": [], "evidence": [],
    }
    r = csrf_client.patch(f"/api/cases/{cid}", json=payload)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["ok"] and j["case"]["title"] == "Corrected impossible travel hypothesis"
    assert j["case"]["owner"] == "B. Reviewer" and j["case"]["severity"] == "high"
    assert j["case"]["priority_score"] == 10 and j["case"]["tags"] == ["identity", "T1078.004"]
    assert "data.notes" in j["changed"] and "priority_score" in j["changed"]
    assert "phase" not in j["changed"] and "status" not in j["changed"] and "findings" not in j["changed"]
    after = store.get_case(cid)
    assert after["phase"] == old_phase and after["status"] == old_status and after["outcome"] is None
    assert after["data"]["notes"].startswith("Scope corrected") and after["data"]["priority_score"] == 10
    assert "hypothesis" in after["data"] and after["title"] == "Corrected impossible travel hypothesis"
    audits = [a for a in store.list_audit(limit=50, object_id=cid) if a["action"] == "case.updated"]
    assert audits and "changes" in audits[0]["detail"]
    change = audits[0]["detail"]["changes"]["title"]
    assert change["old"] == hunt["title"] and change["new"] == "Corrected impossible travel hypothesis"

    # Validation failures.
    assert csrf_client.patch(f"/api/cases/{cid}", json={"title": ""}).status_code == 400
    assert csrf_client.patch(f"/api/cases/{cid}", json={"severity": "bogus"}).status_code == 400
    assert csrf_client.patch(f"/api/cases/{cid}", json={"hypothesis": "too short"}).status_code == 400
    assert csrf_client.patch(f"/api/cases/{cid}", json={"tags": "not-a-list"}).status_code == 400
    assert csrf_client.patch(f"/api/cases/{cid}", json={"priority_factors": {"asset_impact": 9}}).status_code == 400
    assert csrf_client.patch("/api/cases/NOPE", json={"title": "x"}).status_code == 404
    # No-op patch reports no changes.
    noop = csrf_client.patch(f"/api/cases/{cid}", json={"title": after["title"]}).json()
    assert noop["changed"] == []
    # Incident context editing requires at least alert source or description.
    inc = store.list_cases(kind="incident")[0]
    assert csrf_client.patch(f"/api/incidents/{inc['id']}", json={"title": "should 404"}).status_code == 404
    r = csrf_client.patch(f"/api/cases/{inc['id']}", json={"summary": "Corrected summary"})
    assert r.status_code == 200 and r.json()["case"]["data"]["summary"] == "Corrected summary"


def test_run_conflict_409_legacy_conflict_and_concurrency_cap(monkeypatch, store):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from offline.seed import add_stand_ins

    add_stand_ins(store)
    plan = {"plan_summary": "One slow planned query", "hypotheses": [], "mcp_requests": [], "intel_indicators": [],
            "queries": [{"title": "Q1", "query": "#event_simpleName=ProcessRollup2 | head(2)", "language": "crowdstrike_cql"}]}

    class SlowLLM:
        def complete(self, system, user, *, max_tokens=None):
            time.sleep(0.45)
            return LLMResponse(text=json.dumps(plan), model="slow-fake", usage={"input_tokens": 20, "output_tokens": 10})

    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: SlowLLM())
    pid = store.add_provider({"name": "Slow Fake", "kind": "openai", "model": "slow-fake", "api_key": "test", "is_default": False, "config": {}})
    app = create_app(store)
    client = TestClient(app)
    client.get("/")
    token = client.cookies.get("volk_csrf")
    client.headers.update({"X-CSRF-Token": token})

    def make_case(title):
        return store.create_case("hunt", title, {
            "hypothesis": "An adversary is testing run reservation on finance workstations in a bounded exercise.",
            "disproving_condition": "No evidence is found in the bounded dataset.",
            "asset_scope": "Finance workstations",
            "priority_factors": {"asset_impact": 2, "threat_relevance": 2, "data_availability": 2, "detection_gap": 2},
        }, phase="intake")

    c1, c2 = make_case("Conflict one"), make_case("Conflict two")

    def wait_terminal(rid):
        for _ in range(150):
            ev = client.get(f"/api/runs/{rid}/events?after=0").json()
            if ev.get("terminal"):
                return ev
            time.sleep(0.03)
        raise AssertionError("run did not terminate")

    # Start on case 1 -> second background start on same case = 409 with active run_id.
    r = client.post(f"/api/cases/{c1['id']}/runs", json={"provider_id": pid})
    assert r.status_code == 202
    rid1 = r.json()["run_id"]
    dup = client.post(f"/api/cases/{c1['id']}/runs", json={"provider_id": pid})
    assert dup.status_code == 409 and dup.json()["run_id"] == rid1 and "error" in dup.json()
    # Legacy sync /run is refused while a run is active, returning the active run id.
    legacy = client.post(f"/api/cases/{c1['id']}/run", json={"provider_id": pid})
    assert legacy.status_code == 409 and legacy.json()["run_id"] == rid1
    # A different case is still allowed (default cap 3).
    r2 = client.post(f"/api/cases/{c2['id']}/runs", json={"provider_id": pid})
    assert r2.status_code == 202
    rid2 = r2.json()["run_id"]

    # Concurrency cap: lower to 1 after both finish, then second case gets 429.
    client.post(f"/api/runs/{rid1}/cancel")
    client.post(f"/api/runs/{rid2}/cancel")
    ev1, ev2 = wait_terminal(rid1), wait_terminal(rid2)
    assert ev1["status"] == "cancelled" and ev2["status"] == "cancelled"
    r = client.post("/api/settings", json={"max_concurrent_runs": 1})
    assert r.status_code == 200 and r.json()["changes"]["max_concurrent_runs"] == 1
    assert client.post("/api/settings", json={"max_concurrent_runs": 0}).status_code == 400
    assert client.post("/api/settings", json={"max_concurrent_runs": 99}).status_code == 400

    r = client.post(f"/api/cases/{c1['id']}/runs", json={"provider_id": pid})
    assert r.status_code == 202
    rid3 = r.json()["run_id"]
    capped = client.post(f"/api/cases/{c2['id']}/runs", json={"provider_id": pid})
    assert capped.status_code == 429 and capped.json()["active_runs"] and "error" in capped.json()
    legacy_capped = client.post(f"/api/cases/{c2['id']}/run", json={"provider_id": pid})
    assert legacy_capped.status_code == 429
    # After the active run finishes (or is cancelled), the reservation is released and a new run starts.
    client.post(f"/api/runs/{rid3}/cancel")
    assert wait_terminal(rid3)["status"] == "cancelled"
    r = client.post(f"/api/cases/{c1['id']}/runs", json={"provider_id": pid})
    assert r.status_code == 202
    rid4 = r.json()["run_id"]
    client.post(f"/api/runs/{rid4}/cancel")
    wait_terminal(rid4)
    # Legacy sync endpoint rotation check continues below.
    client.post("/api/settings", json={"max_concurrent_runs": 3})
    monkeypatch.undo()
    sync = client.post(f"/api/cases/{c1['id']}/run", json={})
    assert sync.status_code == 200 and sync.json()["ok"]
    # Reservation is released: a follow-up background run starts (not 409).
    r = client.post(f"/api/cases/{c1['id']}/runs", json={})
    assert r.status_code == 202
    wait_terminal(r.json()["run_id"])


def test_graph_detection_links_provider_context_and_list_techniques(csrf_client, demo_app):
    store = demo_app.state.store
    hunt = _case_with_findings(store)
    graph = csrf_client.get(f"/api/cases/{hunt['id']}/graph").json()
    det_nodes = [n for n in graph["nodes"] if n["type"] == "detection"]
    assert det_nodes
    for d in det_nodes:
        incoming = [e for e in graph["edges"] if e["to"] == d["id"] and e["relation"] == "leads_to_detection"]
        assert incoming and incoming[0]["from"].startswith("f:"), d["id"]
    # Every linked source finding exists as a finding node.
    finding_nodes = {n["id"] for n in graph["nodes"] if n["type"] == "finding"}
    assert all(e["from"] in finding_nodes for e in graph["edges"] if e["relation"] == "leads_to_detection")
    # New detections persist source_finding_ids in validation.
    det = store.list_detections(case_id=hunt["id"])[0]
    assert det["validation"].get("source_finding_ids")

    # Case detail context now includes providers for the run model picker.
    html = csrf_client.get(f"/hunts/{hunt['id']}").text
    assert "AI model" in html and "Demo provider (offline)" in html and "demo-methodology-v1" in html

    # technique_ids supplied as a JSON list is stored as individual IDs for hunts and incidents.
    base = {
        "hypothesis": "An adversary is using a list technique on finance workstations for detection coverage testing.",
        "disproving_condition": "No unusual activity is observed in the evidence.",
        "asset_scope": "Finance workstations", "title": "List techniques hunt",
        "technique_ids": ["t1059.001", "T1204.002", "T1059.001"],
        "priority_factors": {"asset_impact": 2, "threat_relevance": 2, "data_availability": 2, "detection_gap": 2},
    }
    r = csrf_client.post("/api/cases", json={**base, "kind": "hunt"})
    assert r.status_code == 200, r.text
    h = store.get_case(r.json()["id"])
    assert h["data"]["technique_ids"] == ["T1059.001", "T1204.002"]
    assert h["tags"] == ["T1059.001"]
    r = csrf_client.post("/api/cases", json={"kind": "incident", "title": "List techniques incident",
                                              "alert_source": "EDR alert", "technique_ids": ["T1003.001", "t1059.001"]})
    assert r.status_code == 200, r.text
    inc = store.get_case(r.json()["id"])
    assert inc["data"]["technique_ids"] == ["T1003.001", "T1059.001"]


def test_lists_say_which_cases_have_an_active_run(store):
    from app.services import dashboard_metrics, list_cases_filtered
    busy, idle, done = (store.create_case("hunt", t, {"hypothesis": "x"}, phase="execute")["id"] for t in ("Busy", "Idle", "Done"))
    store.create_run(busy, None)
    ended = store.create_run(done, None)["id"]
    with store.connect() as conn:
        conn.execute("UPDATE runs SET status = 'completed' WHERE id = ?", (ended,))
    want = {busy: True, idle: False, done: False}
    assert {c["id"]: c["running"] for c in list_cases_filtered(store, kind="hunt")["cases"]} == want
    assert {c["id"]: c["running"] for c in dashboard_metrics(store)["recent_cases"]} == want
