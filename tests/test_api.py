from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from app import security
from app.config import settings


def _case_with_findings(store, kind="hunt"):
    return [c for c in store.list_cases(kind=kind) if c["data"].get("findings")][0]


def test_public_pages_render(client, demo_app):
    for path in ("/", "/methodology", "/hunts", "/incidents", "/hunts/new", "/incidents/new",
                 "/detections", "/providers", "/connectors", "/intel", "/mcp", "/query",
                 "/settings", "/audit", "/healthz"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert "Volk" in r.text or path == "/healthz"


def test_case_detail_pages_render(client, demo_app):
    store = demo_app.state.store
    for c in store.list_cases():
        base = "/hunts/" if c["kind"] == "hunt" else "/incidents/"
        r = client.get(base + c["id"])
        assert r.status_code == 200, c["id"]
        for aud in ("analyst", "lead", "manager", "executive"):
            r2 = client.get(base + c["id"] + f"?audience={aud}&view={aud}")
            assert r2.status_code == 200, (c["id"], aud)


def test_csrf_required_for_api_writes(client):
    r = client.post("/api/cases", json={"kind": "hunt"})
    assert r.status_code == 403
    assert "CSRF" in r.json()["error"]


def test_create_hunt_validation_and_creation(csrf_client, demo_app):
    store = demo_app.state.store
    r = csrf_client.post("/api/cases", json={"kind": "hunt", "title": "Bad", "hypothesis": "short", "disproving_condition": "", "asset_scope": ""})
    assert r.status_code == 400 and "Hypothesis" in r.json()["error"]
    payload = {
        "kind": "hunt", "title": "Rundll32 sideloading on finance workstations",
        "hypothesis": "An adversary is using rundll32.exe to load unsigned libraries from user directories on finance workstations.",
        "disproving_condition": "Every load maps to a signed vendor binary in the approved installation path.",
        "asset_scope": "Finance workstations (FIN-WS-*)", "time_range": "7d", "owner": "tester",
        "technique_ids": "T1218.011 T1574.001",
        "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 3},
    }
    r = csrf_client.post("/api/cases", json=payload)
    assert r.status_code == 200 and r.json()["ok"]
    cid = r.json()["id"]
    case = store.get_case(cid)
    assert case["kind"] == "hunt" and case["phase"] == "intake" and case["priority_score"] == 11
    assert "T1218.011" in case["data"]["technique_ids"]
    # Run AI workflow (demo provider + demo connector)
    r = csrf_client.post(f"/api/cases/{cid}/run", json={})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["ok"] and j["evidence_count"] >= 3 and j["finding_count"] >= 1
    case = store.get_case(cid)
    assert case["phase"] == "execute"
    # Intake -> prepare was auto-steped by workflow; advance execute -> act requires outcome
    r = csrf_client.post(f"/api/cases/{cid}/phase", json={"target_phase": "act"})
    assert r.status_code == 400
    r = csrf_client.post(f"/api/cases/{cid}/phase", json={"target_phase": "act", "outcome": "escalated", "note": "Confirmed"})
    assert r.status_code == 400 and "Escalate" in r.json()["error"]
    # Benign outcome can move to act without incident
    r = csrf_client.post(f"/api/cases/{cid}/phase", json={"target_phase": "act", "outcome": "benign_explained", "note": "Documented IT automation", "override_limits": True})
    assert r.status_code == 200 and r.json()["phase"] == "act"
    r = csrf_client.post(f"/api/cases/{cid}/phase", json={"target_phase": "report"})
    assert r.status_code == 200


def test_escalation_copies_evidence_and_preserves_citations(csrf_client, demo_app):
    store = demo_app.state.store
    hunt = _case_with_findings(store, "hunt")
    hid = hunt["id"]
    old_ev = {e["id"] for e in store.list_evidence(hid)}
    r = csrf_client.post(f"/api/cases/{hid}/escalate", json={"severity": "high", "note": "Confirmed malicious activity; preserve evidence."})
    assert r.status_code == 200, r.text
    iid = r.json()["incident_id"]
    inc = store.get_case(iid)
    assert inc["kind"] == "incident" and inc["phase"] == "triage" and inc["severity"] == "high"
    new_ev = store.list_evidence(iid, include_rows=True)
    new_ids = {e["id"] for e in new_ev}
    assert len(new_ev) == len(old_ev)
    assert new_ids.isdisjoint(old_ev)
    # Every evidence citation in the copied incident resolves inside the incident.
    for f in inc["data"]["findings"]:
        assert set(f["evidence_ids"]).issubset(new_ids)
    for t in inc["data"]["timeline"]:
        assert set(t["evidence_ids"]).issubset(new_ids)
    # Hunt now has explicit escalated outcome and linked incident; cannot advance to report? It can now.
    h_after = store.get_case(hid)
    assert h_after["outcome"] == "escalated" and h_after["data"]["escalated_to"] == iid and h_after["phase"] == "act"
    r = csrf_client.post(f"/api/cases/{hid}/phase", json={"target_phase": "report"})
    assert r.status_code == 200
    # Second escalation on the same hunt is blocked.
    r2 = csrf_client.post(f"/api/cases/{hid}/escalate", json={"severity": "high", "note": "Second escalation"})
    assert r2.status_code == 409 and r2.json()["incident_id"] == iid


def test_one_analyst_closes_alone(csrf_client, demo_app):
    store = demo_app.state.store
    hunt = _case_with_findings(store, "hunt")
    hid = hunt["id"]
    r = csrf_client.post(f"/api/cases/{hid}/close", json={"reason": "Done"})
    assert r.status_code == 400 and "outcome" in r.json()["error"]
    csrf_client.post(f"/api/cases/{hid}/phase", json={"target_phase": "act", "outcome": "benign_explained", "note": "test", "override_limits": True})
    csrf_client.post(f"/api/cases/{hid}/phase", json={"target_phase": "report"})
    for old in ({"reviewer": "J. Smith", "decision": "approved"}, {"reviewer": ""}, {"decision": "returned_for_rework", "reason": "x"}):
        r = csrf_client.post(f"/api/cases/{hid}/close", json=old)
        assert r.status_code == 400 and "with a reason only" in r.json()["error"]
    assert csrf_client.post(f"/api/cases/{hid}/close", json={"reason": " "}).status_code == 400
    assert store.get_case(hid)["status"] == "open"
    r = csrf_client.post(f"/api/cases/{hid}/close", json={"reason": "IT job, checked with the owner."})
    assert r.status_code == 200 and r.json()["status"] == "closed"
    assert store.get_case(hid)["status"] == "closed"
    # Closed cases reject new workflow runs and manual queries.
    r = csrf_client.post(f"/api/cases/{hid}/run", json={})
    assert r.status_code == 400
    r = csrf_client.post(f"/api/cases/{hid}/queries", json={"query": "x"})
    assert r.status_code == 409 and r.json()["code"] == "case_closed"


def test_manual_query_and_intel_endpoints(csrf_client, demo_app):
    store = demo_app.state.store
    backlog = [c for c in store.list_cases(kind="hunt") if not c["data"].get("findings") and c["status"] == "open"][0]
    cid = backlog["id"]
    r = csrf_client.post(f"/api/cases/{cid}/queries", json={"query": "#event_simpleName=ProcessRollup2 | head(3)", "title": "Manual check", "limit": 10, "time_range": "7d"})
    assert r.status_code == 200, r.text
    eid = r.json()["evidence_id"]
    ev = csrf_client.get(f"/api/evidence/{eid}").json()["evidence"]
    assert ev["kind"] == "query" and ev["row_count"] >= 1 and ev["result_hash"]
    r = csrf_client.post(f"/api/cases/{cid}/intel", json={"indicator": "185.220.101.42"})
    assert r.status_code == 200 and r.json()["result"]["verdict"] == "malicious"
    r = csrf_client.post(f"/api/cases/{cid}/intel", json={"indicator": "cdn-sync-update.com"})
    assert r.status_code == 200 and r.json()["evidence_id"].startswith("EV-")
    case = store.get_case(cid)
    assert len(case["data"]["intel"]) >= 2
    # Unknown indicator via demo provider is unknown, not an error.
    r = csrf_client.post("/api/intel/lookup", json={"indicator": "8.8.8.8"})
    assert r.status_code == 200 and r.json()["result"]["verdict"] == "benign"
    # GTI collection search requires a google_ti provider -> demo should give clean error.
    r = csrf_client.post("/api/intel/search", json={"query": "APT29"})
    assert r.status_code in (200, 400, 502)
    if r.status_code != 200:
        assert "provider" in r.json()["error"].lower() and "collection/actor search" in r.json()["error"]


def test_connector_provider_ti_and_mcp_api(csrf_client, demo_app):
    store = demo_app.state.store
    # Provider CRUD + masked secrets.
    r = csrf_client.post("/api/providers", json={"name": "Unit Test Claude", "kind": "anthropic", "model": "claude-sonnet-5-6", "api_key": "sk-ant-test-secret-123456", "is_default": False})
    assert r.status_code == 200
    pid = r.json()["id"]
    prov = csrf_client.get("/providers").text
    assert "sk-ant-test-secret" not in prov and "Unit Test Claude" in prov
    assert store.get_provider(pid)["has_api_key"] is True
    assert "api_key" not in store.get_provider(pid)
    assert store.get_provider(pid, include_secret=True)["api_key"] == "sk-ant-test-secret-123456"
    # Connector CRUD; read_only always true.
    r = csrf_client.post("/api/connectors", json={"name": "Test Elastic", "kind": "elastic", "config": {"base_url": "http://127.0.0.1:9200", "index": "logs-*"}, "secret": {"api_key": "abc"}, "enabled": False})
    assert r.status_code == 200
    cid = r.json()["id"]
    conn = store.get_connector(cid, include_secret=True)
    assert conn["read_only"] is True and conn["secret"]["api_key"] == "abc"
    csrf_client.post(f"/api/connectors/{cid}", json={"name": "Test Elastic 2", "config": {"base_url": "http://127.0.0.1:9200", "index": "logs-*"}, "enabled": False})
    assert "Test Elastic 2" in csrf_client.get("/connectors").text and "abc" not in csrf_client.get("/connectors").text
    # TI provider CRUD + masked key.
    r = csrf_client.post("/api/ti-providers", json={"name": "Test GTI", "kind": "google_ti", "api_key": "gti-secret-key-987654", "enabled": False})
    assert r.status_code == 200
    tiid = r.json()["id"]
    assert "gti-secret-key" not in csrf_client.get("/intel").text
    # MCP: demo server exists; toggling allowed works; write tool cannot be enabled.
    servers = store.list_mcp_servers()
    mock = [s for s in servers if s["name"].startswith("Demo Ticketing")][0]
    tools = {t["name"]: t for t in store.list_mcp_tools(server_id=mock["id"])}
    assert tools["get_asset_owner"]["allowed"] is True
    r = csrf_client.post(f"/api/mcp-servers/{mock['id']}/tools/get_asset_owner", json={"allowed": False})
    assert r.status_code == 200 and r.json()["allowed"] is False
    r = csrf_client.post(f"/api/mcp-servers/{mock['id']}/call", json={"tool": "get_asset_owner", "arguments": {"hostname": "FIN-WS-014"}})
    assert r.status_code == 403  # denied
    csrf_client.post(f"/api/mcp-servers/{mock['id']}/tools/get_asset_owner", json={"allowed": True})
    r = csrf_client.post(f"/api/mcp-servers/{mock['id']}/call", json={"tool": "get_asset_owner", "arguments": {"hostname": "FIN-WS-014"}})
    assert r.status_code == 200 and r.json()["ok"] and "Finance Operations" in json.dumps(r.json()["result"])
    # Unknown/non-readonly tool cannot be allowed through the policy endpoint.
    r = csrf_client.post(f"/api/mcp-servers/{mock['id']}/tools/does_not_exist", json={"allowed": True})
    assert r.status_code == 404


def test_detection_approval_needs_a_note_and_nobody_else(csrf_client, demo_app):
    store = demo_app.state.store
    det = store.list_detections()[0]
    send = lambda **b: csrf_client.post(f"/api/detections/{det['id']}/status", json={"status": "approved_for_deployment", **b})  # noqa: E731
    assert send().status_code == 400 and send(note=" ").status_code == 400
    for old in ({"approver": "A. Smith"}, {"approver_role": "admin"}):
        r = send(note="Validated", **old)
        assert r.status_code == 400 and "local-analyst" in r.json()["error"]
    assert send(note="Validated field names and test results.").status_code == 200
    d = store.get_detection(det["id"])
    assert d["status"] == "approved_for_deployment" and d["validation"]["deployed_by_volk"] is False
    assert d["validation"]["approved_by"] == "local-analyst" and d["validation"]["approver_verified"] is False


def test_guard_and_settings_api(csrf_client, demo_app):
    j = csrf_client.get("/api/guard").json()
    assert j["read_only"] is True and j["registered_write_capabilities"] == 0 and j["writes_enabled"] is False
    r = csrf_client.post("/api/settings", json={"workspace_name": "Unit Test WS"})
    assert r.status_code == 200 and demo_app.state.store.get_setting("workspace_name") == "Unit Test WS"


def test_password_auth_when_enabled(monkeypatch, store):
    from fastapi.testclient import TestClient
    from app.main import create_app

    object.__setattr__(settings, "password", "unit-test-password")
    try:
        app = create_app(store)
        c = TestClient(app, follow_redirects=False)
        r = c.get("/")
        assert r.status_code == 303 and r.headers["location"].startswith("/login")
        r = c.get("/api/guard")
        assert r.status_code == 401
        r = c.post("/login", data={"password": "wrong", "next": "/"})
        assert r.status_code == 401
        r = c.post("/login", data={"password": "unit-test-password", "next": "/"})
        assert r.status_code == 303 and r.headers["location"] == "/"
        r = c.get("/")
        assert r.status_code == 200
        r = c.get("/api/guard")
        assert r.status_code == 200
    finally:
        object.__setattr__(settings, "password", None)


def test_execution_mode_defaults_to_read_only():
    from app.config import Settings
    # Default settings load env at import; constructing a fresh Settings reads current env (read_only/unset).
    s = Settings()
    assert s.execution_mode == "read_only"


def test_a_new_workspace_holds_nothing_made_up(store):
    from fastapi.testclient import TestClient

    from app.main import create_app
    c = TestClient(create_app(store))
    assert not (store.list_cases() or store.list_providers() or store.list_connectors() or store.list_ti_providers() or store.list_mcp_servers())
    for path in ("/", "/hunts", "/incidents", "/connectors", "/providers", "/intel", "/mcp", "/query", "/usage", "/settings", "/audit", "/findings", "/entities", "/detections", "/hunts/new", "/incidents/new", "/methodology"):
        r = c.get(path)
        assert r.status_code == 200 and not re.search(r"\bdemo\b|\bmock|synthetic", r.text, re.IGNORECASE), path
    assert c.get("/benchmark").status_code == 404


def test_the_shipped_app_has_no_demo_code():
    app = Path(__file__).resolve().parent.parent / "app"
    words = re.compile(r"\bdemo\b|\bmock|synthetic|tests[./]offline|from offline", re.IGNORECASE)
    found = [f"{f.name}: {line.strip()[:80]}" for f in app.rglob("*") if f.suffix in (".py", ".html", ".js", ".css") and f.name != "tlds.py" for line in f.read_text().splitlines() if words.search(line)]
    assert not found


def test_the_test_only_kinds_do_not_exist_in_the_product():
    code = "from app.connectors import CONNECTORS, CONNECTOR_KINDS; from app.providers import PROVIDER_KINDS; from app.ti import TI_KINDS; print(sorted({*CONNECTORS, *CONNECTOR_KINDS, *PROVIDER_KINDS, *TI_KINDS}))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=Path(__file__).resolve().parent.parent)
    assert out.returncode == 0 and "mock" not in out.stdout and "demo" not in out.stdout and "crowdstrike_ngsiem" in out.stdout


def test_a_new_model_or_ti_source_needs_a_display_name(csrf_client, store):
    providers, ti_sources = len(store.list_providers()), len(store.list_ti_providers())
    for path, body in (
        ("/api/providers", {"name": "   ", "kind": "ollama", "model": "qwen3:8b"}),
        ("/api/ti-providers", {"name": "", "kind": "google_ti", "enabled": False}),
    ):
        r = csrf_client.post(path, json=body)
        assert r.status_code == 400 and "name" in r.json()["error"].lower(), (path, r.text)
    assert len(store.list_providers()) == providers and len(store.list_ti_providers()) == ti_sources
    assert re.search(r'<input name="name"[^>]*\brequired\b', csrf_client.get("/providers").text)
    assert re.search(r'<input name="name"[^>]*\brequired\b', csrf_client.get("/intel").text)


def test_an_existing_kind_outside_the_list_can_still_be_renamed_or_made_default(csrf_client, demo_app):
    store = demo_app.state.store
    pid = store.add_provider({"name": "House demo", "kind": "demo", "model": "m", "is_default": False, "config": {}})
    cid = store.add_connector({"name": "Mock telemetry", "kind": "mock", "config": {"note": "keep"}, "enabled": True})
    tid = store.add_ti_provider({"name": "Demo intel", "kind": "demo", "enabled": True})

    r = csrf_client.post(f"/api/providers/{pid}", json={"name": "Renamed demo", "is_default": True, "base_url": ""})
    assert r.status_code == 200, r.text
    assert (store.get_provider(pid)["kind"], store.get_provider(pid)["is_default"]) == ("demo", True)

    r = csrf_client.post(f"/api/connectors/{cid}", json={"name": "Renamed mock", "config": {"note": "keep"}})
    assert r.status_code == 200, r.text
    assert (store.get_connector(cid)["kind"], store.get_connector(cid)["name"]) == ("mock", "Renamed mock")

    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"name": "Renamed intel"})
    assert r.status_code == 200, r.text
    assert (store.get_ti_provider(tid)["kind"], store.get_ti_provider(tid)["name"]) == ("demo", "Renamed intel")

    for path in (f"/api/providers/{pid}", f"/api/connectors/{cid}", f"/api/ti-providers/{tid}"):
        r = csrf_client.post(path, json={"kind": "not-a-kind"})
        assert r.status_code == 400, (path, r.text)
