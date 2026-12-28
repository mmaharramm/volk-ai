"""Tests for webhook notifications, provider health + opt-in failover and run pause/resume."""
from __future__ import annotations

import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient

from app.db import Store
from app.main import create_app
from app.providers import LLMResponse, ProviderError
from offline.seed import add_stand_ins


def _fresh(tmp_path, monkeypatch=None, llm=None):
    store = Store(tmp_path / "ops.db")
    add_stand_ins(store)
    if monkeypatch is not None and llm is not None:
        monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: llm)
    app = create_app(store)
    client = TestClient(app)
    client.get("/")
    token = client.cookies.get("volk_csrf")
    client.headers.update({"X-CSRF-Token": token})
    return store, client


def _make_hunt(store, title="Ops test"):
    return store.create_case("hunt", title, {
        "hypothesis": "An adversary is testing operational features on finance workstations in a bounded exercise.",
        "disproving_condition": "No evidence is found in the bounded dataset.",
        "asset_scope": "Finance workstations",
        "priority_factors": {"asset_impact": 2, "threat_relevance": 2, "data_availability": 2, "detection_gap": 2},
    }, phase="intake")


# ------------------------------------------------------------- notifications
class _FakeResp:
    def __init__(self, status_code=200):
        self.status_code = status_code


def test_notify_channels_settings_dispatch_signature_filter_and_retry(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    assert csrf_client.get("/api/settings").json()["notify_enabled"] is False
    assert csrf_client.get("/api/notify/events").json()["enabled"] is False
    assert "case.escalated" in csrf_client.get("/api/notify/events").json()["events"]

    # Validation.
    assert csrf_client.post("/api/notify/channels", json={"name": "", "url": "https://hooks.example/x"}).status_code == 400
    assert csrf_client.post("/api/notify/channels", json={"name": "Bad", "url": "ftp://hooks.example/x"}).status_code == 400
    assert csrf_client.post("/api/notify/channels", json={"name": "Bad", "url": "https://hooks.example/x", "events": ["nope"]}).status_code == 400

    # Global switch + channel with secret and event filter.
    r = csrf_client.post("/api/settings", json={"notify_enabled": True, "public_base_url": "https://volk.example/"})
    assert r.status_code == 200 and r.json()["changes"]["notify_enabled"] is True
    assert csrf_client.post("/api/settings", json={"public_base_url": "ftp://nope"}).status_code == 400
    r = csrf_client.post("/api/notify/channels", json={
        "name": "SOC hooks", "url": "https://hooks.example/volk", "secret": "s3cret-key", "events": ["case.escalated"],
    })
    assert r.status_code == 200, r.text
    ch = r.json()["channel"]
    cid = ch["id"]
    assert ch["has_secret"] is True and "secret" not in ch and ch["events"] == ["case.escalated"] and ch["enabled"] is True
    listed = csrf_client.get("/api/notify/channels").json()
    assert listed["count"] == 1 and "secret" not in listed["channels"][0] and listed["enabled"] is True

    calls = []

    def fake_post(url, content=None, headers=None, timeout=None):
        calls.append({"url": url, "content": content, "headers": headers, "timeout": timeout})
        return _FakeResp(200)

    monkeypatch.setattr("app.notify.httpx.post", fake_post)

    # Trigger escalation on the demo hunt with findings -> case.escalated webhook.
    hunt = [c for c in store.list_cases(kind="hunt") if c["data"].get("findings")][0]
    r = csrf_client.post(f"/api/cases/{hunt['id']}/escalate", json={"severity": "high", "note": "Confirmed malicious"})
    assert r.status_code == 200, r.text
    assert len(calls) == 1
    call = calls[0]
    assert call["url"] == "https://hooks.example/volk"
    assert call["headers"]["X-Volk-Event"] == "case.escalated"
    expected_sig = "sha256=" + hmac.new(b"s3cret-key", call["content"], hashlib.sha256).hexdigest()
    assert call["headers"]["X-Volk-Signature"] == expected_sig
    payload = json.loads(call["content"])
    assert payload["event"] == "case.escalated" and payload["case_id"] == hunt["id"]
    assert payload["link"] == f"https://volk.example/hunts/{hunt['id']}"
    assert payload["incident_id"].startswith("INC-")
    # Notifications carry metadata only: no evidence ids, rows, queries, findings or raw indicators.
    assert payload["case_title"] == hunt["title"]
    text = call["content"].decode("utf-8")
    for forbidden in ("EV-", "query_text", "rows", "findings", "FIN-WS", "summary", "evidence"):
        assert forbidden not in text, forbidden
    assert "evidence" not in payload and "rows" not in payload
    deliveries = csrf_client.get("/api/notify/deliveries").json()
    assert deliveries["count"] == 1
    d = deliveries["deliveries"][0]
    assert d["status"] == "delivered" and d["http_status"] == 200 and d["attempts"] == 1 and d["event"] == "case.escalated"
    assert d["payload"]["event"] == "case.escalated"

    # Event filtering: a second channel subscribed only to detection.approved is not called for case events.
    r = csrf_client.post("/api/notify/channels", json={
        "name": "Detection hooks", "url": "https://hooks.example/detections", "events": ["detection.approved"],
    })
    det_cid = r.json()["channel"]["id"]
    calls.clear()
    from app.notify import dispatch_event
    dispatch_event(store, "case.closed", case=hunt)
    assert calls == []  # no channel subscribes to case.closed
    # Detection approval triggers the detection channel; simulate a 500 failure first.
    monkeypatch.setattr("app.notify.httpx.post", lambda url, content=None, headers=None, timeout=None: calls.append({"url": url, "headers": headers, "content": content}) or _FakeResp(500))
    det = store.list_detections()[0]
    r = csrf_client.post(f"/api/detections/{det['id']}/status", json={
        "status": "approved_for_deployment", "note": "Validated.",
    })
    assert r.status_code == 200 and len(calls) == 1
    assert calls[0]["url"] == "https://hooks.example/detections" and calls[0]["headers"]["X-Volk-Event"] == "detection.approved"
    det_payload = json.loads(calls[0]["content"])
    assert det_payload["detection_id"] == det["id"] and det_payload["actor"] == "local-analyst"
    assert det_payload["detection_title"] == det["title"] and "Validated." not in json.dumps(det_payload)
    failed = [d for d in csrf_client.get("/api/notify/deliveries").json()["deliveries"] if d["status"] == "failed"]
    assert failed and failed[0]["http_status"] == 500 and failed[0]["error"] == "HTTP 500" and failed[0]["channel_id"] == det_cid
    # Retry succeeds after endpoint recovers; attempts increments.
    monkeypatch.setattr("app.notify.httpx.post", lambda url, content=None, headers=None, timeout=None: _FakeResp(204))
    r = csrf_client.post(f"/api/notify/deliveries/{failed[0]['id']}/retry")
    assert r.status_code == 200 and r.json()["ok"] is True
    retried = r.json()["delivery"]
    assert retried["status"] == "delivered" and retried["attempts"] == 2 and retried["http_status"] == 204

    # Test endpoint bypasses notification enable flag and subscribes nothing.
    monkeypatch.setattr("app.notify.httpx.post", fake_post)
    calls.clear()
    r = csrf_client.post(f"/api/notify/channels/{cid}/test")
    assert r.status_code == 200 and r.json()["ok"] is True and len(calls) == 1
    assert calls[0]["headers"]["X-Volk-Event"] == "test" and json.loads(calls[0]["content"])["message"] == "Volk notification test."

    # Disabled channel and disabled global switch produce no delivery.
    assert csrf_client.patch(f"/api/notify/channels/{cid}", json={"enabled": False, "name": "SOC hooks 2"}).json()["channel"]["name"] == "SOC hooks 2"
    calls.clear()
    dispatch_event(store, "case.escalated", case=hunt)
    assert calls == []
    assert csrf_client.patch(f"/api/notify/channels/{cid}", json={"enabled": True, "clear_secret": True}).json()["channel"]["has_secret"] is False
    csrf_client.post("/api/settings", json={"notify_enabled": False})
    calls.clear()
    dispatch_event(store, "case.escalated", case=hunt)
    assert calls == []
    assert csrf_client.delete(f"/api/notify/channels/{cid}").status_code == 200
    assert csrf_client.delete(f"/api/notify/channels/{cid}").status_code == 404
    assert csrf_client.post("/api/notify/deliveries/DLV-NOPE/retry").status_code == 404


# ------------------------------------------------------ provider health/failover
def test_provider_health_fields_and_test_endpoint(csrf_client, demo_app, monkeypatch):
    providers = csrf_client.get("/api/providers").json()
    assert providers["count"] >= 1 and providers["generated_at"]
    demo = providers["providers"][0]
    for key in ("health", "last_ok_at", "last_error_at", "last_error", "last_latency_ms", "failover_enabled", "failover_priority"):
        assert key in demo, key
    assert demo["health"] == "untested" and demo["failover_enabled"] is False and demo["failover_priority"] == 100

    r = csrf_client.post("/api/providers", json={
        "name": "Health test provider", "kind": "openai", "model": "gpt-test", "api_key": "k",
        "failover_enabled": True, "failover_priority": 5,
    })
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    p = next(x for x in csrf_client.get("/api/providers").json()["providers"] if x["id"] == pid)
    assert p["failover_enabled"] is True and p["failover_priority"] == 5 and p["health"] == "untested"
    assert csrf_client.post("/api/providers", json={"name": "Bad", "kind": "openai", "failover_priority": 1001}).status_code == 400
    assert csrf_client.post(f"/api/providers/{pid}", json={"failover_priority": 1001}).status_code == 400
    assert csrf_client.post(f"/api/providers/{pid}", json={"failover_enabled": False, "failover_priority": 42}).status_code == 200
    p = next(x for x in csrf_client.get("/api/providers").json()["providers"] if x["id"] == pid)
    assert p["failover_enabled"] is False and p["failover_priority"] == 42

    monkeypatch.setattr("app.main.test_provider", lambda cfg: {"ok": True, "message": "Connected to gpt-test.", "model": "gpt-test"})
    r = csrf_client.post(f"/api/providers/{pid}/test")
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["health"] == "healthy"
    assert isinstance(r.json()["latency_ms"], int)
    p = next(x for x in csrf_client.get("/api/providers").json()["providers"] if x["id"] == pid)
    assert p["health"] == "healthy" and p["last_ok_at"] and p["last_latency_ms"] is not None and p["last_error"] == ""
    monkeypatch.setattr("app.main.test_provider", lambda cfg: {"ok": False, "message": "401 unauthorized"})
    r = csrf_client.post(f"/api/providers/{pid}/test")
    assert r.json()["ok"] is False and r.json()["health"] == "error"
    p = next(x for x in csrf_client.get("/api/providers").json()["providers"] if x["id"] == pid)
    assert p["health"] == "error" and "401" in p["last_error"] and p["last_error_at"]


def test_opt_in_provider_failover_and_health_tracking(tmp_path, monkeypatch):
    calls = []

    class FailingLLM:
        def complete(self, system, user, *, max_tokens=None):
            calls.append("primary")
            raise ProviderError("primary down")

    class BackupLLM:
        def complete(self, system, user, *, max_tokens=None):
            calls.append("backup")
            if "Build the threat hunt plan" in user:
                payload = {"plan_summary": "Backup plan", "hypotheses": [], "mcp_requests": [], "intel_indicators": [],
                           "queries": [{"title": "q", "query": "#event_simpleName=ProcessRollup2 powershell",
                                        "language": "crowdstrike_cql"}]}
            elif "Analyse the collected evidence" in user:
                payload = {"findings": [], "timeline": [], "new_hypotheses": [], "response_plan": {"notes": "", "actions": []},
                           "coverage_gaps": [{"data_source": "EDR", "gap": "partial", "impact": "limited", "recommendation": "collect"}]}
            elif user.startswith("TASK: Follow"):
                payload = {"done": True, "queries": []}
            elif user.startswith("TASK: Challenge"):
                payload = {"objections": [], "reviewed_evidence_ids": []}
            else:
                payload = {"executive_summary": "Summary", "technical_summary": "Tech", "customer_notice": "Notice"}
            return LLMResponse(text=json.dumps(payload), model="backup-model", usage={"input_tokens": 9, "output_tokens": 4})

    def pick(cfg):
        return FailingLLM() if cfg.get("model") == "primary-model" else BackupLLM()

    store, client = _fresh(tmp_path, monkeypatch, None)
    monkeypatch.setattr("app.workflow.provider_to_llm", pick)
    primary = store.add_provider({"name": "Primary Co", "kind": "openai", "model": "primary-model", "api_key": "k", "failover_enabled": True, "failover_priority": 10, "config": {}})
    backup = store.add_provider({"name": "Backup Co", "kind": "openai", "model": "backup-model", "api_key": "k", "failover_enabled": True, "failover_priority": 20, "config": {}})
    # A third provider that did NOT opt in must never be called.
    store.add_provider({"name": "Unapproved Co", "kind": "openai", "model": "other-model", "api_key": "k", "failover_enabled": False, "config": {}})

    case = _make_hunt(store, "Failover run")
    r = client.post(f"/api/cases/{case['id']}/run", json={"provider_id": primary})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["run_outcome"] == "complete" and j["evidence_count"] >= 1
    run = store.get_run(j["run_id"])
    assert run["usage"]["tokens"]["total_tokens"] == 65  # five model calls x (9+4)
    assert run["usage"]["steps"]["plan"]["model"] == "backup-model"
    assert run["usage"]["steps"]["plan"].get("failover_from") == "Primary Co"
    assert calls == ["primary", "backup"] * 5
    # Health updated on both providers; usage ledger attributes actual provider/model.
    p1 = store.get_provider(primary)
    p2 = store.get_provider(backup)
    assert p1["health"] == "error" and "primary down" in p1["last_error"] and p1["last_error_at"]
    assert p2["health"] == "healthy" and p2["last_ok_at"] and p2["last_latency_ms"] is not None
    usage = client.get(f"/api/cases/{case['id']}/usage").json()
    assert usage["by_model"] and usage["by_model"][0]["model"] == "backup-model" and usage["by_model"][0]["calls"] == 5
    summary = store.usage_summary(30)
    assert any(x["provider_name"] == "Backup Co" and x["calls"] == 5 for x in summary["by_provider"])

    # Without failover_enabled on the primary, there is no silent fallback to another provider.
    client.post(f"/api/providers/{primary}", json={"failover_enabled": False})
    calls.clear()
    case2 = _make_hunt(store, "No failover run")
    r = client.post(f"/api/cases/{case2['id']}/run", json={"provider_id": primary})
    assert r.status_code == 400 and "primary down" in r.json()["error"]
    assert calls == ["primary"]
    runs = store.list_runs(case_id=case2["id"])
    assert runs[0]["status"] == "failed" and runs[0]["data"]["run_outcome"] == "error"


# --------------------------------------------------------------- pause/resume
class PauseLLM:
    def __init__(self):
        self.plan_calls = 0

    def complete(self, system, user, *, max_tokens=None):
        if "Build the threat hunt plan" in user:
            self.plan_calls += 1
            time.sleep(0.35)
            payload = {"plan_summary": "Slow plan", "hypotheses": [], "mcp_requests": [], "intel_indicators": [],
                       "queries": [{"title": "q", "query": "#event_simpleName=ProcessRollup2 powershell",
                                    "language": "crowdstrike_cql"}]}
        elif "Analyse the collected evidence" in user:
            payload = {"findings": [], "timeline": [], "new_hypotheses": [], "response_plan": {"notes": "", "actions": []},
                       "coverage_gaps": [{"data_source": "EDR", "gap": "partial", "impact": "limited", "recommendation": "collect"}]}
        elif user.startswith("TASK: Follow"):
            payload = {"done": True, "queries": []}
        elif user.startswith("TASK: Challenge"):
            payload = {"objections": [], "reviewed_evidence_ids": [], "reviewed_rows": []}
        else:
            payload = {"executive_summary": "Summary", "technical_summary": "Tech", "customer_notice": "Notice"}
        return LLMResponse(text=json.dumps(payload), model="pause-model", usage={"input_tokens": 5, "output_tokens": 3})


def _wait(client, rid, pred, timeout=8.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = client.get(f"/api/runs/{rid}/events?after=0").json()
        if pred(last):
            return last
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for run {rid}: {last}")


def test_run_pause_resume_and_cancel_while_paused(tmp_path, monkeypatch):
    llm = PauseLLM()
    store, client = _fresh(tmp_path, monkeypatch, llm)
    pid = store.add_provider({"name": "Pause Fake", "kind": "openai", "model": "pause-model", "api_key": "k", "config": {}})
    c1 = _make_hunt(store, "Pause test")
    r = client.post(f"/api/cases/{c1['id']}/runs", json={"provider_id": pid})
    assert r.status_code == 202
    rid = r.json()["run_id"]
    _wait(client, rid, lambda ev: any(e["type"] == "plan_started" for e in ev.get("events", [])))
    p = client.post(f"/api/runs/{rid}/pause")
    assert p.status_code == 200 and p.json()["paused"] is True and p.json()["status"] == "pausing"
    ev = _wait(client, rid, lambda x: any(e["type"] == "run_paused" for e in x.get("events", [])))
    assert ev["paused"] is True and ev["terminal"] is False
    assert not any(e["type"] == "query_started" for e in ev["events"])  # paused before the query starts
    assert client.get(f"/api/runs/{rid}").json()["paused"] is True
    time.sleep(0.2)
    ev = client.get(f"/api/runs/{rid}/events?after=0").json()
    assert ev["terminal"] is False and not any(e["type"] == "query_completed" for e in ev["events"])
    r = client.post(f"/api/runs/{rid}/resume")
    assert r.status_code == 200 and r.json()["paused"] is False and r.json()["status"] == "running"
    final = _wait(client, rid, lambda x: x["terminal"] is True, timeout=10)
    assert final["status"] == "completed" and final["run_outcome"] == "complete" and final["paused"] is False
    types = [e["type"] for e in final["events"]]
    assert types.index("run_paused") < types.index("run_resumed") < types.index("query_completed")
    assert llm.plan_calls == 1
    # Pausing an already finished run is a no-op.
    r = client.post(f"/api/runs/{rid}/pause")
    assert r.status_code == 200 and r.json()["paused"] is False and r.json()["status"] == "completed"

    # Cancel while paused: the run terminates as cancelled and keeps no new query evidence.
    c2 = _make_hunt(store, "Pause then cancel")
    r = client.post(f"/api/cases/{c2['id']}/runs", json={"provider_id": pid})
    rid2 = r.json()["run_id"]
    _wait(client, rid2, lambda ev: any(e["type"] == "plan_started" for e in ev.get("events", [])))
    assert client.post(f"/api/runs/{rid2}/pause").status_code == 200
    _wait(client, rid2, lambda ev: any(e["type"] == "run_paused" for e in ev.get("events", [])))
    assert client.post(f"/api/runs/{rid2}/cancel").status_code == 200
    final2 = _wait(client, rid2, lambda x: x["terminal"] is True)
    assert final2["status"] == "cancelled" and final2["run_outcome"] == "cancelled"
    assert any(e["type"] == "run_cancelled" for e in final2["events"])
    assert not any(e["type"] == "query_completed" for e in final2["events"])
    assert len(store.list_evidence(c2["id"])) == 0
    assert client.post("/api/runs/RUN-NOPE/pause").status_code == 404
    assert client.post("/api/runs/RUN-NOPE/resume").status_code == 404
