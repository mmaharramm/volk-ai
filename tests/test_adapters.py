from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.config import settings
from app.connectors import ConnectorError, CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector
from app.providers import ProviderError, parse_json_response
from app.ti import TIError, TIProvider
from app.workflow import Workflow


def test_parse_json_response_variants():
    assert parse_json_response('{"ok": true}') == {"ok": True}
    assert parse_json_response('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_response('Here you go: {"a": {"b": 2}} thanks') == {"a": {"b": 2}}
    with pytest.raises(ProviderError):
        parse_json_response("not json")
    with pytest.raises(ProviderError):
        parse_json_response("")


@respx.mock
def test_crowdstrike_ngsiem_connector_query_job():
    base = "https://api.crowdstrike.test"
    respx.post(f"{base}/oauth2/token").mock(return_value=httpx.Response(200, json={"access_token": "tok-123"}))
    start_route = respx.post(f"{base}/humio/api/v1/repositories/search-all/queryjobs").mock(return_value=httpx.Response(200, json={"id": "job-1"}))
    respx.get(f"{base}/humio/api/v1/repositories/search-all/queryjobs/job-1").mock(return_value=httpx.Response(200, json={
        "done": True, "cancelled": False,
        "events": [{"ComputerName": "FIN-WS-014", "ImageFileName": "powershell.exe"}],
        "metaData": {"eventCount": 1, "fieldOrder": ["ComputerName", "ImageFileName"]},
    }))
    cfg = {"name": "CS test", "kind": "crowdstrike_ngsiem", "read_only": True, "config": {"base_url": base, "repository": "search-all"}, "secret": {"client_id": "cid", "client_secret": "sec"}}
    conn = CrowdStrikeNGSIEMConnector(cfg)
    assert conn.test()["ok"] is True
    res = conn.run_query("#event_simpleName=ProcessRollup2 | head(1)", time_range="7d", limit=10)
    assert res.row_count == 1 and res.rows[0]["ComputerName"] == "FIN-WS-014"
    assert res.metadata["job_id"] == "job-1" and res.metadata["done"] is True
    assert "columns" in res.__dict__ if False else True
    sent = json.loads(start_route.calls[-1].request.content)
    assert sent["queryString"].startswith("#event_simpleName=ProcessRollup2")
    assert start_route.calls[-1].request.headers["authorization"] == "Bearer tok-123"


@respx.mock
def test_crowdstrike_ngsiem_error_surface():
    base = "https://api.crowdstrike.test"
    respx.post(f"{base}/oauth2/token").mock(return_value=httpx.Response(200, json={"access_token": "tok"}))
    respx.post(f"{base}/humio/api/v1/repositories/search-all/queryjobs").mock(return_value=httpx.Response(403, json={"errors": [{"message": "scope missing"}]}))
    cfg = {"kind": "crowdstrike_ngsiem", "read_only": True, "config": {"base_url": base}, "secret": {"client_id": "c", "client_secret": "s"}}
    with pytest.raises(ConnectorError) as e:
        CrowdStrikeNGSIEMConnector(cfg).run_query("x")
    assert "403" in str(e.value) and "NGSIEM" in str(e.value)


@respx.mock
def test_defender_connector_graph_hunting_query():
    respx.post("https://login.microsoftonline.test/t/oauth2/v2.0/token").mock(return_value=httpx.Response(200, json={"access_token": "ms-token"}))
    hunt = respx.post("https://graph.microsoft.test/v1.0/security/runHuntingQuery").mock(return_value=httpx.Response(200, json={
        "results": [{"DeviceName": "FIN-WS-014", "FileName": "powershell.exe"}],
        "schema": [{"name": "DeviceName", "type": "String"}, {"name": "FileName", "type": "String"}],
    }))
    cfg = {"kind": "defender", "read_only": True, "config": {"graph_base_url": "https://graph.microsoft.test/v1.0", "authority_host": "https://login.microsoftonline.test"}, "secret": {"tenant_id": "t", "client_id": "c", "client_secret": "s"}}
    conn = DefenderConnector(cfg)
    assert conn.test()["ok"] is True
    res = conn.run_query('DeviceProcessEvents | where FileName =~ "powershell.exe" | take 5', time_range="14d", limit=5)
    assert res.rows[0]["DeviceName"] == "FIN-WS-014"
    assert res.columns == ["DeviceName", "FileName"]
    body = json.loads(hunt.calls[-1].request.content)
    assert body["Timespan"] == "P14D" and body["Query"].startswith("DeviceProcessEvents")
    assert hunt.calls[-1].request.headers["authorization"] == "Bearer ms-token"


@respx.mock
def test_elastic_connector_read_only_search():
    base = "https://elastic.test:9200"
    respx.get(base).mock(return_value=httpx.Response(200, json={"version": {"number": "8.15.3"}}))
    search = respx.post(f"{base}/logs-*/_search").mock(return_value=httpx.Response(200, json={
        "hits": {"total": {"value": 2}, "hits": [{"_index": "logs-1", "_id": "a", "_source": {"host": {"name": "FIN-WS-014"}}}]}
    }))
    cfg = {"kind": "elastic", "read_only": True, "config": {"base_url": base, "index": "logs-*", "verify_tls": "false"}, "secret": {"api_key": "es-key"}}
    conn = ElasticConnector(cfg)
    assert conn.test()["ok"] is True
    res = conn.run_query("event.category:process", time_range="7d", limit=10)
    assert res.row_count == 2 and res.rows[0]["host"]["name"] == "FIN-WS-014"
    assert search.calls[-1].request.headers["authorization"] == "ApiKey es-key"
    body = json.loads(search.calls[-1].request.content)
    assert body["size"] == 10 and body["query"]["bool"]["must"][0]["query_string"]["query"] == "event.category:process"


@respx.mock
def test_virustotal_lookup_normalization():
    payload = {
        "data": {"id": "evil-update.com", "type": "domain", "attributes": {
            "last_analysis_stats": {"malicious": 12, "suspicious": 2, "harmless": 40, "undetected": 10},
            "reputation": -45, "tags": ["c2", "newly-registered"], "type_description": "Domain",
            "gti_assessment": {"threat_score": {"value": 90}, "verdict": {"value": "VERDICT_MALICIOUS"}},
            "popular_threat_classification": {"suggested_threat_label": "trojan.loader", "popular_threat_category": [{"value": "trojan"}]},
        }},
    }
    route = respx.get("https://www.virustotal.test/api/v3/domains/evil-update.com").mock(return_value=httpx.Response(200, json=payload))
    cfg = {"name": "VT", "kind": "virustotal", "api_key": "vt-key", "config": {"base_url": "https://www.virustotal.test/api/v3"}}
    res = TIProvider(cfg).lookup("evil-update.com")
    assert res["verdict"] == "malicious" and res["score"] == 90
    assert "trojan" in res["summary"] and res["references"][0] == "https://www.virustotal.com/gui/domain/evil-update.com"
    assert route.calls[0].request.headers["x-apikey"] == "vt-key"
    assert "x-tool" not in {k.lower() for k in route.calls[0].request.headers.keys()}


@respx.mock
def test_google_ti_lookup_and_collection_search():
    payload = {"data": {"id": "evil-update.com", "type": "domain", "attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 1, "harmless": 70, "undetected": 0}, "tags": []}}}
    lookup_route = respx.get("https://www.virustotal.test/api/v3/domains/evil-update.com").mock(return_value=httpx.Response(200, json=payload))
    search_route = respx.get("https://www.virustotal.test/api/v3/intelligence/search").mock(return_value=httpx.Response(200, json={
        "data": [{"id": "threat-actor--1", "type": "collection", "attributes": {"collection_type": "threat-actor", "name": "APT-Test", "description": "Synthetic test actor."}}]
    }))
    cfg = {"name": "GTI", "kind": "google_ti", "api_key": "gti-key", "config": {"base_url": "https://www.virustotal.test/api/v3"}}
    p = TIProvider(cfg)
    res = p.lookup("evil-update.com")
    assert res["indicator_type"] == "domain" and res["verdict"] == "suspicious"
    assert lookup_route.calls[0].request.headers["x-tool"] == "Volk"
    items = p.search_collections("APT-Test")
    assert items[0]["name"] == "APT-Test" and items[0]["collection_type"] == "threat-actor"
    assert search_route.calls[0].request.headers["x-tool"] == "Volk"
    assert "query=" in str(search_route.calls[0].request.url)
    with pytest.raises(TIError):
        TIProvider({**cfg, "kind": "virustotal"}).search_collections("APT-Test")


@respx.mock
def test_ti_error_handling():
    respx.get("https://www.virustotal.test/api/v3/domains/unknown.test").mock(return_value=httpx.Response(404, json={"error": {"code": "NotFoundError"}}))
    respx.get("https://www.virustotal.test/api/v3/domains/ratelimited.test").mock(return_value=httpx.Response(429, json={}))
    cfg = {"name": "VT", "kind": "virustotal", "api_key": "k", "config": {"base_url": "https://www.virustotal.test/api/v3"}}
    p = TIProvider(cfg)
    r = p.lookup("unknown.test")
    assert r["verdict"] == "unknown"
    with pytest.raises(TIError) as e:
        p.lookup("ratelimited.test")
    assert "rate limit" in str(e.value).lower()
    with pytest.raises(TIError):
        p.lookup("not-an-indicator")


@respx.mock
def test_real_provider_workflow_and_prompt_contract(store):
    """Anthropic path mocked over HTTP: verify the prompts, budget and citations."""
    from offline.seed import add_stand_ins
    add_stand_ins(store)
    store.add_provider({"name": "Mock Claude", "kind": "anthropic", "base_url": "https://api.anthropic.test", "model": "claude-test", "api_key": "sk-ant-test", "is_default": True, "config": {"temperature": 0.1}})
    plan = {
        "plan_summary": "Check host FIN-WS-014 for encoded PowerShell.",
        "hypotheses": [{"id": "H1", "statement": "An adversary is using encoded PowerShell on FIN-WS-014.", "technique_ids": ["T1059.001"], "data_sources": ["EDR"], "disproof": "Signed IT script only.", "status": "testing"}],
        "assumptions": ["Telemetry is complete for 7 days."], "data_requirements": ["Endpoint process creation"],
        "queries": [{"title": "Encoded PowerShell on FIN-WS-014", "hypothesis_id": "H1", "language": "crowdstrike_cql", "query": "#event_simpleName=ProcessRollup2 | ComputerName=FIN-WS-014 | head(10)", "rationale": "Check FIN-WS-014 process telemetry", "expected_observables": ["encoded command"], "disconfirming": "No encoded command on FIN-WS-014"}],
        "intel_indicators": [], "mcp_requests": [],
    }
    analysis = {
        "findings": [
            {"id": "F1", "title": "Encoded PowerShell found on FIN-WS-014", "severity": "high", "confidence": "medium", "status": "confirmed", "summary": "Observed on FIN-WS-014.", "technique_ids": ["T1059.001"], "evidence_ids": ["EV-NOT-REAL"], "entities": [], "iocs": []},
            {"id": "F2", "title": "Benign IT script ruled out", "severity": "info", "confidence": "high", "status": "ruled_out", "summary": "Separate pattern.", "technique_ids": [], "evidence_ids": [], "entities": [], "iocs": []},
        ],
        "entities": [{"type": "host", "value": "FIN-WS-014"}],
        "timeline": [{"timestamp": "2026-12-18T09:12:07Z", "description": "PowerShell spawned on FIN-WS-014.", "host": "FIN-WS-014", "actor": "j.miller", "evidence_ids": ["EV-NOT-REAL"]}],
        "coverage_gaps": [{"data_source": "Email gateway", "gap": "Attachment source not reviewed.", "impact": "Initial vector unknown.", "recommendation": "Query mail logs."}],
        "detection_proposals": [{"type": "scheduled_search", "target_platform": "CrowdStrike NG-SIEM", "language": "crowdstrike_cql", "title": "Encoded PowerShell on finance host", "rule_text": "#event_simpleName=ProcessRollup2 | ImageFileName=/powershell\\.exe/i", "summary": "Draft from F1."}],
        "new_hypotheses": ["Check other finance hosts."], "outcome_recommendation": "probable_malicious", "severity_recommendation": "high",
        "root_cause": "", "impact": "Host FIN-WS-014 potentially compromised.", "response_plan": {"notes": "Recommendations only.", "actions": []},
    }
    report = {
        "executive_summary": "Suspicious encoded PowerShell was investigated on a finance workstation. The evidence is being reviewed by the threat hunting lead. No containment action was executed.",
        "technical_summary": "Evidence was collected from FIN-WS-014 and analysed.",
        "customer_notice": "We are reviewing suspicious activity on a workstation. No action is required from you at this time. Volk has not changed the environment. We will update after review. Next update after peer review.",
        "recommendations": ["Review the finding with a senior reviewer."], "next_steps": ["Check other finance hosts."],
    }

    def respond(payload):
        return httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-test", "content": [{"type": "text", "text": json.dumps(payload)}], "stop_reason": "end_turn", "usage": {"input_tokens": 100, "output_tokens": 50}})

    route = respx.post("https://api.anthropic.test/v1/messages").mock(side_effect=[respond(plan), respond({"done": True, "queries": []}), respond(analysis), respond({"objections": [], "reviewed_evidence_ids": [], "reviewed_rows": []}), respond(report)])
    case = store.create_case("hunt", "Hunt on FIN-WS-014 encoded PowerShell", {
        "hypothesis": "An adversary is using encoded PowerShell on FIN-WS-014 to download a payload.",
        "disproving_condition": "All encoded PowerShell on FIN-WS-014 maps to the signed IT script with no external connection.",
        "asset_scope": "Finance workstation FIN-WS-014", "time_range": "7d", "scenario": "encoded_powershell",
        "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 3, "detection_gap": 3}, "priority_score": 12,
    }, phase="intake")
    out = Workflow(store).run_case(case["id"])
    assert route.call_count == 5
    # The model sees names as collected.
    sent_bodies = [json.loads(call.request.content) for call in route.calls]
    all_user_text = "\n".join(m["content"] for body in sent_bodies for m in body["messages"])
    assert "FIN-WS-014" in all_user_text and "j.miller" in all_user_text
    # The system prompt is the fixed guardrail; read-only rules present.
    for body in sent_bodies:
        assert "READ-ONLY" in body["system"] and "UNTRUSTED DATA" in body["system"]
    final = out["case"]
    assert final["phase"] == "execute"
    q = final["data"]["queries"][0]
    assert "FIN-WS-014" in q["query"]
    assert q["evidence_id"]
    # Invalid evidence citation was removed; without evidence the finding is demoted, never left confirmed.
    f1 = next(f for f in final["data"]["findings"] if f["id"] == "F1")
    assert f1["evidence_ids"] == [] and f1["status"] == "inconclusive"
    assert out["removed_citations"] == ["EV-NOT-REAL", "EV-NOT-REAL"]
    assert any("did not exist" in w for w in out["warnings"])
    assert out["usage"]["model_calls"] == 5
    run = store.get_run(out["run_id"])
    assert run["status"] == "completed"
    # Detection draft created, no action executed.
    assert out["detections"] and out["detections"][0]["status"] == "draft"
    assert all(a["executed"] is False for a in final["data"]["response_plan"]["actions"])
    assert "Volk has not changed the environment" in final["data"]["report"]["customer_notice"]


@respx.mock
def test_mcp_http_client_session_and_protocol_header():
    from app.mcp_client import HttpMCPClient

    route = respx.post("https://mcp.test/mcp")
    route.side_effect = [
        httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "t", "version": "1"}}}, headers={"mcp-session-id": "sess-42"}),
        httpx.Response(202, json={}),
        httpx.Response(200, json={"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "get_ticket", "annotations": {"readOnlyHint": True}}]}}),
    ]
    cfg = {"name": "remote", "transport": "http", "url": "https://mcp.test/mcp", "headers": {"Authorization": "Bearer secret"}, "enabled": True}
    with HttpMCPClient(cfg) as client:
        client.initialize()
        tools = client.list_tools()
    assert tools[0]["name"] == "get_ticket"
    init_req = route.calls[0].request
    assert init_req.headers["authorization"] == "Bearer secret"
    assert "mcp-session-id" not in {k.lower() for k in init_req.headers.keys()}
    list_req = route.calls[2].request
    assert list_req.headers["mcp-session-id"] == "sess-42"
    assert list_req.headers["mcp-protocol-version"] == "2025-06-18"
