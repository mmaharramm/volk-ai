"""Custom HTTP/JSON integrations for threat intelligence and telemetry connectors."""
from __future__ import annotations

import base64
import json

import httpx
import pytest
import respx

from app import skills
from app.connectors import CONNECTORS, CONNECTOR_KINDS, QUERY_LANGUAGES, ConnectorError, CustomHTTPConnector, source_identity
from app.policy import check_query
from app.ti import TIError, TIProvider, TI_KINDS, supports_collections, test_ti_provider as run_ti_test
from app.ti_policy import TIPolicyError


@respx.mock
def test_custom_ti_get_maps_fields_and_header():
    route = respx.get("https://ti.internal/api/lookup").mock(return_value=httpx.Response(200, json={
        "result": {
            "verdict": "WEIRD", "score": 87, "severity": "high", "summary": "Known bad in the in-house catalogue.",
            "details": {"source": "in-house", "campaign": "synthetic"},
            "refs": "https://ti.internal/indicator/evil.example",
            "tags": ["c2", "botnet"],
            "engine": {"malicious": 4, "suspicious": 1, "harmless": 5, "undetected": 0},
        }
    }))
    cfg = {"name": "House TI", "kind": "custom_http", "api_key": "secret-key", "config": {
        "base_url": "https://ti.internal/api", "lookup_path": "/lookup", "method": "GET",
        "query_param": "q", "type_param": "kind",
        "verdict_field": "result.verdict", "score_field": "result.score", "severity_field": "result.severity",
        "summary_field": "result.summary", "details_field": "result.details", "references_field": "result.refs",
        "tags_field": "result.tags", "detection_summary_field": "result.engine",
        "verdict_map": json.dumps({"weird": "malicious"}),
    }}
    out = TIProvider(cfg).lookup("evil.example")
    request = route.calls[0].request
    assert request.url.params["q"] == "evil.example" and request.url.params["kind"] == "domain"
    assert request.headers["authorization"] == "Bearer secret-key"
    assert out["verdict"] == "malicious" and out["verdict_source"] == "provider_mapping"
    assert out["provider_verdict"] == "WEIRD" and out["severity"] == "high" and out["score"] == 87
    assert out["detection_summary"] == {"malicious": 4, "suspicious": 1, "harmless": 5, "undetected": 0,
                                        "flagged": 5, "engines_total": 10, "ratio": "5/10"}
    assert out["tags"] == ["c2", "botnet"] and out["references"] == ["https://ti.internal/indicator/evil.example"]
    assert out["details"]["source"] == "in-house" and "Known bad" in out["summary"]


@respx.mock
def test_custom_ti_post_body_query_key_and_benign_caveat():
    route = respx.post("https://ti.internal/api/check").mock(return_value=httpx.Response(200, json={
        "verdict": "CLEAN", "risk": {"score": 4, "level": "low"}, "message": "No adverse records."}))
    cfg = {"name": "House POST", "kind": "custom_http", "api_key": "post-key", "config": {
        "base_url": "https://ti.internal/api", "lookup_path": "/check", "method": "POST",
        "query_param": "observable", "type_param": "kind", "api_key_param": "api_key",
        "verdict_field": "verdict", "score_field": "risk.score", "severity_field": "risk.level",
        "summary_field": "message", "details_field": "",
    }}
    out = TIProvider(cfg).lookup("8.8.8.8", "ip")
    request = route.calls[0].request
    assert request.url.params["api_key"] == "post-key" and "authorization" not in request.headers
    assert json.loads(request.content) == {"observable": "8.8.8.8", "kind": "ip"}
    assert out["verdict"] == "benign" and out["score"] == 4 and out["severity"] == "low"
    assert "does not prove that the indicator is safe" in out["summary"]
    assert out["details"]["verdict"] == "CLEAN" and out["details"]["risk"]["score"] == 4


@respx.mock
def test_custom_ti_url_template_extra_headers_and_test_lookup():
    route = respx.get("https://ti.internal/api/v1/domain/evil.example").mock(return_value=httpx.Response(200, json={"verdict": "suspicious", "score": 55}))
    cfg = {"name": "House Template", "kind": "custom_http", "config": {
        "lookup_url": "https://ti.internal/api/v1/{type}/{indicator}",
        "headers_json": json.dumps({"X-Tenant": "synthetic-tenant"}),
        "test_indicator": "evil.example", "test_type": "domain",
    }}
    out = run_ti_test(cfg)
    assert out["ok"] is True and "suspicious" in out["message"]
    request = route.calls[0].request
    assert request.headers["x-tenant"] == "synthetic-tenant"
    assert "indicator=" not in str(request.url)
    assert TIProvider(cfg).lookup("evil.example")["verdict"] == "suspicious"


@respx.mock
def test_custom_ti_no_record_auth_rate_limit_and_invalid_map():
    base = "https://ti.internal/api"
    cfg = {"name": "House", "kind": "custom_http", "api_key": "k", "config": {"base_url": base, "lookup_path": "/lookup"}}
    respx.get(f"{base}/lookup").mock(return_value=httpx.Response(404, json={}))
    no_record = TIProvider(cfg).lookup("unknown.example")
    assert no_record["verdict"] == "unknown" and no_record["verdict_source"] == "no_record"
    assert "not proof that the indicator is safe" in no_record["summary"]
    respx.get(f"{base}/lookup").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(TIError, match="credentials"):
        TIProvider(cfg).lookup("unknown.example")
    respx.get(f"{base}/lookup").mock(return_value=httpx.Response(429, json={}))
    with pytest.raises(TIError, match="rate limit"):
        TIProvider(cfg).lookup("unknown.example")
    bad_cfg = {**cfg, "config": {**cfg["config"], "verdict_map": json.dumps({"odd": "not-a-verdict"})}}
    respx.get(f"{base}/lookup").mock(return_value=httpx.Response(200, json={"verdict": "odd"}))
    with pytest.raises(TIError, match="verdict_map"):
        TIProvider(bad_cfg).lookup("unknown.example")


@respx.mock
def test_custom_ti_policy_blocks_private_and_owned_before_request():
    route = respx.get("https://ti.internal/api/lookup").mock(return_value=httpx.Response(200, json={"verdict": "unknown"}))
    cfg = {"name": "House", "kind": "custom_http", "config": {"base_url": "https://ti.internal/api", "lookup_path": "/lookup"}}
    with pytest.raises(TIPolicyError):
        TIProvider(cfg).lookup("10.0.0.5")
    with pytest.raises(TIPolicyError):
        TIProvider(cfg, owned_domains=["example.internal"]).lookup("mail.example.internal")
    assert not route.called


@respx.mock
def test_custom_ti_collection_search_opt_in():
    route = respx.get("https://ti.internal/api/collections").mock(return_value=httpx.Response(200, json={
        "items": [{"id": "R1", "type": "report", "title": "Synthetic report", "summary": "Synthetic actor details."}]
    }))
    cfg = {"name": "House search", "kind": "custom_http", "api_key": "k", "config": {
        "base_url": "https://ti.internal/api", "collection_path": "/collections",
        "supports_collections": "true", "collection_query_param": "search", "collection_limit_param": "max",
        "collection_rows_path": "items",
    }}
    assert supports_collections({"kind": "google_ti", "config": {}}) is True
    assert supports_collections({"kind": "virustotal", "config": {}}) is False
    assert supports_collections({"kind": "custom_http", "config": {"supports_collections": "true"}}) is True
    assert supports_collections({"kind": "custom_http", "config": {}}) is False
    items = TIProvider(cfg).search_collections("Synthetic", limit=3)
    request = route.calls[0].request
    assert request.url.params["search"] == "Synthetic" and request.url.params["max"] == "3"
    assert items[0]["name"] == "Synthetic report" and items[0]["collection_type"] == "report"
    with pytest.raises(TIError, match="collection search"):
        TIProvider({**cfg, "config": {**cfg["config"], "supports_collections": "false"}}).search_collections("Synthetic")


@respx.mock
def test_custom_provider_crud_page_and_collection_api(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    r = csrf_client.post("/api/ti-providers", json={
        "name": "House TI API", "kind": "custom_http", "api_key": "house-secret", "enabled": True,
        "config": {"base_url": "https://ti.internal/api", "lookup_path": "/lookup", "verdict_field": "verdict"},
    })
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    stored = store.get_ti_provider(pid, include_secret=True)
    assert stored["kind"] == "custom_http" and stored["api_key"] == "house-secret"
    assert stored["config"]["verdict_field"] == "verdict"
    page = csrf_client.get("/intel").text
    assert "Custom HTTP / JSON API" in page and "House TI API" in page and "house-secret" not in page
    r = csrf_client.post(f"/api/ti-providers/{pid}", json={"name": "House TI API renamed", "config": {**stored["config"], "lookup_path": "/v2/lookup"}})
    assert r.status_code == 200 and store.get_ti_provider(pid)["name"] == "House TI API renamed"
    assert store.get_ti_provider(pid, include_secret=True)["config"]["lookup_path"] == "/v2/lookup"
    # Default collection search finds an opted-in custom provider.
    respx.get("https://ti.internal/api/v2/collections").mock(return_value=httpx.Response(200, json={"data": [{"id": "C1", "name": "Synthetic collection", "type": "report"}]}))
    csrf_client.post(f"/api/ti-providers/{pid}", json={"config": {**store.get_ti_provider(pid)["config"], "supports_collections": "true", "collection_path": "/v2/collections", "collection_rows_path": "data"}})
    res = csrf_client.post("/api/intel/search", json={"query": "Synthetic", "limit": 2})
    assert res.status_code == 200, res.text
    assert res.json()["items"][0]["name"] == "Synthetic collection"


@respx.mock
def test_custom_connector_get_rows_auth_and_limits():
    route = respx.get("https://siem.internal/api/query").mock(return_value=httpx.Response(200, json={
        "data": {"hits": [{"host": "FIN-WS-1", "cmd": "a"}, {"host": "FIN-WS-2", "cmd": "b"}], "total": 12,
                 "columns": ["host", "cmd"], "complete": False}
    }))
    cfg = {"name": "House SIEM", "kind": "custom_http", "read_only": True, "secret": {"api_key": "siem-key"}, "config": {
        "base_url": "https://siem.internal", "search_path": "/api/query", "method": "GET",
        "query_param": "q", "time_range_param": "range", "limit_param": "limit",
        "response_rows_path": "data.hits", "response_total_path": "data.total",
        "response_complete_path": "data.complete", "response_columns_path": "data.columns",
        "query_language": "custom_query", "timeout_seconds": "10",
    }}
    conn = CustomHTTPConnector(cfg)
    out = conn.run_query("synthetic query", time_range="7d", limit=1)
    request = route.calls[0].request
    assert request.url.params["q"] == "synthetic query" and request.url.params["range"] == "7d" and request.url.params["limit"] == "1"
    assert request.headers["authorization"] == "Bearer siem-key"
    assert out.rows == [{"host": "FIN-WS-1", "cmd": "a"}]
    assert out.row_count == 12 and out.truncated is True and out.complete is False
    assert out.columns == ["host", "cmd"]
    assert any("cut to 1 of 12" in x for x in out.limitations) and any("incomplete" in x.lower() for x in out.limitations)
    assert out.metadata["custom"] is True and out.metadata["requested_window"]["start"]
    assert out.metadata["transmitted_window"]["mode"] == "relative"
    assert out.metadata["confirmed_window"] is None and out.metadata["time_window_status"] == "transmitted_not_confirmed"
    assert out.metadata["completion_status"] == "incomplete" and out.complete is False
    assert conn.query_language == "custom_query"
    assert "Volk cannot verify" in conn.no_checks


@respx.mock
def test_custom_connector_post_headers_test_and_errors():
    route = respx.post("https://siem.internal/search").mock(return_value=httpx.Response(200, json=[
        {"host": "FIN-WS-1", "source": "house"}], headers={"content-type": "application/json"}))
    cfg = {"name": "House POST", "kind": "custom_http", "read_only": True, "secret": {"api_key": "k"}, "config": {
        "base_url": "https://siem.internal", "search_path": "/search", "method": "POST",
        "query_param": "q", "time_range_param": "range", "limit_param": "limit",
        "response_rows_path": "", "response_complete_path": "", "response_columns_path": "",
        "auth_header": "X-API-Key", "auth_prefix": "", "headers_json": json.dumps({"X-Tenant": "house"}),
        "test_query": "host=*",
    }}
    conn = CustomHTTPConnector(cfg)
    assert conn.test()["ok"] is True
    out = conn.run_query("host=FIN-WS-1", time_range="24h", limit=5)
    request = route.calls[-1].request
    assert json.loads(request.content) == {"q": "host=FIN-WS-1", "range": "24h", "limit": 5}
    assert request.headers["x-api-key"] == "k" and request.headers["x-tenant"] == "house"
    assert out.rows == [{"host": "FIN-WS-1", "source": "house"}] and out.row_count == 1
    assert out.complete is False and out.metadata["completion_status"] == "unknown"
    assert any("completion flag or total" in x for x in out.limitations)
    respx.post("https://siem.internal/search").mock(return_value=httpx.Response(200, json={"results": []}))
    with pytest.raises(ConnectorError, match="did not contain a list"):
        conn.run_query("x")


@respx.mock
def test_custom_connector_api_query_lab_skills_policy_and_identity(csrf_client, demo_app):
    store = demo_app.state.store
    r = csrf_client.post("/api/connectors", json={
        "name": "House API", "kind": "custom_http", "config": {
            "base_url": "https://siem.internal", "search_path": "/query", "method": "POST",
            "query_param": "q", "response_rows_path": "rows", "query_language": "in-house-query"},
        "secret": {"api_key": "house-key"}, "enabled": True,
    })
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    stored = store.get_connector(cid, include_secret=True)
    assert stored["kind"] == "custom_http" and stored["secret"]["api_key"] == "house-key"
    assert stored["query_language"] == "in-house-query"
    page = csrf_client.get("/connectors").text
    assert "Custom HTTP / JSON API" in page and "House API" in page and "house-key" not in page
    respx.post("https://siem.internal/query").mock(return_value=httpx.Response(200, json={"rows": [{"host": "FIN-WS-1"}]}))
    res = csrf_client.post("/api/query", json={"connector_id": cid, "query": "host=FIN-WS-1", "time_range": "7d", "limit": 5})
    assert res.status_code == 200, res.text
    assert res.json()["rows"][0]["host"] == "FIN-WS-1" and res.json()["query_language"] == "in-house-query"
    blocked = csrf_client.post("/api/query", json={"connector_id": cid, "query": "DROP TABLE events", "time_range": "7d", "limit": 5})
    assert blocked.status_code == 403 and "read-only policy" in blocked.json()["error"]
    skill, warnings = skills.clean({"name": "House source skill", "guidance": "Search the house query endpoint carefully.", "technique_ids": ["T1059"], "sources": ["custom_http"]}, None)
    assert skill["sources"] == ["custom_http"] and warnings == []
    assert check_query("DROP TABLE events", language="custom_query")["allowed"] is False
    a = source_identity({"kind": "custom_http", "config": {"base_url": "https://a.internal", "search_path": "/q", "method": "POST", "query_language": "x"}})
    b = source_identity({"kind": "custom_http", "config": {"base_url": "https://a.internal", "search_path": "/q", "method": "POST", "query_language": "x"}})
    c = source_identity({"kind": "custom_http", "config": {"base_url": "https://b.internal", "search_path": "/q", "method": "POST", "query_language": "x"}})
    assert a == b != c
    assert "custom_http" in CONNECTOR_KINDS and "custom_http" in CONNECTORS and "custom_query" in QUERY_LANGUAGES and "custom_http" in TI_KINDS


@respx.mock
def test_custom_mcp_transports_are_exposed(csrf_client, demo_app, monkeypatch):
    import app.main as main_mod
    monkeypatch.setattr(main_mod, "discover_tools", lambda cfg: [])
    for transport in ("sse", "streamable-http"):
        r = csrf_client.post("/api/mcp-servers", json={
            "name": f"House {transport}", "transport": transport,
            "url": f"https://mcp.internal/{transport}", "enabled": True,
        })
        assert r.status_code == 200 and r.json()["ok"] is True, r.text
    page = csrf_client.get("/mcp").text
    assert "SSE" in page and "Streamable HTTP" in page
    assert "sse" in csrf_client.get("/mcp").text and "streamable-http" in csrf_client.get("/mcp").text


@respx.mock
def test_custom_ti_basic_auth_body_key_extra_params_and_score_verdicts():
    import base64 as _b64

    # Basic auth without an API key, plus extra static query parameters.
    route = respx.get("https://ti.internal/api/lookup").mock(return_value=httpx.Response(200, json={"verdict": "malicious"}))
    cfg = {"name": "House Basic", "kind": "custom_http", "username": "svc-user", "password": "p@ss:word",
           "config": {"base_url": "https://ti.internal/api", "lookup_path": "/lookup", "query_param": "q",
                      "extra_params_json": json.dumps({"tenant": "house"})}}
    out = TIProvider(cfg).lookup("evil.example")
    req = route.calls[0].request
    assert req.headers["authorization"] == "Basic " + _b64.b64encode(b"svc-user:p@ss:word").decode()
    assert req.url.params["q"] == "evil.example" and req.url.params["tenant"] == "house"
    assert out["verdict"] == "malicious"
    with pytest.raises(TIError, match="username and a password"):
        TIProvider({**cfg, "password": ""}).lookup("evil.example")

    # POST API key in JSON body, static body fields, verdict disabled and numeric score thresholds.
    route = respx.post("https://ti.internal/api/check").mock(return_value=httpx.Response(200, json={"risk": {"score": 87}, "message": "ok"}))
    score_cfg = {"name": "House Score", "kind": "custom_http", "api_key": "body-secret", "config": {
        "base_url": "https://ti.internal/api", "lookup_path": "/check", "method": "POST",
        "query_param": "observable", "type_param": "kind", "api_key_body_param": "token",
        "extra_params_json": json.dumps({"tenant": "house", "fields": ["score", "tags"]}),
        "verdict_field": "", "score_field": "risk.score", "summary_field": "",
        "malicious_score_min": "70", "suspicious_score_min": "40", "benign_score_max": "9",
    }}
    out = TIProvider(score_cfg).lookup("8.8.8.8", "ip")
    req = route.calls[0].request
    assert json.loads(req.content) == {"tenant": "house", "fields": ["score", "tags"], "observable": "8.8.8.8", "kind": "ip", "token": "body-secret"}
    assert "authorization" not in req.headers and "token" not in str(req.url)
    assert out["verdict"] == "malicious" and out["verdict_source"] == "score_threshold" and out["score"] == 87
    assert "Provider verdict: malicious." in out["summary"]

    for value, verdict in ((55, "suspicious"), (4, "benign"), (25, "unknown")):
        respx.post("https://ti.internal/api/check").mock(return_value=httpx.Response(200, json={"risk": {"score": value}, "message": "ok"}))
        got = TIProvider(score_cfg).lookup("8.8.8.8", "ip")
        assert got["verdict"] == verdict, value
        if verdict == "unknown":
            assert got["verdict_source"] == "none"
        else:
            assert got["verdict_source"] == "score_threshold"
        if verdict in ("benign", "unknown"):
            assert "does not prove that the indicator is safe" in got["summary"]

    respx.post("https://ti.internal/api/check").mock(return_value=httpx.Response(200, json={"risk": {"score": 50}}))
    bad = {**score_cfg, "config": {**score_cfg["config"], "malicious_score_min": "101"}}
    with pytest.raises(TIError, match="between 0 and 100"):
        TIProvider(bad).lookup("8.8.8.8", "ip")
    bad_extra = {**score_cfg, "config": {**score_cfg["config"], "extra_params_json": "not-json"}}
    with pytest.raises(TIError, match="extra_params_json"):
        TIProvider(bad_extra).lookup("8.8.8.8", "ip")


@respx.mock
def test_custom_connector_post_body_key_extra_params_and_basic_auth():
    import base64 as _b64

    route = respx.post("https://siem.internal/q").mock(return_value=httpx.Response(200, json={"rows": [], "complete": True}))
    cfg = {"name": "House Body", "kind": "custom_http", "read_only": True, "secret": {"api_key": "k"},
           "config": {"base_url": "https://siem.internal", "search_path": "/q", "method": "POST",
                      "query_param": "q", "time_range_param": "range", "limit_param": "limit",
                      "api_key_body_param": "token", "extra_params_json": json.dumps({"tenant": "house", "fields": ["host"]}),
                      "response_rows_path": "rows", "response_complete_path": "complete",
                      "response_columns_path": "", "response_total_path": ""}}
    out = CustomHTTPConnector(cfg).run_query("search *", time_range="24h", limit=3)
    req = route.calls[0].request
    assert json.loads(req.content) == {"tenant": "house", "fields": ["host"], "q": "search *", "range": "24h", "limit": 3, "token": "k"}
    assert "authorization" not in req.headers and "token" not in str(req.url)
    assert out.complete is True and out.row_count == 0

    route = respx.get("https://siem.internal/q").mock(return_value=httpx.Response(200, json={"rows": [{"host": "FIN-1"}], "columns": ["host"]}))
    get_cfg = {**cfg, "config": {**cfg["config"], "method": "GET", "query_param": "q", "time_range_param": "range", "limit_param": "limit",
                                 "extra_params_json": json.dumps({"tenant": "house", "fields": ["host"]}),
                                 "api_key_body_param": "", "response_rows_path": "rows", "response_complete_path": "", "response_columns_path": "columns"}}
    got = CustomHTTPConnector(get_cfg).run_query("host=x", time_range="7d", limit=2)
    req = route.calls[0].request
    assert req.url.params["tenant"] == "house" and req.url.params["fields"] == "host"
    assert req.url.params["q"] == "host=x" and req.url.params["range"] == "7d" and req.url.params["limit"] == "2"
    assert req.headers["authorization"] == "Bearer k" and got.rows == [{"host": "FIN-1"}]

    route = respx.get("https://siem.internal/basic").mock(return_value=httpx.Response(200, json={"rows": []}))
    basic_cfg = {**get_cfg, "secret": {"username": "svc", "password": "pw"},
                 "config": {**get_cfg["config"], "search_path": "/basic"}}
    CustomHTTPConnector(basic_cfg).run_query("x", time_range="24h", limit=1)
    req = route.calls[0].request
    assert req.headers["authorization"] == "Basic " + _b64.b64encode(b"svc:pw").decode()
    bad = {**get_cfg, "config": {**get_cfg["config"], "extra_params_json": "not-json"}}
    with pytest.raises(ConnectorError, match="extra_params_json"):
        CustomHTTPConnector(bad).run_query("x")


@respx.mock
def test_custom_ti_empty_optional_paths_and_path_placeholder():
    route = respx.get("https://ti.internal/api/domain/evil.example").mock(return_value=httpx.Response(200, json={
        "verdict": "malicious", "score": 50, "summary": "ignored", "tags": ["ignored"],
        "details": {"kept": True}, "references": ["https://ignored.example/"],
    }))
    cfg = {"name": "House Empty", "kind": "custom_http", "config": {
        "base_url": "https://ti.internal/api", "lookup_path": "/{type}/{indicator}",
        "score_field": "", "severity_field": "", "summary_field": "", "tags_field": "",
        "references_field": "", "detection_summary_field": "",
    }}
    out = TIProvider(cfg).lookup("evil.example")
    request = route.calls[0].request
    assert str(request.url) == "https://ti.internal/api/domain/evil.example"
    assert out["score"] is None and out["severity"] is None and out["tags"] == [] and out["references"] == []
    assert out["detection_summary"]["engines_total"] == 0 and out["details"]["kept"] is True
    assert "Provider verdict: malicious." in out["summary"] and out["verdict"] == "malicious"


@respx.mock
def test_custom_ti_collection_post_and_root_list():
    route = respx.post("https://ti.internal/api/search").mock(return_value=httpx.Response(200, json=[
        {"id": "C1", "type": "actor", "name": "House Actor", "description": "Synthetic actor."},
    ]))
    cfg = {"name": "House POST search", "kind": "custom_http", "api_key": "k", "config": {
        "base_url": "https://ti.internal/api", "collection_path": "/search", "collection_method": "POST",
        "supports_collections": "true", "collection_rows_path": "", "collection_query_param": "q", "collection_limit_param": "limit",
    }}
    items = TIProvider(cfg).search_collections("House", limit=5)
    request = route.calls[0].request
    assert json.loads(request.content) == {"q": "House", "limit": 5}
    assert items[0]["name"] == "House Actor" and items[0]["collection_type"] == "actor"
    bad = {**cfg, "config": {**cfg["config"], "collection_method": "DELETE"}}
    with pytest.raises(TIError, match="GET or POST"):
        TIProvider(bad).search_collections("House")


@respx.mock
def test_custom_connector_key_param_total_and_report_check_templates():
    from app import report_check
    from app.prompts import build_plan_prompt
    route = respx.get("https://siem.internal/q").mock(return_value=httpx.Response(200, json={
        "rows": [{"host": "FIN-WS-1", "ip": "45.77.12.9"}], "total": 0,
    }))
    cfg = {"name": "House report", "kind": "custom_http", "read_only": True, "secret": {"api_key": "key-123"}, "config": {
        "base_url": "https://siem.internal", "search_path": "/q", "method": "GET", "api_key_param": "token",
        "query_param": "q", "response_rows_path": "rows", "response_total_path": "total",
        "query_language": "in-house-query", "test_query": "*",
        "indicator_query_template": "search {type}:({values})",
        "indicator_value_template": 'field:"{value}"', "indicator_value_separator": " OR ",
        "query_guide": "Use search <field>:<value>.",
    }}
    cfg["query_language"] = "in-house-query"
    conn = CONNECTORS["custom_http"](cfg)
    out = conn.run_query("search *", time_range="24h", limit=5)
    request = route.calls[0].request
    assert request.url.params["token"] == "key-123" and "authorization" not in request.headers
    assert out.row_count == 1 and out.truncated is False
    assert out.metadata["total_status"] == "contradictory" and out.complete is False
    assert report_check._language_for(cfg) == "in-house-query"
    assert report_check._build_indicator_query("ip", ["45.77.12.9"], "in-house-query", cfg) == 'search ip:(field:"45.77.12.9")'
    assert report_check._sample_query("in-house-query", cfg) == "*"
    groups, overflow = report_check._plan_indicator_chunks([
        {"id": "RI-1", "kind": "indicator", "type": "ip", "value": "45.77.12.9", "selected": True}],
        "in-house-query", cfg)
    assert groups and not overflow and groups[0]["query"] == 'search ip:(field:"45.77.12.9")'
    no_tpl = {**cfg, "config": {**cfg["config"], "indicator_query_template": ""}}
    assert report_check._build_indicator_query("ip", ["45.77.12.9"], "in-house-query", no_tpl) == ""
    groups, overflow = report_check._plan_indicator_chunks([
        {"id": "RI-1", "kind": "indicator", "type": "ip", "value": "45.77.12.9", "selected": True}],
        "in-house-query", no_tpl)
    assert not groups and overflow and "indicator query template" in overflow[0][1]
    prompt = build_plan_prompt({"id": "HUNT-1", "title": "Test", "phase": "intake", "data": {}}, kind="hunt", connector=cfg,
                               allowed_mcp_tools=[])
    assert "Use search <field>:<value>." in prompt and "in-house-query" in prompt


@respx.mock
def test_custom_report_check_finds_indicator(csrf_client, demo_app):
    store = demo_app.state.store
    r = csrf_client.post("/api/connectors", json={
        "name": "House Report SIEM", "kind": "custom_http", "enabled": True,
        "config": {
            "base_url": "https://siem.internal", "search_path": "/query", "method": "GET",
            "query_param": "q", "time_range_param": "time_range", "limit_param": "limit",
            "response_rows_path": "rows", "response_columns_path": "columns",
            "response_complete_path": "complete", "response_total_path": "", "query_language": "in-house-query",
            "indicator_query_template": "search {type}:({values})",
            "indicator_value_template": 'field:"{value}"', "test_query": "search *",
        },
    })
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={
        "rows": [{"host": "FIN-WS-1", "ip": "45.77.12.9"}], "columns": ["host", "ip"], "complete": True,
    }))
    res = csrf_client.post("/api/reports", json={"text": "Report shows 45.77[.]12.9.", "connector_id": cid})
    assert res.status_code == 201, res.text
    report = res.json()["report"]
    item = next(x for x in report["items"] if x["kind"] == "indicator" and x.get("value") == "45.77.12.9")
    item = {**item, "selected": True}
    res = csrf_client.patch(f"/api/reports/{report['id']}", json={"items": [item]})
    assert res.status_code == 200, res.text
    report = res.json()["report"]
    res = csrf_client.post(f"/api/reports/{report['id']}/start", json={"skill_hash": report["skill_hash"]})
    assert res.status_code == 200, res.text
    started = res.json()["report"]
    answer = next(x["answer"] for x in started["items"] if x["kind"] == "indicator")
    assert answer["state"] == "found" and answer["reason_code"] == "value_found"
    assert answer["evidence_id"] and answer["scope"]
    assert "not independently verified" in answer["coverage"]


def _add_custom_report_connector(csrf_client, *, mapped: bool, total_path: str = "") -> int:
    config = {
        "base_url": "https://siem.internal", "search_path": "/query", "method": "GET",
        "query_param": "q", "response_rows_path": "rows", "response_columns_path": "columns",
        "response_complete_path": "complete", "response_total_path": total_path,
        "query_language": "in-house-query",
        "indicator_query_template": "search {type}:({values})",
        "indicator_value_template": 'field:"{value}"', "test_query": "search *", "sample_query": "search *",
    }
    if mapped:
        config.update({"time_range_param": "time_range", "limit_param": "limit"})
    r = csrf_client.post("/api/connectors", json={
        "name": "House Report Coverage " + ("mapped" if mapped else "query-only") + (" total" if total_path else ""),
        "kind": "custom_http", "enabled": True, "config": config,
    })
    assert r.status_code == 200, r.text
    return int(r.json()["id"])


@respx.mock
def test_custom_report_check_negative_requires_known_completion_and_transmitted_window(csrf_client, demo_app):
    from app.connectors import CONNECTORS
    store = demo_app.state.store

    # Direct connector classification: complete, incomplete and unknown are distinct.
    route = respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={
        "rows": [], "complete": True, "total": 0,
    }))
    base_cfg = {"name": "Coverage drill", "kind": "custom_http", "read_only": True, "secret": {}, "config": {
        "base_url": "https://siem.internal", "search_path": "/query", "method": "GET",
        "query_param": "q", "time_range_param": "time_range", "limit_param": "limit",
        "response_rows_path": "rows", "response_complete_path": "complete", "response_total_path": "total",
    }}
    good = CONNECTORS["custom_http"](base_cfg).run_query("search *", time_range="7d", limit=5)
    request = route.calls[-1].request
    assert request.url.params["q"] == "search *" and request.url.params["time_range"] == "7d" and request.url.params["limit"] == "5"
    assert good.complete is True and good.metadata["completion_status"] == "complete" and good.metadata["total_status"] == "ok"
    assert good.metadata["transmitted_window"]["mode"] == "relative" and good.metadata["confirmed_window"] is None
    assert good.metadata["requested_window"]["start"] and good.metadata["requested_window"]["end"]

    # Missing, null and unrecognized completion flags are unknown, never complete.
    for payload, expected in (
        ({"rows": [], "total": 0}, "unknown"),
        ({"rows": [], "complete": None, "total": 0}, "unknown"),
        ({"rows": [], "complete": "maybe", "total": 0}, "unknown"),
        ({"rows": [], "complete": False, "total": 0}, "incomplete"),
    ):
        respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json=payload))
        res = CONNECTORS["custom_http"](base_cfg).run_query("search *", time_range="7d", limit=5)
        assert res.complete is False and res.metadata["completion_status"] == expected, payload
        assert res.limitations

    # Missing or contradictory configured totals, truncation and missing time mapping block completion.
    cfg_total = {**base_cfg, "config": {**base_cfg["config"], "response_complete_path": ""}}
    respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={"rows": [], "complete": True}))
    missing_total = CONNECTORS["custom_http"](cfg_total).run_query("search *", time_range="7d", limit=5)
    assert missing_total.complete is False and missing_total.metadata["total_status"] == "missing"
    respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={"rows": [{"ip": "1.2.3.4"}], "complete": True, "total": 0}))
    contradictory = CONNECTORS["custom_http"](base_cfg).run_query("search *", time_range="7d", limit=5)
    assert contradictory.complete is False and contradictory.metadata["total_status"] == "contradictory"
    respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={"rows": [{"ip": "1.2.3.4"}, {"ip": "1.2.3.5"}], "complete": True, "total": 5}))
    cut = CONNECTORS["custom_http"](base_cfg).run_query("search *", time_range="7d", limit=2)
    assert cut.truncated is True and cut.complete is False and cut.metadata["completion_status"] == "incomplete"
    no_time = {**base_cfg, "config": {**base_cfg["config"], "time_range_param": "", "limit_param": ""}}
    respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={"rows": [], "complete": True, "total": 0}))
    untransmitted = CONNECTORS["custom_http"](no_time).run_query("search *", time_range="7d", limit=5)
    assert untransmitted.complete is False and untransmitted.metadata["time_window_status"] == "not_transmitted"
    assert untransmitted.metadata["transmitted_window"] is None and untransmitted.metadata["confirmed_window"] is None
    assert any("time window was not transmitted" in x for x in untransmitted.limitations)

    # Report Check reproduction: target empty, sample/control pass, vary completion and time mapping.
    outbound: list[dict[str, str]] = []
    completion_state = {"value": True, "omit": False}

    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        outbound.append(dict(request.url.params))
        if q == 'search ip:(field:"45.77.12.9")':
            payload = {"rows": [], "columns": ["host", "ip"]}
            if not completion_state["omit"]:
                payload["complete"] = completion_state["value"]
            return httpx.Response(200, json=payload)
        if q == 'search ip:(field:"8.8.8.8")':
            return httpx.Response(200, json={"rows": [{"host": "CTRL", "ip": "8.8.8.8"}], "complete": True})
        if q == "search *":
            return httpx.Response(200, json={"rows": [{"host": "CTRL", "ip": "8.8.8.8"}], "complete": True})
        return httpx.Response(200, json={"rows": [], "complete": True})

    respx.get("https://siem.internal/query").mock(side_effect=handler)

    def run_case(mapped: bool, *, value=True, omit=False, total_path: str = "") -> tuple[dict, list[dict[str, str]]]:
        outbound.clear()
        completion_state.update(value=value, omit=omit)
        cid = _add_custom_report_connector(csrf_client, mapped=mapped, total_path=total_path)
        res = csrf_client.post("/api/reports", json={"text": "Report shows 45.77[.]12.9.", "connector_id": cid, "time_range": "7d"})
        assert res.status_code == 201, res.text
        report = res.json()["report"]
        item = next(x for x in report["items"] if x["kind"] == "indicator" and x.get("value") == "45.77.12.9")
        item = {**item, "selected": True}
        res = csrf_client.patch(f"/api/reports/{report['id']}", json={"items": [item]})
        assert res.status_code == 200, res.text
        report = res.json()["report"]
        res = csrf_client.post(f"/api/reports/{report['id']}/start", json={"skill_hash": report["skill_hash"]})
        assert res.status_code == 200, res.text
        started = res.json()["report"]
        ans = next(x["answer"] for x in started["items"] if x["kind"] == "indicator")
        return {"report": started, "answer": ans, "cid": cid}, list(outbound)

    # Query-only mapping: every completion state is inconclusive and no window is claimed.
    for value, omit in ((True, False), (False, False), (None, True), ("unknown", False)):
        result, calls = run_case(False, value=value, omit=omit)
        ans = result["answer"]
        assert ans["state"] == "could_not_check" and ans["reason_code"] == "incomplete_search", ans
        assert "time window was not transmitted" in ans["reason_text"], ans["reason_text"]
        period = ans["period"]
        assert period["transmitted"] is None and period["confirmed"] is None and period["effective"] is None
        assert period["time_window_status"] == "not_transmitted" and "not transmitted" in period["text"]
        assert ans["evidence_id"] and "not independently verified" in ans["scope"]
        assert all(set(call) == {"q"} for call in calls), calls

    # Mapped window: false/missing/unrecognized completion are still inconclusive.
    for value, omit, needle in ((False, False, "incomplete"), (None, True, "completion field"), ("unknown", False, "unrecognized completion")):
        result, calls = run_case(True, value=value, omit=omit)
        ans = result["answer"]
        assert ans["state"] == "could_not_check" and ans["reason_code"] == "incomplete_search", ans
        assert needle in ans["reason_text"].lower(), ans["reason_text"]
        assert ans["period"]["transmitted"]["mode"] == "relative" and ans["period"]["confirmed"] is None
        assert ans["period"]["effective"] is None and ans["period"]["time_window_status"] == "transmitted_not_confirmed"
        assert any(call.get("time_range") == "7d" and call.get("limit") for call in calls), calls
        assert ans["evidence_id"] and ans["evidence"]

    # Mapped window + explicit true completion + control passed: qualified, scoped negative.
    result, calls = run_case(True, value=True)
    ans = result["answer"]
    assert ans["state"] == "not_found" and ans["reason_code"] == "not_found"
    assert "not independently verified" in ans["reason_text"] and "control search passed" in ans["reason_text"]
    assert "not independently verified" in ans["scope"] and ans["limitation"]
    assert ans["period"]["effective"] is None and ans["period"]["confirmed"] is None
    assert ans["period"]["transmitted"]["mode"] == "relative"
    assert ans["evidence_id"]
    report_id = result["report"]["id"]
    # Persisted results survive reopening the report.
    reopened = csrf_client.get(f"/api/reports/{report_id}").json()["report"]
    reopened_ans = next(x["answer"] for x in reopened["items"] if x["kind"] == "indicator" and x.get("value") == "45.77.12.9")
    assert reopened_ans["state"] == "not_found" and reopened_ans["evidence_id"] == ans["evidence_id"]
    assert reopened_ans["period"]["transmitted"]["mode"] == "relative" and reopened_ans["limitation"]
    # Case view and export carry the same coverage/window facts.
    hunt_id = reopened["hunt"]["id"]
    case_page = csrf_client.get(f"/hunts/{hunt_id}").text
    assert "Coverage unverified" in case_page
    bundle = csrf_client.get(f"/api/cases/{hunt_id}/export").json()
    ev = next(e for e in bundle["evidence"] if e["id"] == ans["evidence_id"])
    assert ev["metadata"]["complete"] is True and ev["metadata"]["api"]["completion_status"] == "complete"
    assert ev["metadata"]["requested_window"]["start"] and ev["metadata"]["transmitted_window"]["mode"] == "relative"
    assert ev["metadata"]["confirmed_window"] is None and ev["metadata"]["time_window_status"] == "transmitted_not_confirmed"
    assert ev["metadata"]["coverage"] and "not independently verified" in ev["metadata"]["coverage"]
    case_answer = bundle["case"]["data"]["report_check"]["answers"][next(x["id"] for x in reopened["items"] if x["kind"] == "indicator" and x.get("value") == "45.77.12.9")]
    assert case_answer["state"] == "not_found" and case_answer["evidence_id"] == ans["evidence_id"]
    assert case_answer["period"]["transmitted"]["mode"] == "relative"

    # A configured total that is missing blocks the same negative even when completion says true.
    result, _ = run_case(True, value=True, total_path="total")
    ans = result["answer"]
    assert ans["state"] == "could_not_check" and ans["reason_code"] == "incomplete_search"
    assert "total" in ans["reason_text"].lower()

    # Positive hits are kept even when coverage is partial, with a warning.
    completion_state.update(value=False, omit=False)
    cid = _add_custom_report_connector(csrf_client, mapped=False)
    respx.get("https://siem.internal/query").mock(return_value=httpx.Response(200, json={
        "rows": [{"host": "FIN-WS-1", "ip": "45.77.12.9"}], "complete": False,
    }))
    res = csrf_client.post("/api/reports", json={"text": "Report shows 45.77[.]12.9.", "connector_id": cid})
    report = res.json()["report"]
    item = next(x for x in report["items"] if x["kind"] == "indicator" and x.get("value") == "45.77.12.9")
    res = csrf_client.patch(f"/api/reports/{report['id']}", json={"items": [{**item, "selected": True}]})
    report = res.json()["report"]
    res = csrf_client.post(f"/api/reports/{report['id']}/start", json={"skill_hash": report["skill_hash"]})
    assert res.status_code == 200, res.text
    hit = next(x["answer"] for x in res.json()["report"]["items"] if x["kind"] == "indicator")
    assert hit["state"] == "found" and hit["evidence_id"] and hit["truncated"] is False
    assert hit["partial"] is True and hit["limitation"] and "incomplete" in hit["limitation"].lower()
    assert "not independently verified" in hit["coverage"]


def test_legacy_sse_mcp_transport_discovers_and_calls():
    import queue
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from app.mcp_client import call_tool, discover_tools, tool_hash

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path != "/sse":
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            q = queue.Queue()
            with self.server.lock:
                self.server.clients.append(q)
            try:
                self.wfile.write(b"event: endpoint\ndata: /messages?session=test\n\n")
                self.wfile.flush()
                while True:
                    msg = q.get()
                    if msg is None:
                        break
                    self.wfile.write(("event: message\ndata: " + json.dumps(msg) + "\n\n").encode())
                    self.wfile.flush()
            except OSError:
                pass
            finally:
                with self.server.lock:
                    if q in self.server.clients:
                        self.server.clients.remove(q)

        def do_POST(self):
            if not self.path.startswith("/messages"):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            msg = json.loads(self.rfile.read(length) or b"{}")
            if "id" in msg:
                if msg["method"] == "initialize":
                    result = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "sse", "version": "1"}}
                elif msg["method"] == "tools/list":
                    result = {"tools": [{"name": "get_ticket", "description": "Read a ticket.", "inputSchema": {"type": "object"},
                                         "annotations": {"readOnlyHint": True}}]}
                else:
                    result = {"content": [{"type": "text", "text": json.dumps({"method": msg["method"]})}]}
                with self.server.lock:
                    clients = list(self.server.clients)
                for q in clients:
                    q.put({"jsonrpc": "2.0", "id": msg["id"], "result": result})
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    server = Server(("127.0.0.1", 0), Handler)
    server.clients = []
    server.lock = threading.Lock()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = {"name": "SSE MCP", "transport": "sse", "url": f"http://127.0.0.1:{server.server_address[1]}/sse",
               "config": {"timeout_seconds": 5}}
        tools = discover_tools(cfg)
        assert tools[0]["name"] == "get_ticket"
        out = call_tool(cfg, "get_ticket", {}, approved_hash=tool_hash(tools[0], cfg))
        assert "tools/call" in out["text"]
    finally:
        with server.lock:
            clients = list(server.clients)
        for q in clients:
            q.put(None)
        server.shutdown()
        server.server_close()
