"""Built-in adapters for Splunk, Microsoft Sentinel / Log Analytics and IBM QRadar."""
from __future__ import annotations

import json

import httpx
import pytest
import respx

from app import report_check
from app.connectors import (
    CONNECTOR_KINDS, CONNECTORS, QUERY_LANGUAGES, ConnectorError,
    QRadarConnector, SentinelConnector, SplunkConnector, source_identity,
)


@respx.mock
def test_splunk_export_bearer_token_ndjson_and_time_window():
    base = "https://splunk.test:8089"
    route = respx.post(f"{base}/services/search/jobs/export").mock(return_value=httpx.Response(200, text="\n".join([
        json.dumps({"preview": False, "fields": [{"name": "_time"}, {"name": "host"}, {"name": "src_ip"}]}),
        json.dumps({"preview": False, "result": {"_time": "2026-12-28T10:00:00Z", "host": "FIN-1", "src_ip": "192.0.2.10"}}),
        json.dumps({"preview": False, "result": {"_time": "2026-12-28T10:01:00Z", "host": "FIN-2", "src_ip": "192.0.2.11"}}),
    ])))
    cfg = {"name": "Splunk", "kind": "splunk", "read_only": True,
           "config": {"base_url": base, "verify_tls": "false"}, "secret": {"api_key": "spl-token"}}
    conn = SplunkConnector(cfg)
    res = conn.run_query("index=main sourcetype=sysmon | head 10", time_range="24h", limit=10)
    req = route.calls[0].request
    form = dict(httpx.QueryParams(req.content.decode()))
    assert form["search"].startswith("search index=main sourcetype=sysmon")
    assert form["output_mode"] == "json" and form["preview"] == "false" and form["count"] == "10"
    assert int(form["latest_time"]) > int(form["earliest_time"])
    assert req.headers["authorization"] == "Bearer spl-token"
    assert [r["host"] for r in res.rows] == ["FIN-1", "FIN-2"]
    assert res.columns == ["_time", "host", "src_ip"] and res.row_count == 2
    assert res.complete is True and res.truncated is False and res.limitations == []
    assert res.metadata["api"] == "splunk.search_jobs.export"
    assert source_identity(cfg) == source_identity({**cfg, "secret": {"api_key": "other-token"}})
    assert source_identity(cfg) != source_identity({**cfg, "config": {"base_url": "https://other.test:8089"}})

    # A second form: one JSON object with results, basic auth and configured test_query.
    respx.post(f"{base}/services/search/jobs/export").mock(return_value=httpx.Response(200, json={
        "preview": False, "results": [{"host": "CTRL"}], "fields": [{"name": "host"}], "messages": [{"type": "WARN", "text": "partial index"}]}))
    basic = {**cfg, "secret": {"username": "svc", "password": "pw"}, "config": {**cfg["config"], "test_query": "search index=main | head 1"}}
    conn2 = SplunkConnector(basic)
    assert conn2.test()["ok"] is True
    res2 = conn2.run_query("search index=main", time_range="24h", limit=1)
    assert res2.rows[0]["host"] == "CTRL" and res2.truncated is True and res2.complete is False
    assert any("row limit" in x for x in res2.limitations) and any("partial index" in x for x in res2.limitations)
    assert route.calls[-1].request.headers["authorization"].startswith("Basic ")


@respx.mock
def test_splunk_time_filter_splunk_error_and_missing_credentials():
    base = "https://splunk.test:8089"
    respx.post(f"{base}/services/search/jobs/export").mock(return_value=httpx.Response(200, text=json.dumps({
        "preview": False, "result": {"host": "FIN-1"}, "messages": [{"type": "ERROR", "text": "Unknown search command"}]})))
    cfg = {"name": "Splunk", "kind": "splunk", "read_only": True, "config": {"base_url": base}, "secret": {"api_key": "t"}}
    with pytest.raises(ConnectorError, match="Unknown search command"):
        SplunkConnector(cfg).run_query("search index=*")
    with pytest.raises(ConnectorError, match="not configured"):
        SplunkConnector({**cfg, "secret": {}}).run_query("search index=*")
    respx.post(f"{base}/services/search/jobs/export").mock(return_value=httpx.Response(200, json={"results": [{"host": "FIN-1"}]}))
    res = SplunkConnector(cfg).run_query("search index=* earliest=-1h", time_range="7d", limit=10)
    assert res.complete is False and any("earliest/latest" in x for x in res.limitations)
    respx.post(f"{base}/services/search/jobs/export").mock(return_value=httpx.Response(401, text="unauthorized"))
    assert SplunkConnector(cfg).test()["ok"] is False


@respx.mock
def test_sentinel_log_analytics_query_and_time_filter_limitation():
    authority, api = "https://login.microsoft.test", "https://api.loganalytics.test/v1"
    token_route = respx.post(f"{authority}/tenant-1/oauth2/v2.0/token").mock(return_value=httpx.Response(200, json={"access_token": "sentinel-token"}))
    query_route = respx.post(f"{api}/workspaces/ws-123/query").mock(return_value=httpx.Response(200, json={
        "tables": [{"name": "PrimaryResult", "columns": [{"name": "TimeGenerated", "type": "datetime"}, {"name": "Computer", "type": "string"}],
                    "rows": [["2026-12-28T10:00:00Z", "FIN-1"], ["2026-12-28T10:01:00Z", "FIN-2"]]}]
    }))
    cfg = {"name": "Sentinel", "kind": "sentinel", "read_only": True,
           "config": {"workspace_id": "ws-123", "api_base_url": api, "authority_host": authority},
           "secret": {"tenant_id": "tenant-1", "client_id": "cid", "client_secret": "csecret"}}
    conn = SentinelConnector(cfg)
    res = conn.run_query("SecurityEvent | where Computer == 'FIN-1'", time_range="7d", limit=10)
    token_body = httpx.QueryParams(token_route.calls[0].request.content.decode())
    assert token_body["scope"] == "https://api.loganalytics.io/.default" and token_body["client_id"] == "cid"
    body = json.loads(query_route.calls[0].request.content)
    assert body == {"query": "SecurityEvent | where Computer == 'FIN-1'", "timespan": "P7D"}
    assert query_route.calls[0].request.headers["authorization"] == "Bearer sentinel-token"
    assert res.rows == [{"TimeGenerated": "2026-12-28T10:00:00Z", "Computer": "FIN-1"}, {"TimeGenerated": "2026-12-28T10:01:00Z", "Computer": "FIN-2"}]
    assert res.columns == ["TimeGenerated", "Computer"] and res.row_count == 2 and res.complete is True

    respx.post(f"{api}/workspaces/ws-123/query").mock(return_value=httpx.Response(200, json={
        "tables": [{"name": "PrimaryResult", "columns": [{"name": "TimeGenerated"}], "rows": [["2026-12-28T10:00:00Z"]]}]}))
    limited = conn.run_query("Heartbeat | where TimeGenerated > ago(1h)", time_range="7d", limit=10)
    assert limited.complete is False and any("time filter" in x for x in limited.limitations)
    assert conn.test()["ok"] is True
    assert source_identity(cfg) != source_identity({**cfg, "config": {**cfg["config"], "workspace_id": "ws-999"}})
    with pytest.raises(ConnectorError, match="workspace_id"):
        SentinelConnector({**cfg, "config": {**cfg["config"], "workspace_id": ""}}).run_query("Heartbeat")


@respx.mock
def test_qradar_ariel_search_poll_results_auth_and_errors():
    base = "https://qradar.test/api"
    create = respx.post(f"{base}/ariel/searches").mock(return_value=httpx.Response(200, json={"search_id": "S-1"}))
    respx.get(f"{base}/ariel/searches/S-1").mock(return_value=httpx.Response(200, json={"status": "COMPLETED"}))
    results = respx.get(f"{base}/ariel/searches/S-1/results").mock(return_value=httpx.Response(200, json={
        "events": [{"sourceip": "192.0.2.10", "username": "j.miller"}, {"sourceip": "192.0.2.11", "username": "a.novak"}]}))
    cfg = {"name": "QRadar", "kind": "qradar", "read_only": True,
           "config": {"base_url": base, "verify_tls": "false"}, "secret": {"api_key": "sec-token"}}
    conn = QRadarConnector(cfg)
    res = conn.run_query("SELECT * FROM events WHERE sourceip='192.0.2.10'", time_range="7d", limit=10)
    create_req = create.calls[0].request
    form = dict(httpx.QueryParams(create_req.content.decode()))
    assert form["query_expression"].startswith("SELECT * FROM events") and int(form["stop"]) > int(form["start"])
    assert create_req.headers["sec"] == "sec-token"
    assert results.calls[0].request.headers["sec"] == "sec-token"
    assert results.calls[0].request.url.params["range"] == "0-10"
    assert [r["username"] for r in res.rows] == ["j.miller", "a.novak"] and res.row_count == 2 and res.complete is True
    assert res.metadata["search_id"] == "S-1" and res.metadata["status"] == "COMPLETED"

    # Basic auth, error status and time-range limitation.
    respx.post(f"{base}/ariel/searches").mock(return_value=httpx.Response(200, json={"search_id": "S-2"}))
    respx.get(f"{base}/ariel/searches/S-2").mock(return_value=httpx.Response(200, json={"status": "ERROR", "messages": ["bad AQL"]}))
    basic = {**cfg, "secret": {"username": "svc", "password": "pw"}}
    with pytest.raises(ConnectorError, match="bad AQL"):
        QRadarConnector(basic).run_query("SELECT * FROM events")
    respx.post(f"{base}/ariel/searches").mock(return_value=httpx.Response(200, json={"search_id": "S-1"}))
    respx.get(f"{base}/ariel/searches/S-1").mock(return_value=httpx.Response(200, json={"status": "COMPLETED"}))
    respx.get(f"{base}/ariel/searches/S-1/results").mock(return_value=httpx.Response(200, json={"events": [{"sourceip": "192.0.2.10"}]}))
    limited = conn.run_query("SELECT * FROM events LAST 1 HOURS", time_range="7d", limit=10)
    assert limited.complete is False and any("time range" in x for x in limited.limitations)
    with pytest.raises(ConnectorError, match="not configured"):
        QRadarConnector({**cfg, "secret": {}}).run_query("SELECT * FROM events")


def test_new_connectors_are_listed_on_the_data_sources_page(csrf_client, demo_app):
    page = csrf_client.get("/connectors").text
    for label in ("Splunk (SPL via REST API)", "Microsoft Sentinel / Log Analytics (KQL)", "IBM QRadar (AQL via Ariel API)"):
        assert label in page


def test_new_connectors_are_registered_and_report_check_builds_native_queries():
    for kind in ("splunk", "sentinel", "qradar"):
        assert kind in CONNECTOR_KINDS and kind in CONNECTORS
    assert {"splunk_spl", "sentinel_kql", "qradar_aql"} <= set(QUERY_LANGUAGES)
    splunk = {"kind": "splunk", "config": {"base_url": "https://splunk.test:8089"}}
    sentinel = {"kind": "sentinel", "config": {"workspace_id": "ws-1"}}
    qradar = {"kind": "qradar", "config": {"base_url": "https://qradar.test/api"}}
    assert report_check._language_for(splunk) == "splunk_spl"
    assert report_check._language_for(sentinel) == "sentinel_kql"
    assert report_check._language_for(qradar) == "qradar_aql"
    assert report_check._build_indicator_query("ip", ["192.0.2.10"], "splunk_spl", splunk).startswith("search (")
    assert 'src_ip="192.0.2.10"' in report_check._build_indicator_query("ip", ["192.0.2.10"], "splunk_spl", splunk)
    sq = report_check._build_indicator_query("ip", ["192.0.2.10"], "sentinel_kql", sentinel)
    assert "union kind=outer" in sq and 'IPAddress =~ "192.0.2.10"' in sq
    qq = report_check._build_indicator_query("domain", ["evil.example"], "qradar_aql", qradar)
    assert qq.startswith("SELECT * FROM events WHERE ") and "domain='evil.example'" in qq
    assert report_check._sample_query("splunk_spl", splunk) == "search index=* | head 20"
    assert report_check._sample_query("sentinel_kql", sentinel) == "Heartbeat | take 20"
    assert report_check._sample_query("qradar_aql", qradar) == "SELECT * FROM events LIMIT 20"
    assert "Splunk" in CONNECTOR_KINDS["splunk"]["label"] and "Sentinel" in CONNECTOR_KINDS["sentinel"]["label"] and "QRadar" in CONNECTOR_KINDS["qradar"]["label"]
