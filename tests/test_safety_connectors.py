"""Connector behaviour checked against the vendors' API documentation (simulated replies)."""
from __future__ import annotations

import json
import time

import httpx
import pytest
import respx

from app.connectors import ConnectorError, CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector

CS = "https://api.crowdstrike.test"
JOBS = f"{CS}/humio/api/v1/repositories/search-all/queryjobs"
GRAPH = "https://graph.test/v1.0/security/runHuntingQuery"


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr("app.connectors.time.sleep", lambda s: None)


def crowdstrike(*polls, start=None):
    respx.post(f"{CS}/oauth2/token").mock(return_value=httpx.Response(201, json={"access_token": "t"}))
    route = respx.post(JOBS).mock(side_effect=start or [httpx.Response(200, json={"id": "j"})] * 5)
    respx.get(f"{JOBS}/j").mock(side_effect=[p if isinstance(p, httpx.Response) else httpx.Response(200, json=p) for p in polls])
    return route, CrowdStrikeNGSIEMConnector({"kind": "crowdstrike_ngsiem", "read_only": True, "config": {"base_url": CS},
                                              "secret": {"client_id": "c", "client_secret": "s"}})


def defender(side_effect):
    respx.post("https://login.test/t/oauth2/v2.0/token").mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    route = respx.post(GRAPH).mock(side_effect=side_effect)
    return route, DefenderConnector({"kind": "defender", "read_only": True, "secret": {"tenant_id": "t", "client_id": "c", "client_secret": "s"},
                                     "config": {"graph_base_url": "https://graph.test/v1.0", "authority_host": "https://login.test"}})


def elastic(reply):
    route = respx.post("https://es.test/logs-*/_search").mock(side_effect=reply if isinstance(reply, list) else [reply] * 3)
    return route, ElasticConnector({"kind": "elastic", "read_only": True, "config": {"base_url": "https://es.test"}, "secret": {"api_key": "k"}})


def es_body(total, rows=0):
    return {"timed_out": False, "_shards": {"total": 2, "successful": 2, "skipped": 0, "failed": 0},
            "hits": {"total": {"value": total, "relation": "eq"}, "hits": [{"_id": str(i), "_index": "l", "_source": {"a": i}} for i in range(rows)]}}


# ---------------------------------------------------------------- CrowdStrike
@respx.mock
def test_crowdstrike_window_is_sent_as_epoch_milliseconds():
    """LogScale reads a string as relative time ("24hours"); absolute times must be numbers."""
    route, conn = crowdstrike({"done": True, "events": [], "metaData": {"processedEvents": 5}})
    conn.run_query("x", time_range="36h")
    sent = json.loads(route.calls[0].request.content)
    assert isinstance(sent["start"], int) and isinstance(sent["end"], int)
    assert sent["end"] - sent["start"] == 36 * 3600 * 1000 and abs(sent["end"] / 1000 - time.time()) < 60


@respx.mock
def test_crowdstrike_aggregate_is_not_reported_as_truncated():
    """eventCount counts the events that matched the filter, not the rows of a count()."""
    _, conn = crowdstrike({"done": True, "events": [{"_count": "57000"}], "metaData": {"eventCount": 57000, "isAggregate": True}})
    res = conn.run_query("count()", limit=50)
    assert res.row_count == 1 and res.truncated is False and res.complete is True


@respx.mock
def test_crowdstrike_default_200_event_limit_is_reported():
    _, conn = crowdstrike({"done": True, "events": [{"n": i} for i in range(200)],
                           "metaData": {"eventCount": 200, "isAggregate": False, "extraData": {"hasMoreEvents": "true"}}})
    res = conn.run_query("x", limit=500)
    assert len(res.rows) == 200 and res.truncated is True and res.row_count > 200


@respx.mock
def test_crowdstrike_search_that_read_no_events_is_not_a_clean_empty_result():
    _, conn = crowdstrike({"done": True, "events": [], "metaData": {"eventCount": 0, "processedEvents": 0}})
    res = conn.run_query("x")
    assert res.complete is False and "read no events" in res.limitations[0]


@respx.mock
def test_crowdstrike_reports_when_the_query_changed_the_window():
    now = int(time.time() * 1000)
    _, conn = crowdstrike({"done": True, "events": [{"a": 1}], "metaData": {"eventCount": 1, "queryStart": now - 3600_000, "queryEnd": now}})
    res = conn.run_query("setTimeInterval(start=1h) | x", time_range="7d")
    assert res.complete is False and "shorter" in res.limitations[0]


@respx.mock
def test_crowdstrike_root_level_warnings_are_kept():
    _, conn = crowdstrike({"done": True, "events": [{"a": 1}], "warnings": [{"message": "Some segments were unavailable"}], "metaData": {"eventCount": 1}})
    res = conn.run_query("x")
    assert res.complete is False and "segments" in res.limitations[0]


@respx.mock
def test_crowdstrike_wrong_region_is_explained():
    respx.post(f"{CS}/oauth2/token").mock(return_value=httpx.Response(308, headers={"location": "https://api.eu-1.crowdstrike.com/oauth2/token"}))
    conn = CrowdStrikeNGSIEMConnector({"kind": "crowdstrike_ngsiem", "read_only": True, "config": {"base_url": CS}, "secret": {"client_id": "c", "client_secret": "s"}})
    with pytest.raises(ConnectorError, match="api.eu-1.crowdstrike.com"):
        conn.run_query("x")


# ---------------------------------------------------------------- rate limits
@respx.mock
def test_rate_limit_is_retried_then_reported():
    busy = httpx.Response(429, headers={"retry-after": "1"}, json={})
    ok = httpx.Response(200, json={"results": [{"a": 1}], "schema": []})
    route, conn = defender([busy, ok])
    assert conn.run_query("T").rows == [{"a": 1}] and route.call_count == 2
    before = route.call_count
    route, conn = defender([busy] * 9)
    with pytest.raises(ConnectorError, match="(?i)rate limit"):
        conn.run_query("T")
    assert route.call_count - before == 4  # one try and three short retries


@respx.mock
def test_crowdstrike_poll_survives_a_rate_limit():
    _, conn = crowdstrike(httpx.Response(429, json={}), {"done": True, "events": [{"a": 1}], "metaData": {"eventCount": 1}})
    assert conn.run_query("x").rows == [{"a": 1}]


@respx.mock
def test_reply_that_is_not_json_is_a_clear_error():
    _, conn = elastic(httpx.Response(200, text="<html>login</html>"))
    with pytest.raises(ConnectorError, match="(?i)not JSON"):
        conn.run_query("x")


# ------------------------------------------- "Test connection" proves it can search
@respx.mock
def test_crowdstrike_connection_test_runs_a_search():
    _, conn = crowdstrike({"done": True, "events": [{"secret_field": "do-not-show"}], "metaData": {"eventCount": 1}})
    out = conn.test()
    assert out["ok"] is True and "search-all" in out["message"] and "do-not-show" not in out["message"]


@respx.mock
def test_crowdstrike_connection_test_fails_without_search_permission():
    _, conn = crowdstrike(start=[httpx.Response(403, json={"errors": [{"message": "access denied"}]})])
    out = conn.test()
    assert out["ok"] is False and "NGSIEM" in out["message"]


@respx.mock
def test_connection_without_recent_data_is_not_called_ok():
    _, conn = crowdstrike({"done": True, "events": [], "metaData": {"eventCount": 0, "processedEvents": 0}})
    assert conn.test()["ok"] is False
    _, conn = elastic(httpx.Response(200, json=es_body(0)))
    out = conn.test()
    assert out["ok"] is False and "24 hours" in out["message"]


@respx.mock
def test_defender_connection_test_names_tables_with_and_without_data():
    def reply(request):
        q = json.loads(request.content)["Query"]
        if q.startswith("DeviceProcessEvents"):
            return httpx.Response(200, json={"results": [{"x": 1}], "schema": []})
        if q.startswith("EmailEvents"):
            return httpx.Response(400, json={"error": {"message": "Failed to resolve table 'EmailEvents'"}})
        return httpx.Response(200, json={"results": [], "schema": []})
    _, conn = defender(reply)
    out = conn.test()
    assert out["ok"] is True
    assert "DeviceProcessEvents" in out["message"].split("No data")[0] and "EmailEvents" in out["message"].split("Not available")[1]


@respx.mock
def test_defender_connection_test_fails_without_permission():
    _, conn = defender([httpx.Response(403, json={"error": {"message": "Missing application roles"}})] * 5)
    out = conn.test()
    assert out["ok"] is False and "ThreatHunting.Read.All" in out["message"]


@respx.mock
def test_elastic_connection_test_uses_the_index_not_the_cluster_root():
    """Restricted API keys may search an index but not read cluster information."""
    route, conn = elastic(httpx.Response(200, json=es_body(1234, rows=1)))
    out = conn.test()
    assert out["ok"] is True and "logs-*" in out["message"] and "1,234" in out["message"] and route.called
