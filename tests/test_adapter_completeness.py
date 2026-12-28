"""Partial responses cannot establish absence, even after a successful control."""
import httpx
import pytest

from app import report_check
from app.connectors import ConnectorError, QRadarConnector, SentinelConnector, SplunkConnector


def evaluate(conn, result):
    return report_check._answer_from_result(
        {"kind": "indicator", "type": "ip", "value": "192.0.2.9"},
        result, "fixture", {"kind": conn.kind, "name": "Fixture"}, {}, [],
        control=(True, "Positive control passed."),
    )


@pytest.mark.parametrize("rows", [[], [["192.0.2.9"]]])
def test_sentinel_partial_error(monkeypatch, rows):
    conn = SentinelConnector({"config": {"workspace_id": "test"}, "read_only": True})
    table = {"name": "PrimaryResult", "columns": [{"name": "IPAddress"}], "rows": rows}
    response = {"tables": [table], "error": {"code": "PartialError"}}
    monkeypatch.setattr(conn, "_token", lambda: "fixture")
    monkeypatch.setattr(httpx, "request", lambda *a, **k: httpx.Response(200, json=response))
    result = conn.run_query("SecurityEvent", limit=10)
    assert not result.complete and result.limitations
    answer = evaluate(conn, result)
    if rows:
        assert answer["state"] == "found" and answer["partial"] and answer["evidence"]
    else:
        assert answer["state"] == "could_not_check"
    del response["error"]
    assert conn.run_query("SecurityEvent", limit=10).complete
    del table["rows"]
    with pytest.raises(ConnectorError, match="rows"):
        conn.run_query("SecurityEvent", limit=10)


@pytest.mark.parametrize("data", [
    {"message": "unavailable"}, {"preview": True, "result": {"ip": "192.0.2.9"}},
    [], {"results": [None]}, {"fields": [{"name": "ip"}]}, None,
])
def test_splunk_missing_final_response(monkeypatch, data):
    conn = SplunkConnector({"config": {"base_url": "https://example.invalid"},
                            "secret": {"api_key": "fixture"}, "read_only": True})
    monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(200, json=data))
    result = conn.run_query("search index=training", limit=10)
    assert not result.complete and result.limitations
    assert evaluate(conn, result)["state"] == "could_not_check"
    monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(200, json={"results": []}))
    assert conn.run_query("search index=training", limit=10).complete


@pytest.mark.parametrize("payload", [
    {}, {"events": None}, {"unknown": []}, {"events": "not-a-list"},
])
def test_qradar_missing_result_list_is_not_an_empty_complete_search(monkeypatch, payload):
    conn = QRadarConnector({"config": {"base_url": "https://qradar.invalid/api"}, "secret": {"api_key": "fixture"}, "read_only": True})

    def reply(method, url, **kwargs):
        if url.endswith("/ariel/searches"):
            return httpx.Response(200, json={"search_id": "S-1"})
        if url.endswith("/ariel/searches/S-1"):
            return httpx.Response(200, json={"status": "COMPLETED"})
        return httpx.Response(200, json=payload)

    monkeypatch.setattr(httpx, "request", reply)
    with pytest.raises(ConnectorError, match="event list"):
        conn.run_query("SELECT * FROM events", limit=10)
