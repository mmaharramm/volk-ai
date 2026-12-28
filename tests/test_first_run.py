"""The first hours with Volk: an empty workspace, a CrowdStrike or Defender tenant and a model, all simulated over real HTTP.

Follows the connector verification steps in docs/CONNECTORS.md. The simulated tenant answers by the shape of the query. It cannot show that the
platforms accept these queries; only a real tenant can.
"""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

SEARCH = {
    "crowdstrike_ngsiem": "#event_simpleName=ProcessRollup2 | CommandLine=/{}/i | table([@timestamp, ComputerName, CommandLine], limit=1000)",
    "defender": 'DeviceProcessEvents | where ProcessCommandLine contains "{}" | project Timestamp, DeviceName, ProcessCommandLine',
}
MARKER, OLD = "volk-test-48213", "volk-test-00000"


class Tenant(BaseHTTPRequestHandler):
    jobs: dict[str, dict] = {}
    asked: list[str] = []
    kind = ""
    paths: list[str] = []
    prompts: list[str] = []

    def log_message(self, *_):
        pass

    def reply(self, data, status=200):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        Tenant.paths.append(f"POST {self.path}")
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
        if self.path == "/oauth2/token":
            return self.reply({"access_token": "t"}) if "client_secret=right" in body else self.reply({"errors": [{"message": "access denied, invalid client"}]}, 401)
        if self.path == "/tenant/oauth2/v2.0/token":
            return self.reply({"access_token": "t"}) if "client_secret=right" in body else self.reply({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}, 401)
        if self.path == "/v1.0/security/runHuntingQuery":
            q = json.loads(body)
            Tenant.asked.append(q["Query"])
            if "ProcessComandLine" in q["Query"]:
                return self.reply({"error": {"code": "BadRequest", "message": "Failed to resolve column 'ProcessComandLine'"}}, 400)
            return self.reply({"schema": [], "results": self.hunt(q["Query"], q["Timespan"])})
        if self.path.endswith("/queryjobs"):
            job = json.loads(body)
            Tenant.asked.append(job["queryString"])
            Tenant.jobs[str(len(Tenant.asked))] = job
            return self.reply({"id": str(len(Tenant.asked))})
        return self.reply({"model": "m", "choices": [{"message": {"content": json.dumps(self.model(json.loads(body)["messages"][-1]["content"]))}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

    def do_GET(self):  # noqa: N802
        Tenant.paths.append(f"GET {self.path.split('?')[0]}")
        job = Tenant.jobs[self.path.split("?")[0].rsplit("/", 1)[-1]]
        rows, aggregate = self.search(job["queryString"], job["start"], job["end"])
        self.reply({"done": True, "events": rows, "metaData": {"eventCount": len(rows), "processedEvents": 5000, "isAggregate": aggregate, "queryStart": job["start"], "queryEnd": job["end"]}})

    @staticmethod
    def search(query, start, end):
        now = datetime.now(timezone.utc)
        event = lambda text, at: {"@timestamp": int(at.timestamp() * 1000), "#event_simpleName": "ProcessRollup2", "ComputerName": "TEST-01", "FileName": "cmd.exe", "CommandLine": f"cmd.exe /c echo {text}"}  # noqa: E731
        if "groupBy" in query:
            days = [(now - timedelta(days=d)).strftime("%Y-%m-%d") for d in range(8)]
            if "[#event_simpleName, VolkDay]" in query:
                return [{"#event_simpleName": "ProcessRollup2", "VolkDay": d, "Events": "1000", "HostRows": "1000", "VolkLast": str(int(now.timestamp() * 1000)), "f0": "997", "VolkStrict": "0", "VolkLoose": "0"} for d in days], True
            return [{"#event_simpleName": "ProcessRollup2", "ComputerName": "TEST-01", "VolkDay": "\n".join(days), "VolkHour": "\n".join((now - timedelta(hours=i)).strftime("%Y-%m-%d %H:00") for i in range(170)), "VolkLast": str(int(now.timestamp() * 1000)), "f0": "900"}], True
        if query == "head(1)":
            return [event("x", now)], True
        found = [event(MARKER, now - timedelta(minutes=30)), event(OLD, now - timedelta(days=20))]
        wanted = [m for m in (MARKER, OLD, "volk-test-99999") if m in query]
        return [e for e in found if wanted and wanted[0] in e["CommandLine"] and start <= e["@timestamp"] <= end], True

    @staticmethod
    def hunt(query, span):
        now = datetime.now(timezone.utc)
        at = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        if "by VolkDay" in query:
            return [{"VolkDay": d, "Events": 1000, "HostRows": 1000, "VolkLast": at(now), "f0": 997, "VolkStrict": 0, "VolkLoose": 0} for d in range(7)]
        if "by VolkHost" in query:
            return [{"VolkHost": "test-01", "VolkDays": json.dumps(list(range(7))), "VolkLast": at(now), "VolkHours": json.dumps([int(now.timestamp()) // 3600 - i for i in range(170)]), "f0": 900}]
        if query.endswith("| take 1"):
            return [{"Timestamp": at(now)}] if query.startswith("DeviceProcessEvents") else []
        # Only the test search reaches back to the old event: it names its own dates, or asks for a longer time.
        found = [(MARKER, now - timedelta(minutes=30))] + ([(OLD, now - timedelta(days=20))] if span not in ("P7D", "PT24H", "P1D") else [])
        wanted = [m for m in (MARKER, OLD, "volk-test-99999") if m in query]
        return [{"Timestamp": at(t), "DeviceName": "TEST-01", "ProcessCommandLine": f"cmd.exe /c echo {m}"} for m, t in found if wanted and m == wanted[0]]

    @staticmethod
    def model(prompt):
        Tenant.prompts.append(prompt)
        ids = list(dict.fromkeys(re.findall(r"EV-[A-F0-9]{6,12}", prompt)))
        marker = MARKER if MARKER in prompt else OLD
        if prompt.startswith("TASK: Build"):
            return {"plan_summary": "Look for the marker.", "hypotheses": [{"id": "H1", "statement": "S"}], "queries": [{"title": "Marker", "hypothesis_id": "H1", "query": SEARCH[Tenant.kind].format(marker)}]}
        if prompt.startswith("TASK: Follow"):
            return {"done": True, "queries": []}
        if prompt.startswith("TASK: Challenge"):
            return {"objections": [], "reviewed_evidence_ids": ids, "reviewed_rows": []}
        if prompt.startswith("TASK: Analyse"):
            if marker == MARKER:
                return {"findings": [{"id": "F1", "title": "Marker was run", "severity": "medium", "confidence": "high", "status": "confirmed", "summary": "The command ran on TEST-01.", "evidence_ids": ids,
                                      "evidence_quotes": [{"evidence_id": ids[0], "row_index": 0, "field": "CommandLine", "quote": MARKER}]}], "outcome_recommendation": "suspicious", "severity_recommendation": "medium"}
            return {"findings": [], "outcome_recommendation": "benign_explained", "severity_recommendation": "info"}
        return {"executive_summary": "No threat, you are safe.", "technical_summary": "Nothing found.", "customer_notice": "You are safe.", "recommendations": ["None"], "next_steps": ["None"]}


@pytest.fixture()
def volk(store):
    Tenant.jobs, Tenant.asked, Tenant.paths, Tenant.prompts = {}, [], [], []
    http = ThreadingHTTPServer(("127.0.0.1", 0), Tenant)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    c = TestClient(create_app(store))
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies["volk_csrf"]})
    c.url, c.store = f"http://127.0.0.1:{http.server_port}", store
    yield c
    http.shutdown()
    http.server_close()


def connect(c, kind, secret="right"):
    Tenant.kind = kind
    if kind == "defender":
        r = c.post("/api/connectors", json={"name": "Defender", "kind": kind, "enabled": True, "config": {"authority_host": c.url, "graph_base_url": f"{c.url}/v1.0"}, "secret": {"tenant_id": "tenant", "client_id": "id", "client_secret": secret}})
        assert r.status_code == 200, r.text
        return c.store.list_connectors()[-1]["id"]
    r = c.post("/api/connectors", json={"name": "Falcon", "kind": "crowdstrike_ngsiem", "enabled": True, "config": {"base_url": c.url, "repository": "search-all"}, "secret": {"client_id": "id", "client_secret": secret}})
    assert r.status_code == 200, r.text
    return c.store.list_connectors()[-1]["id"]


@pytest.mark.parametrize("kind", list(SEARCH))
def test_without_a_model(volk, kind):
    cid = connect(volk, kind)
    assert volk.post(f"/api/connectors/{cid}/test", json={}).json()["ok"]  # step 1
    ask = lambda text: volk.post("/api/query", json={"connector_id": cid, "query": SEARCH[kind].format(text), "time_range": "24h"}).json()  # noqa: E731
    assert MARKER in json.dumps(ask(MARKER))  # step 2
    assert "does not prove" in ask("volk-test-99999")["note"]  # step 3
    if kind == "defender":  # step 5
        r = volk.post("/api/query", json={"connector_id": cid, "query": 'DeviceProcessEvents | where ProcessComandLine contains "x"', "time_range": "24h"})
        assert r.status_code >= 400 and "ProcessComandLine" in r.text
    wrong = connect(volk, kind, secret="wrong")  # step 6
    said = volk.post(f"/api/connectors/{wrong}/test", json={}).json()
    assert not said["ok"] and "sign-in" in said["message"]
    # Volk signs in, starts searches and reads them. Nothing else.
    assert all(re.fullmatch(r"POST /oauth2/token|POST /humio/api/v1/repositories/search-all/queryjobs|GET /humio/api/v1/repositories/search-all/queryjobs/\d+|POST /tenant/oauth2/v2.0/token|POST /v1.0/security/runHuntingQuery", p) for p in Tenant.paths)


@pytest.mark.parametrize("kind", list(SEARCH))
@pytest.mark.parametrize("marker", [MARKER, OLD])
def test_a_hunt_with_a_model_that_calls_everything_safe(volk, marker, kind):
    cid = connect(volk, kind)
    r = volk.post("/api/providers", json={"name": "Model", "kind": "openai", "model": "m", "base_url": f"{volk.url}/v1", "api_key": "k", "is_default": True})
    assert r.status_code == 200, r.text
    r = volk.post("/api/cases", json={"kind": "hunt", "title": "Marker", "hypothesis": f"Someone ran a command that contains {marker} on TEST-01.", "disproving_condition": "No such command.", "asset_scope": "TEST-01", "time_range": "7d", "connector_id": cid})
    assert r.status_code == 200, r.text
    case = volk.store.list_cases()[0]["id"]
    if marker == OLD:  # step 8b
        at = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
        assert volk.post(f"/api/cases/{case}/tests", json={"host": "TEST-01", "at": at, "text": f"cmd.exe /c echo {OLD}", "confirmed": True}).status_code == 200
    r = volk.post(f"/api/cases/{case}/run", json={})
    assert r.status_code == 200, r.text
    # The model has to know the language of the platform, or it writes CrowdStrike queries for Defender.
    told = [re.search(r"CONNECTOR QUERY LANGUAGE: (.*)", p).group(1) for p in Tenant.prompts if p.startswith(("TASK: Build", "TASK: Follow"))]
    assert told and set(told) == {{"defender": "defender_kql"}.get(kind, "crowdstrike_cql")}
    page, data = volk.get(f"/hunts/{case}").text, volk.store.get_case(case)["data"]
    if marker == MARKER:  # step 7
        assert data["findings"][0]["evidence_quotes"] and "threat" in page and "you are safe" not in page.lower()
        return
    assert ("kql" in data["queries"][0]["language"]) is (kind == "defender")
    checks = {c["name"]: c["status"] for x in data["source_checks"].values() for c in x["checks"]}
    assert checks == {"query": "pass", "receiving": "pass", "fields": "pass", "scope": "pass"}
    assert data["last_run_outcome"] == "no_data" and "The search returned no data" in page and "you are safe" not in page.lower()  # step 8
    assert not data["assurance"]["can_conclude_clear"] and "nothing shows that the data source was working" not in page
    assert ("24 of 8,000 process starts in ProcessRollup2 (all hosts together) have no CommandLine" if kind != "defender" else "21 of 7,000 process starts in DeviceProcessEvents (all hosts together) have no ProcessCommandLine") in page
    assert next(iter(data["source_checks"].values()))["tests"][0]["found"]
