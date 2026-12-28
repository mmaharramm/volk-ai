"""The exploration graph carries reasoning metadata and appears on the case page and during a run."""
from __future__ import annotations

from pathlib import Path

from app.security import utcnow

ROOT = Path(__file__).resolve().parent.parent


def _case_with_graph(client):
    store = client.app.state.store
    case = store.create_case("hunt", "Graph test", {
        "hypothesis": "An adversary is running encoded PowerShell on FIN-1.",
        "disproving_condition": "Every command matches an approved script.",
        "asset_scope": "FIN-1",
        "reported_text": "A finance laptop showed a PowerShell window.",
        "reported_by": "ana", "reported_at": utcnow(),
    }, phase="execute")
    ev = store.add_evidence(case["id"], kind="query", title="PowerShell processes", source="Telemetry",
                            query_text="DeviceProcessEvents", rows=[{"DeviceName": "FIN-1"}], row_count=1)
    det = store.add_detection({"case_id": case["id"], "type": "scheduled_search", "title": "Encoded PowerShell",
                               "rule_text": "DeviceProcessEvents | where FileName == 'powershell.exe'",
                               "summary": "Looks for encoded PowerShell in process events.", "status": "draft",
                               "validation": {}})
    store.mutate_case(case["id"], lambda now: {"data": {**now["data"],
        "plan": {"summary": "Check PowerShell on FIN-1.", "assumptions": [], "data_requirements": [], "time_range": "7d", "scope_plan": [], "generated_by": "test"},
        "hypotheses": [{"id": "H1", "statement": "Encoded PowerShell runs on FIN-1.", "status": "testing", "disproof": "All scripts are approved."}],
        "queries": [{"id": "Q1", "title": "Check PowerShell", "hypothesis_id": "H1", "status": "completed",
                     "evidence_id": ev["id"], "language": "defender_kql", "row_count": 1, "rationale": "Look for encoded commands."}],
        "findings": [{"id": "F1", "finding_id": "FND-TEST1", "title": "Encoded PowerShell", "status": "suspected",
                      "severity": "high", "confidence": "medium", "summary": "PowerShell ran with an encoded command.", "evidence_ids": [ev["id"]]}],
    }})
    return case, ev, det


def test_graph_api_has_exploration_nodes_summaries_and_metadata(client):
    case, ev, det = _case_with_graph(client)
    r = client.get(f"/api/cases/{case['id']}/graph")
    assert r.status_code == 200
    g = r.json()
    by_id = {n["id"]: n for n in g["nodes"]}
    assert {"case:" + case["id"], "hint:report", "hyp:H1", "q:Q1", "ev:" + ev["id"], "f:FND-TEST1", "det:" + det["id"]} <= set(by_id)
    assert by_id["hint:report"]["type"] == "hint" and by_id["hint:report"]["summary"] == "A finance laptop showed a PowerShell window."
    assert by_id["q:Q1"]["summary"] == "Look for encoded commands." and by_id["q:Q1"]["meta"]["language"] == "defender_kql"
    assert by_id["ev:" + ev["id"]]["meta"]["rows"] == 1 and "1 row" in by_id["ev:" + ev["id"]]["summary"]
    assert by_id["f:FND-TEST1"]["meta"]["severity"] == "high"
    assert by_id["det:" + det["id"]]["type"] == "detection" and by_id["det:" + det["id"]]["summary"].startswith("Looks for encoded")
    ids = set(by_id)
    assert all(e["from"] in ids and e["to"] in ids for e in g["edges"])
    assert any(e["relation"] == "has_hint" and e["to"] == "hint:report" for e in g["edges"])
    assert any(e["relation"] == "plans" and e["from"] == "hyp:H1" and e["to"] == "q:Q1" for e in g["edges"])

    # A hunt with only its standard gets a root goal before any plan exists.
    simple = client.app.state.store.create_case("hunt", "Before the plan", {
        "hypothesis": "A new question.", "disproving_condition": "None.", "asset_scope": "WS-1",
    }, phase="intake")
    g2 = client.get(f"/api/cases/{simple['id']}/graph").json()
    root_goal = [n for n in g2["nodes"] if n["id"] == "hyp:root"]
    assert root_goal and root_goal[0]["label"] == "A new question." and root_goal[0]["status"] == "testing"


def test_case_page_shows_exploration_tab_and_live_run_graph(client):
    case, _ev, _det = _case_with_graph(client)
    html = client.get(f"/hunts/{case['id']}").text
    assert 'data-tab="exploration"' in html and 'id="panel-exploration"' in html and "Exploration graph" in html
    assert 'id="explorationGraph"' in html and 'id="explorationFresh"' in html
    assert 'id="runExploration"' in html and 'id="runExplorationGraph"' in html
    assert "exploration-graph.js" in html
    assert 'data-sub="map"' not in html and 'id="panel-map"' not in html
    js = (ROOT / "app" / "static" / "exploration-graph.js").read_text("utf-8")
    assert "VolkExplorationGraph" in js and "layoutGraph" in js and "setData" in js
    assert "Inherited" not in js and "Sample activity" not in js
    assert not any(u.startswith("http") for u in __import__("re").findall(r"https?://[^\s\"'<>]+", js))
    assert "fetch(" not in js and "XMLHttpRequest" not in js and "WebSocket" not in js
    case_js = (ROOT / "app" / "static" / "case.js").read_text("utf-8")
    assert "/graph'" in case_js and "VolkExplorationGraph.mount" in case_js and "mountRunGraph" in case_js
    assert "exploration" in case_js and "pollRunGraph" in case_js
    css = (ROOT / "app" / "static" / "app.css").read_text("utf-8")
    assert ".xg-node" in css and ".xg-edge-contradict" in css and "@media (prefers-reduced-motion: reduce)" in css
