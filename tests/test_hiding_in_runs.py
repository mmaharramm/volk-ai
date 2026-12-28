"""Hiding from the source to the report: what the AI gets, what stays stored, what the assessment says."""
from __future__ import annotations

import json

import httpx
import pytest

from app import prompts
from app.connectors import QueryResult
from app.db import evidence_hash
from app.workflow import Workflow
from test_safety_answers import ScriptedLLM, setup_case
from test_safety_second_look import LLM

pytestmark = pytest.mark.usefixtures("sources_proven")

PW = "Tr0ub4dor-and-3"
ROW = {"DeviceName": "FIN-1", "ProcessCommandLine": rf"net use \\srv\share {PW} /user:corp\bob"}
SHOWN = r"net use \\srv\share [password hidden] /user:corp\bob"


@pytest.fixture
def client(csrf_client):
    return csrf_client


def found(quote, status="confirmed"):
    return lambda ids: {"findings": [{"id": "F1", "title": "Share mounted", "severity": "high", "confidence": "high", "status": status, "summary": "s", "evidence_ids": ids[:1],
                                      "evidence_quotes": [{"evidence_id": ids[0], "row_index": 0, "field": "ProcessCommandLine", "quote": quote}]}],
                        "outcome_recommendation": "suspicious", "severity_recommendation": "high"}


def go(store, monkeypatch, llm, rows, **data):
    case = setup_case(store, monkeypatch, llm, [QueryResult(rows=rows, row_count=len(rows))])
    if data:
        store.update_case(case["id"], data={**case["data"], **data})
    Workflow(store).run_case(case["id"])
    return store.get_case(case["id"])


def test_no_prompt_holds_the_password_and_the_evidence_is_unchanged(client, store, monkeypatch):
    store.set_setting("llm_record_enabled", True)
    llm = LLM(analysis=found(SHOWN))
    case = go(store, monkeypatch, llm, [ROW], description=f"User wrote: my password: {PW}")
    asked = client.post(f"/api/cases/{case['id']}/ask", json={"question": f"Is password={PW} used elsewhere?", "secrets": "keep"})
    assert asked.status_code == 200 and any(u.startswith("TASK: Answer") for _, u in llm.prompts)
    assert len(llm.prompts) >= 4 and not any(PW in u for _, u in llm.prompts)
    assert SHOWN in json.loads(json.dumps(llm.prompt("TASK: Analyse"))).replace("\\\\", "\\")
    ev = next(e for e in store.list_evidence(case["id"], include_rows=True) if e["kind"] == "query")
    assert ev["rows"] == [ROW] and client.get(f"/api/cases/{case['id']}/evidence/verify").json()["ok"]
    with store.connect() as conn:
        assert not any(PW in str(tuple(r)) for r in conn.execute("SELECT * FROM llm_records"))
    finding = case["data"]["findings"][0]
    assert finding["status"] == "confirmed" and finding["evidence_quotes"][0]["row_index"] == 0 and PW not in json.dumps(finding)
    assert case["data"]["hidden"]["hidden"] == 2 and case["data"]["hidden"]["different"] == 1 and PW not in json.dumps(case["data"]["hidden"])
    run = store.list_runs(case["id"])[0]
    assert client.get(f"/api/runs/{run['id']}").json()["data"]["hidden"]["records"][0]["evidence_id"] == ev["id"]


def test_what_leaves_volk_is_hidden_too(client, store, monkeypatch):
    case = go(store, monkeypatch, LLM(analysis=found(SHOWN)), [ROW], description=f"password={PW}")
    assert client.get(f"/api/cases/{case['id']}/export").json()["hidden_values"] >= 1
    paths = [f"/api/cases/{case['id']}/export", "/api/findings/export?format=csv", "/api/findings/export?format=md"]
    paths += [f"/api/cases/{case['id']}/report?format={f}&audience={a}" for f in ("json", "md", "html") for a in ("analyst", "manager")]
    for path in paths:
        out = client.get(path)
        assert out.status_code == 200 and PW not in out.text, path
    from app.notify import build_event_payload
    assert PW not in json.dumps(build_event_payload(store, "run.failed", {**case, "title": f"password={PW}"}, {"error": f"curl -u bob:{PW} failed"}))


def test_a_quote_of_only_the_placeholder_proves_nothing(store, monkeypatch):
    case = go(store, monkeypatch, LLM(analysis=found("[password hidden]")), [ROW])
    assert case["data"]["findings"][0]["status"] == "suspected" and case["data"]["findings"][0]["evidence_quotes"] == []


def test_a_quote_with_the_real_password_is_not_in_what_the_model_saw(store, monkeypatch):
    case = go(store, monkeypatch, LLM(analysis=found(PW)), [ROW])
    assert case["data"]["findings"][0]["evidence_quotes"] == []


def test_the_assessment_names_it_and_it_never_helps(client, store, monkeypatch):
    from app.assurance import statement
    rows = [ROW, {"DeviceName": "FIN-1", "ProcessCommandLine": r"x.exe password=C:\Users\Public\a.exe"}]
    case = go(store, monkeypatch, LLM(), rows)
    notes = statement(case, store.list_evidence(case["id"], include_rows=True))["not_seen"]
    assert "Volk hid 1 password or key from the AI, so the AI could not judge it." in notes
    assert "1 value in the place of a secret was not hidden from the AI, because it looks like an attack." in notes
    assert "1 value in the place of a secret was not hidden" in client.get(f"/api/cases/{case['id']}/report?format=md&audience=analyst").text


def test_an_attack_cannot_hide_behind_a_password(store, monkeypatch):
    from app.assurance import statement
    row = {"DeviceName": "FIN-1", "ProcessCommandLine": "x.exe password=sekurlsa::logonpasswords"}
    llm = LLM()
    case = go(store, monkeypatch, llm, [row])
    assert "sekurlsa::logonpasswords" in llm.prompt("TASK: Analyse")
    said = statement(case, store.list_evidence(case["id"], include_rows=True))
    assert said["verdict"] == "threat" or any("sekurlsa" in x for x in said["not_seen"])


def test_many_different_passwords_stay_visible_as_a_number(store, monkeypatch):
    llm = LLM()
    go(store, monkeypatch, llm, [{"DeviceName": "FIN-1", "ProcessCommandLine": rf"net use \\srv\share pw{i % 12}x /user:u{i}"} for i in range(14)])
    for task in ("TASK: Analyse", "TASK: Challenge", "TASK: Follow"):
        assert "Hidden values: 14, of which 12 different." in llm.prompt(task)


def test_a_key_is_hidden_before_the_text_is_shortened():
    key = "ghp_" + "a1B2" * 9
    case = {"id": "C", "title": "t", "data": {"description": "x" * 5975 + " " + key, "alert_source": "y" * 7989 + " " + key}}
    for text in (prompts.build_plan_prompt(case, kind="hunt", connector=None, allowed_mcp_tools=[]),
                 prompts.build_challenge_prompt(case, queries=[], errors=[], evidence=[]), prompts.build_ask_prompt(case, question="q" * 1989 + " " + key, evidence=[])):
        assert "ghp_" not in text


def test_a_search_for_the_placeholder_is_refused(store, monkeypatch):
    from app.policy import check_mcp_call, check_query
    assert not check_query("DeviceProcessEvents | where ProcessCommandLine has '[password hidden]'", language="kql")["allowed"]
    assert not check_mcp_call("search", {"q": "[key hidden]"})["allowed"]
    case = go(store, monkeypatch, LLM(query="DeviceProcessEvents | where X has '[password hidden]'"), [ROW])
    assert case["data"]["queries"][0]["status"] == "blocked" and not case["data"]["assurance"]["can_conclude_clear"]


def test_a_tool_call_or_lookup_with_a_secret_is_not_sent(store, monkeypatch):
    wf, sent = Workflow(store), []
    monkeypatch.setattr("app.workflow.call_tool", lambda *a, **k: sent.append(a))
    monkeypatch.setattr("app.workflow.TIProvider", lambda p: sent.append(p))
    monkeypatch.setattr(wf, "_enabled_ti", lambda: [{"name": "T", "kind": "virustotal"}])
    monkeypatch.setattr(store, "get_mcp_tool_by_name", lambda *a, **k: {"server_id": 1}, raising=False)
    case = store.create_case("hunt", "H", {"hypothesis": "x"}, phase="intake")
    store.create_run(case["id"], None, run_id="R1")
    state = {"counters": {"intel_lookups": 0, "mcp_calls": 0, "queries": 0}, "warnings": []}
    wf._run_intel(case, "R1", [{"value": f"https://bob:{PW}@evil.example/a", "type": "url"}], {"max_intel_lookups": 5}, state)
    assert sent == [] and state["warnings"] == ["An indicator was not looked up, because it contains a password or key."]


def test_the_net_below_catches_a_key_that_slipped_through(store, monkeypatch):
    seen = []

    class One(ScriptedLLM):
        def complete(self, system, user, *, max_tokens=None):
            seen.append(user)
            return super().complete(system, user, max_tokens=max_tokens)
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: One({}))
    state = {"warnings": []}
    Workflow(store)._complete_with_failover({"id": 1, "name": "P"}, "s", "TASK: x AKIAIOSFODNN7EXAMPLE", max_tokens=5, state=state)
    assert "AKIA" not in seen[0] and "finished prompt" in state["warnings"][0]


def test_prompts_without_a_secret_do_not_change(monkeypatch):
    monkeypatch.setattr(prompts.secrets, "token_hex", lambda n=8: "0" * 16)
    case = {"id": "C", "title": "Encoded PowerShell", "kind": "hunt", "data": {"hypothesis": "x", "description": "password reset, see https://x.example:8443/a", "affected_assets": ["PC-1"],
            "constraints": [{"kind": "deny_action", "description": "Never use reset_password"}]}}
    ev = [{"evidence_id": "EV-1", "kind": "query", "title": "q", "rows": [{"a": r"C:\x.exe -p 80:80", "n": 1, "z": None, "l": [1.5, True], "PasswordLastSet": "2026"}], "limitations": []}]
    empty = {"queries": [], "errors": [], "evidence": ev}
    for build, kw in ((prompts.build_plan_prompt, dict(kind="hunt", connector=None, allowed_mcp_tools=[])), (prompts.build_challenge_prompt, empty), (prompts.build_ask_prompt, dict(question="q", evidence=ev)),
                      (prompts.build_followup_prompt, dict(empty, connector=None, queries_left=2)), (prompts.build_report_prompt, dict(kind="hunt", analysis={"a": 1})),
                      (prompts.build_analysis_prompt, dict(kind="hunt", plan={}, intel=[], mcp_results=[], connector=None, evidence=ev)),
                      (prompts.build_tell_reply_prompt, dict(messages=[{"role": "user", "text": "I saw a PowerShell window."}]))):
        build_case = case if build is not prompts.build_tell_reply_prompt else {"id": "T1", "title": "Report"}
        assert build(build_case, **kw) == build.__wrapped__(build_case, **kw)
        from app.hiding import hide_text
        assert hide_text(build(build_case, **kw), formats_only=True) == build(build_case, **kw)


def test_every_prompt_builder_hides():
    builders = [f for n, f in vars(prompts).items() if n.startswith("build_") and n.endswith("_prompt")]
    assert len(builders) == 7 and all(hasattr(f, "__wrapped__") for f in builders)


def test_the_audit_log_never_gets_the_value(client, store):
    case = store.create_case("incident", f"password={PW}", {"description": "d"}, phase="triage")
    assert client.patch(f"/api/cases/{case['id']}", json={"title": f"now password={PW}", "secrets": "keep"}).status_code == 200
    assert PW not in client.get("/api/audit/export").text and client.get("/api/audit/verify").json()["ok"]


def test_an_export_can_be_checked_outside_of_volk(client, store):
    case = store.create_case("hunt", "H", {"hypothesis": "x"}, phase="intake")
    store.add_evidence(case["id"], kind="query", title="q", source="s", query_text="q", rows=[ROW])
    store.add_evidence(case["id"], kind="query", title="r", source="s", query_text="q", rows=[{"a": "b"}])
    changed, same = sorted(client.get(f"/api/cases/{case['id']}/export").json()["evidence"], key=lambda e: e["title"])
    assert evidence_hash(changed) == changed["exported_hash"] != changed["result_hash"]
    assert evidence_hash(same) == same["exported_hash"] == same["result_hash"]


def test_a_typed_password_is_not_saved_before_the_person_chooses(client, store):
    new = {"kind": "incident", "title": "I", "severity": "high", "description": f"The user sent password={PW} by mail"}
    before = len(store.list_cases())
    out = client.post("/api/cases", json=new)
    assert out.status_code == 409 and out.json()["code"] == "secret_in_text" and out.json()["found"] == [{"field": "description", "kinds": ["password"]}] and PW not in out.text
    assert len(store.list_cases()) == before
    cid = client.post("/api/cases", json={**new, "secrets": "remove"}).json()["id"]
    assert store.get_case(cid)["data"]["description"] == "The user sent password=[password hidden] by mail"
    assert client.patch(f"/api/cases/{cid}", json={"description": f"password={PW}"}).status_code == 409
    assert client.patch(f"/api/cases/{cid}", json={"description": f"password={PW}", "secrets": "keep"}).status_code == 200
    assert store.get_case(cid)["data"]["description"] == f"password={PW}"
    kept = next(e for e in store.list_audit() if e["action"] == "secret.kept_in_text")
    assert kept["object_id"] == cid and PW not in json.dumps(kept)
    for path in ("run", "runs", "ask", "findings", "constraints", "escalate", "outcome", "close", "plan", "phase"):
        assert client.post(f"/api/cases/{cid}/{path}", json={"note": f"password={PW}"}).json().get("code") == "secret_in_text", path
    assert client.post("/api/skills", json={"name": "S", "guidance": f"use password={PW}"}).status_code == 409


def test_long_text_is_hidden_before_it_is_cut():
    from app.hiding import cut
    key = "ghp_" + "a1B2" * 9
    assert "ghp_" not in cut("q " * 990 + key, 2000) and cut("short " + key, 2000) == "short " + key
