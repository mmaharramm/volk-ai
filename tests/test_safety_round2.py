"""Second set of regression tests: false proof, lost work, leaks (user review of 2026-12-25)."""
from __future__ import annotations

import csv
import io
import json
import threading
import time

import httpx
import pytest
import respx
from test_safety_answers import ROWS, ScriptedLLM, all_clear, setup_case

from app import services
from app.connectors import CrowdStrikeNGSIEMConnector, QueryResult
from app.providers import LLMProvider, LLMResponse, ProviderError
from app.workflow import Workflow

pytestmark = pytest.mark.usefixtures("sources_proven")


def rows_result(rows, matched=None):
    return QueryResult(rows=rows, row_count=len(rows) if matched is None else matched)


def finding(ids, title="Encoded PowerShell on FIN-1", severity="critical", status="confirmed", confidence="high", **extra):
    return {"id": "F1", "title": title, "severity": severity, "confidence": confidence, "status": status, "summary": "s",
            "evidence_ids": ids, "technique_ids": ["T1059.001"], "entities": [{"type": "host", "value": "FIN-1"}],
            "evidence_quotes": [{"evidence_id": ids[0], "row_index": 0, "field": "DeviceName", "quote": "FIN-1"}] if ids else [], **extra}


def analysis_of(*findings, outcome="suspicious"):
    return lambda ids: {"findings": [f(ids) if callable(f) else f for f in findings], "outcome_recommendation": outcome, "severity_recommendation": "high"}


# ------------------------------------------------------- a count of 0 is not proof
@pytest.mark.parametrize("rows", [[{"count_": 0}], [{"_count": "0"}], [{"failures": 0, "successes": 0}], [{"DeviceName": "FIN-1", "count_": 0}], [{"x": None}]])
def test_zero_count_is_not_proof(store, monkeypatch, rows):
    llm = ScriptedLLM(all_clear, query="DeviceProcessEvents | summarize count()")
    case = setup_case(store, monkeypatch, llm, [rows_result(rows)])
    out = Workflow(store).run_case(case["id"])
    data = out["case"]["data"]
    assert data.get("outcome_recommendation") != "benign_explained"
    assert not [f for f in data.get("findings") or [] if f["status"] == "ruled_out"]
    assert "No threat" not in json.dumps(data.get("report") or {})
    assert data["assurance"]["can_conclude_clear"] is False


def test_events_with_zero_fields_are_still_data(store, monkeypatch):
    """An ordinary event with ExitCode 0 is a real observation."""
    llm = ScriptedLLM(all_clear)
    case = setup_case(store, monkeypatch, llm, [rows_result([{"DeviceName": "FIN-1", "ExitCode": 0, "AccountSid": 0}])])
    assert Workflow(store).run_case(case["id"])["case"]["data"]["outcome_recommendation"] == "benign_explained"


# -------------------------------------------------- self-limited queries are partial
@pytest.mark.parametrize("query,n", [
    ("T | take 10", 10), ("T | where a == 1 | limit 10 | project a", 10), ("T | top 10 by Timestamp desc", 10), ("x | head(10)", 10),
    ("x | tail(limit=10)", 10), ("x | table([a], limit=10)", 10), ("x | tail()", 200), ("T | take 500 | summarize count() by a", 3), ("T | sample 10", 10),
])
def test_query_that_reached_its_own_limit_cannot_prove_clean(store, monkeypatch, query, n):
    llm = ScriptedLLM(all_clear, query=query)
    case = setup_case(store, monkeypatch, llm, [rows_result([{"a": f"v{i}"} for i in range(n)])])
    data = Workflow(store).run_case(case["id"])["case"]["data"]
    assert data["outcome_recommendation"] == "inconclusive"
    assert any("limit" in r for r in data["assurance"]["reasons"])


@pytest.mark.parametrize("query", ["T | take 10", 'T | where Cmd has "| take 1"', "T | where a == 1"])
def test_query_below_its_limit_is_complete(store, monkeypatch, query):
    llm = ScriptedLLM(all_clear, query=query)
    case = setup_case(store, monkeypatch, llm, [rows_result([{"a": "v"}])])
    assert Workflow(store).run_case(case["id"])["case"]["data"]["outcome_recommendation"] == "benign_explained"


# ------------------------------------------------------- findings never just vanish
def two_runs(store, monkeypatch, first, second, results=None):
    llm = ScriptedLLM(first)
    case = setup_case(store, monkeypatch, llm, results or [rows_result(ROWS)])
    Workflow(store).run_case(case["id"])
    llm.analysis = second
    return case["id"], Workflow(store).run_case(case["id"])


def test_untriaged_critical_finding_survives_a_rerun(store, monkeypatch):
    cid, out = two_runs(store, monkeypatch, analysis_of(finding), all_clear)
    kept = [f for f in store.list_case_findings(cid) if f["title"].startswith("Encoded")]
    assert kept and kept[0]["severity"] == "critical" and kept[0]["ai_status"] == "confirmed"
    shown = [f for f in out["case"]["data"]["findings"] if f["title"].startswith("Encoded")]
    assert shown and shown[0]["carried_over"] is True
    assert any("not reproduced in run" in w for w in out["warnings"])
    assert out["case"]["data"]["outcome_recommendation"] != "benign_explained"  # still open


def test_retitled_finding_is_not_duplicated_and_drop_is_announced(store, monkeypatch):
    cid, out = two_runs(store, monkeypatch, analysis_of(finding), analysis_of(lambda i: finding(i, title="PowerShell, encoded", severity="low")))
    assert len(store.list_case_findings(cid)) == 1
    assert any("critical" in w and "low" in w for w in out["warnings"])


# ------------------------------------------------- runs do not overwrite the analyst
def test_work_done_during_a_run_is_kept_and_rules_apply_at_once(store, monkeypatch):
    llm = ScriptedLLM(analysis_of(finding), queries=2)
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    cid, seen = case["id"], []

    class Conn:
        query_language = "defender_kql"

        def run_query(self, query, **_):
            seen.append(query)
            services.add_constraint(store, cid, {"kind": "deny", "text": "Do not touch process data", "pattern": "DeviceProcessEvents"}, "ana")
            store.update_case(cid, owner="Dana", data_patch={"analyst_note": "mine"})
            return rows_result(ROWS)

    monkeypatch.setattr("app.workflow.build_connector", lambda cfg: Conn())
    real = llm.complete

    def complete(system, user, **kw):
        if user.startswith("TASK: Write"):
            store.update_case(cid, phase="act", data_patch={"late_note": "also mine"})
        return real(system, user, **kw)

    llm.complete = complete
    Workflow(store).run_case(cid)
    after = store.get_case(cid)
    assert after["data"]["constraints"][0]["pattern"] == "DeviceProcessEvents"
    assert after["data"]["analyst_note"] == "mine" and after["data"]["late_note"] == "also mine"
    assert after["owner"] == "Dana" and after["phase"] == "act"
    assert after["data"]["report"] and len(seen) == 1  # the second query hit the new rule


def test_ask_does_not_overwrite_changes_made_meanwhile(store, monkeypatch):
    def answer(user):
        store.update_case(cid, data_patch={"findings": [{"id": "F9", "title": "new"}]})
        return {"answer": "Host FIN-1 ran PowerShell.", "citations": [ev["id"]]}
    cid, ev = ask_case_setup(store, monkeypatch, answer)
    services.ask_case(store, cid, {"question": "q"}, "ana")
    data = store.get_case(cid)["data"]
    assert data["findings"][0]["id"] == "F9" and len(data["qa"]) == 1


def test_manual_queries_stay_listed_after_a_run(store, monkeypatch):
    llm = ScriptedLLM(analysis_of(finding))
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    store.update_case(case["id"], data_patch={"queries": [{"id": "MQ-1", "title": "mine", "manual": True}]})
    Workflow(store).run_case(case["id"])
    assert "MQ-1" in [q["id"] for q in store.get_case(case["id"])["data"]["queries"]]


# --------------------------------------------------------- invented quotes have a price
def quoted(quote, **kw):
    return lambda ids: finding(ids, evidence_quotes=[{"evidence_id": ids[0], "row_index": kw.pop("row", 0), "field": "FileName", "quote": quote}], **kw)


def test_invented_quote_lowers_the_finding(store, monkeypatch):
    llm = ScriptedLLM(analysis_of(quoted("mimikatz.exe")))
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    out = Workflow(store).run_case(case["id"])
    f = out["case"]["data"]["findings"][0]
    assert f["status"] == "suspected" and f["confidence"] == "low" and f["evidence_quotes"] == []
    assert store.list_case_findings(case["id"])[0]["ai_status"] == "suspected"
    assert any("quote" in w for w in out["warnings"]) and out["run_outcome"] == "partial"


def test_invented_quote_cannot_support_a_clean_verdict(store, monkeypatch):
    llm = ScriptedLLM(analysis_of(quoted("signed by IT", status="ruled_out", severity="info"), outcome="benign_explained"))
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    data = Workflow(store).run_case(case["id"])["case"]["data"]
    assert data["findings"][0]["status"] == "inconclusive" and data["outcome_recommendation"] == "inconclusive"


def test_true_quote_with_wrong_row_number_costs_nothing(store, monkeypatch):
    llm = ScriptedLLM(analysis_of(quoted("powershell.exe", row=1)))
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    f = Workflow(store).run_case(case["id"])["case"]["data"]["findings"][0]
    assert f["status"] == "confirmed" and f["evidence_quotes"][0]["row_index"] == 0


# --------------------------------------------- old labels do not cover new evidence
@pytest.mark.parametrize("second,kept", [
    ([{"DeviceName": "FIN-1", "FileName": "powershell.exe", "Timestamp": "2026-12-25T10:00:00Z", "ProcessId": 99}], True),
    ([*ROWS, {"DeviceName": "FIN-1", "FileName": "powershell.exe", "RemoteUrl": "evil-c2.example"}], False),
    ([*ROWS, {"DeviceName": "FIN-1", "FileName": "powershell.exe", "RemoteIP": "185.220.101.42"}], False),
])
def test_false_positive_label_needs_the_same_evidence(store, monkeypatch, second, kept):
    llm = ScriptedLLM(analysis_of(finding))
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS), rows_result(second)])
    Workflow(store).run_case(case["id"])
    fid = store.list_case_findings(case["id"])[0]["id"]
    services.triage_finding(store, fid, {"disposition": "false_positive", "reason": "IT script"}, "ana")
    out = Workflow(store).run_case(case["id"])
    assert (store.get_finding(fid)["human_disposition"] == "false_positive") is kept
    assert any("triage it again" in w for w in out["warnings"]) is not kept


# ------------------------------------------------------------- Ask obeys the same rules
def ask_case_setup(store, monkeypatch, answer, *, assurance=None, findings=None):
    store.add_provider({"name": "P", "kind": "openai", "model": "m", "base_url": "http://llm.invalid", "is_default": True})
    case = store.create_case("hunt", "Hunt", {"hypothesis": "S", "assurance": assurance or {}, "findings": findings or []}, phase="execute")
    ev = store.add_evidence(case["id"], kind="query", title="q", source="s", query_text="x", rows=ROWS)

    class LLM:
        prompts: list = []

        def complete(self, system, user, *, max_tokens=None):
            self.prompts.append(user)
            out = answer(user) if callable(answer) else answer
            return LLMResponse(text=json.dumps(out), model="m", usage={})
    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: LLM())
    return case["id"], ev


@pytest.mark.parametrize("text", ["All clear, you can close this.", "This is a false positive.", "It is safe to close the case.", "No threat was found."])
@pytest.mark.parametrize("cite", [True, False])
def test_ask_never_gives_an_unsupported_all_clear(store, monkeypatch, text, cite):
    cid, ev = ask_case_setup(store, monkeypatch, lambda u: {"answer": "PowerShell ran on FIN-1. " + text, "citations": [ev["id"]] if cite else []})
    qa = services.ask_case(store, cid, {"question": "Can I close this?"}, "ana")["qa"]
    assert text not in qa["answer"] and "PowerShell ran on FIN-1." in qa["answer"]
    assert "does not support" in qa["answer"] and qa["corrections"]


def test_ask_marks_answers_without_sources(store, monkeypatch):
    cid, _ = ask_case_setup(store, monkeypatch, {"answer": "The attacker used PsExec.", "citations": ["EV-FAKE"]})
    qa = services.ask_case(store, cid, {"question": "q"}, "ana")["qa"]
    assert qa["grounded"] is False and qa["answer"].startswith("Not backed by stored evidence")


def test_ask_keeps_careful_and_supported_answers(store, monkeypatch):
    careful = "The data cannot prove that no threat exists."
    cid, ev = ask_case_setup(store, monkeypatch, lambda u: {"answer": careful, "citations": [ev["id"]]})
    assert services.ask_case(store, cid, {"question": "q"}, "ana")["qa"]["answer"] == careful
    cid2 = store.create_case("hunt", "H2", {"assurance": {"can_conclude_clear": True, "reasons": []}, "outcome_recommendation": "benign_explained"}, phase="act")["id"]
    ev = store.add_evidence(cid2, kind="query", title="q", source="s", query_text="x", rows=ROWS)
    careful = "This is a false positive."
    assert services.ask_case(store, cid2, {"question": "q"}, "ana")["qa"]["answer"] != ""


# --------------------------------------------------------------------- AI provider
@respx.mock
def test_retired_model_gives_a_clear_message():
    respx.post("https://a.test/v1/messages").mock(return_value=httpx.Response(404, json={"error": {"type": "not_found_error"}}))
    with pytest.raises(ProviderError, match="retired"):
        LLMProvider({"kind": "anthropic", "base_url": "https://a.test", "api_key": "k", "model": "claude-sonnet-4-5"}).complete("s", "u")


# ---------------------------------------------------------- slow calls do not block
@pytest.mark.parametrize("path,target", [("ask", "ask_case"), ("queries", "manual_query"), ("intel", "add_case_intel")])
def test_slow_actions_leave_the_app_responsive(csrf_client, demo_app, monkeypatch, path, target):
    started = threading.Event()

    def slow(*a, **k):
        started.set()
        time.sleep(1.2)
        raise services.ServiceError("done")
    monkeypatch.setattr(f"app.main.{target}", slow)
    with csrf_client:  # one shared event loop, as in the real server
        t = threading.Thread(target=lambda: csrf_client.post(f"/api/cases/X/{path}", json={"question": "q", "query": "q"}))
        t.start()
        assert started.wait(3)
        begin = time.time()
        assert csrf_client.get("/healthz").status_code < 500
        took = time.time() - begin
        t.join()
    assert took < 0.8


# --------------------------------------------------------------- escalate, outcome, export
def test_escalation_keeps_the_original_evidence_times(store):
    hunt = store.create_case("hunt", "H", {"findings": [finding([])]}, phase="act")
    store.add_evidence(hunt["id"], kind="query", title="q", source="s", query_text="x", rows=ROWS, executed_at="2026-01-02T03:04:05Z")
    inc = services.escalate_hunt(store, hunt["id"], {"severity": "high", "note": "n"}, "ana")
    ev = store.list_evidence(inc["id"], include_rows=True)[0]
    assert ev["executed_at"] == "2026-01-02T03:04:05Z" and ev["metadata"]["copied_at"]


@pytest.mark.parametrize("route", ["phase", "outcome"])
def test_benign_needs_a_reason_and_a_conscious_override(csrf_client, demo_app, route):
    store = demo_app.state.store
    hunt = store.create_case("hunt", "H", {"assurance": {"can_conclude_clear": False, "reasons": ["No telemetry query ran."]},
        "findings": [{"id": "F1", "title": "IT job", "severity": "info", "status": "ruled_out"}]}, phase="execute")
    store.add_evidence(hunt["id"], kind="query", title="q", source="s", query_text="x", rows=ROWS)
    body = {"outcome": "benign_explained", "target_phase": "act"}
    def post(**extra):
        return csrf_client.post(f"/api/cases/{hunt['id']}/{route}", json={**body, **extra})
    assert post().status_code == 400
    r = post(note="Known IT job, ticket 4711")
    assert r.status_code == 409 and "No telemetry query ran." in r.json()["error"]
    assert post(override_limits=True).status_code == 400
    assert post(note="Known IT job, ticket 4711", override_limits=True).status_code == 200
    data = store.get_case(hunt["id"])["data"]
    assert data["outcome_override"]["reasons"] == ["No telemetry query ran."] and "4711" in data["outcome_override"]["note"]


def test_csv_export_is_safe_to_open(store):
    case = store.create_case("hunt", "=1+1", {}, phase="execute")
    store.replace_case_findings(case["id"], None, [finding([], title='=HYPERLINK("http://evil")', entities=[{"type": "@SUM(1)", "value": "x"}])])
    text, _, _ = services.export_findings(store, "csv")
    cells = [c for r in csv.reader(io.StringIO(text)) for c in r]
    assert not [c for c in cells if c[:1] in "=+-@\t\r" and c] and any("HYPERLINK" in c for c in cells)


@respx.mock
def test_timed_out_crowdstrike_search_is_cancelled(monkeypatch):
    base = "https://api.crowdstrike.test"
    respx.post(f"{base}/oauth2/token").mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.post(url__regex=r".*/queryjobs$").mock(return_value=httpx.Response(200, json={"id": "j"}))
    respx.get(url__regex=r".*/queryjobs/j.*").mock(return_value=httpx.Response(200, json={"done": False, "events": [], "metaData": {}}))
    stop = respx.delete(f"{base}/humio/api/v1/repositories/search-all/queryjobs/j").mock(return_value=httpx.Response(204))
    conn = CrowdStrikeNGSIEMConnector({"kind": "crowdstrike_ngsiem", "read_only": True, "config": {"base_url": base, "timeout_seconds": 0.2}, "secret": {"client_id": "c", "client_secret": "s"}})
    res = conn.run_query("x")
    assert res.complete is False and stop.call_count == 1
