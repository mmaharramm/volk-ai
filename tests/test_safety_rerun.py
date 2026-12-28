"""Second review: running a case again, or two people working at once, must not hide or undo anything."""
from __future__ import annotations

import pytest

from app import assurance, services
from app.db import pair_findings
from app.workflow import Workflow
from tests.test_safety_answers import ROWS, ScriptedLLM, all_clear, setup_case
from tests.test_safety_critic import benign, f
from tests.test_safety_round2 import rows_result

pytestmark = pytest.mark.usefixtures("sources_proven")

HOST = [{"type": "host", "value": "FIN-1"}]


def quoted(ids, status, severity, title="Encoded PowerShell", entities=HOST, **extra):
    quote = [{"evidence_id": ids[-1], "row_index": 0, "field": "DeviceName", "quote": "FIN-1"}] if status in ("confirmed", "ruled_out") else []
    return f(ids[-1:], status, severity, title=title, entities=entities, evidence_quotes=quote, **extra)


def two_runs(store, monkeypatch, first, second, rows=ROWS, rows2=None, between=None):
    llm = ScriptedLLM(first)
    case = setup_case(store, monkeypatch, llm, [rows_result(rows)])
    Workflow(store).run_case(case["id"])
    if between:
        between(case["id"])
    llm.analysis = second
    setup_case(store, monkeypatch, llm, [rows_result(rows2 or rows)])
    return case["id"], Workflow(store).run_case(case["id"])


# ------------------------------------------------ 1. the AI cannot close its own open finding
@pytest.mark.parametrize("before,after", [
    (("confirmed", "critical"), ("ruled_out", "critical")), (("confirmed", "medium"), ("ruled_out", "medium")),
    (("confirmed", "critical"), ("ruled_out", "info")), (("suspected", "critical"), ("inconclusive", "low")),
])
def test_rerun_cannot_close_an_open_finding(store, monkeypatch, before, after):
    cid, out = two_runs(store, monkeypatch, lambda ids: {"findings": [quoted(ids, *before)], "outcome_recommendation": "suspicious"},
                        lambda ids: benign(quoted(ids, *after)))
    data = out["case"]["data"]
    row = store.list_case_findings(cid)[0]
    assert (row["ai_status"], row["severity"]) == before and (data["findings"][0]["status"], data["findings"][0]["severity"]) == before
    assert data["outcome_recommendation"] == "inconclusive"
    assert any("until a person" in w for w in out["warnings"])
    assert after[0].replace("_", " ") in data["findings"][0]["later_opinion"]


def test_new_title_does_not_close_it_either(store, monkeypatch):
    cid, out = two_runs(store, monkeypatch, lambda ids: {"findings": [quoted(ids, "confirmed", "critical")], "outcome_recommendation": "suspicious"},
                        lambda ids: benign(quoted(ids, "ruled_out", "info", title="Admin script")))
    assert store.list_case_findings(cid)[0]["severity"] == "critical" and out["case"]["data"]["outcome_recommendation"] == "inconclusive"


def test_person_can_close_it(store, monkeypatch):
    def triage(cid):
        services.triage_finding(store, store.list_case_findings(cid)[0]["id"], {"disposition": "false_positive", "reason": "IT job"}, "ana")
    cid, out = two_runs(store, monkeypatch, lambda ids: {"findings": [quoted(ids, "suspected", "high")], "outcome_recommendation": "suspicious"},
                        lambda ids: benign(quoted(ids, "ruled_out", "info")), between=triage)
    row = store.list_case_findings(cid)[0]
    assert row["ai_status"] == "ruled_out" and row["human_disposition"] == "false_positive"


# ------------------------------------------------ 2. same title, other host
def test_same_title_on_another_host_is_another_finding(store, monkeypatch):
    other = [{"type": "host", "value": "HR-9"}]
    cid, out = two_runs(store, monkeypatch, lambda ids: {"findings": [quoted(ids, "confirmed", "critical")], "outcome_recommendation": "suspicious"},
                        lambda ids: benign(quoted(ids, "ruled_out", "info", entities=other)))
    hosts = {x["entities"][0]["value"]: x["severity"] for x in store.list_case_findings(cid)}
    assert hosts == {"FIN-1": "critical", "HR-9": "info"} and out["case"]["data"]["outcome_recommendation"] == "inconclusive"


def test_pairing_accepts_partly_overlapping_things():
    old = {"id": "A", "title": "T", "entities": HOST, "technique_ids": [], "iocs": []}
    new = {"title": "T", "entities": HOST + [{"type": "user", "value": "bob"}], "technique_ids": ["T1059"], "iocs": []}
    assert pair_findings([old], [new]) == [old]


# ------------------------------------------------ 3. a label only survives the same evidence
@pytest.mark.parametrize("rows,rows2,kept", [
    ([{"EventID": 4624, "U": "bob"}], [{"EventID": 4720, "U": "bob"}], False),
    ([{"BytesSent": 100, "U": "bob"}], [{"BytesSent": 9_000_000_000, "U": "bob"}], False),
    ([{"BytesSent": 100, "U": "bob"}], [{"BytesSent": 140, "U": "bob"}], True),
    ([{"U": "bob"}], [{"U": "bob"}] * 40, False),
    ([{"D": "FIN-1", "U": "alice"}, {"D": "DC-1", "U": "svc"}], [{"D": "DC-1", "U": "alice"}], False),
    ([{"D": "FIN-1", "ProcessId": 7, "Timestamp": "2026-12-01T10:00:00Z"}], [{"D": "FIN-1", "ProcessId": 9, "Timestamp": "2026-12-02T10:00:00Z"}], True),
])
def test_label_needs_the_same_evidence(store, monkeypatch, rows, rows2, kept):
    same = lambda ids: {"findings": [f(ids[-1:], "suspected", "medium", title="Odd login")], "outcome_recommendation": "suspicious"}
    def triage(cid):
        services.triage_finding(store, store.list_case_findings(cid)[0]["id"], {"disposition": "false_positive", "reason": "Backup"}, "ana")
    cid, _ = two_runs(store, monkeypatch, same, same, rows=rows, rows2=rows2, between=triage)
    row = store.list_case_findings(cid)[0]
    assert bool(row["human_disposition"]) is kept and bool(row["previous_triage"]) is not kept


def test_status_upgrade_reopens_triage(store):
    case = store.create_case("hunt", "H", {}, phase="execute")
    ev = store.add_evidence(case["id"], kind="query", title="q", source="s", query_text="x", rows=ROWS)["id"]
    fid = store.replace_case_findings(case["id"], "R1", [f([ev], "suspected", "high")])[0]["id"]
    store.triage_finding(fid, disposition="false_positive", reason="x", actor="ana")
    row = store.replace_case_findings(case["id"], "R2", [f([ev], "confirmed", "high")])[0]
    assert not row["human_disposition"] and "confirmed" in row["previous_triage"]["reopened_because"]


# ------------------------------------------------ 4. two people at once
def interleave(store, monkeypatch, cid, method):
    """Add a deny rule right after ``method`` read the case."""
    real, done = store.get_case, []
    def get_case(case_id):
        found = real(case_id)
        if case_id == cid and not done:
            done.append(1)
            store.mutate_case(cid, lambda now: {"data": {**now["data"], "constraints": [*(now["data"].get("constraints") or []), {"id": "CON-X", "kind": "deny", "text": "t"}],
                                                         "case_notes": "typed meanwhile"}})
        return found
    monkeypatch.setattr(store, "get_case", get_case)
    method()
    monkeypatch.setattr(store, "get_case", real)
    return real(cid)["data"]


@pytest.mark.parametrize("name", ["triage", "outcome", "phase", "add_constraint", "delete_constraint", "edit", "intel", "close", "recheck", "escalate"])
def test_nobody_overwrites_someone_elses_edit(demo_app, monkeypatch, name):
    store = demo_app.state.store
    hunt = next(c for c in store.list_cases(kind="hunt") if c["data"].get("findings"))
    cid = hunt["id"]
    fid = store.list_case_findings(cid)[0]["id"]
    first = services.add_constraint(store, cid, {"kind": "deny", "text": "first"}, "ana")
    store.update_case(cid, phase="report" if name == "close" else "execute", outcome="probable_malicious" if name == "close" else None, data_patch={"report": {"x": 1}})
    actions = {
        "triage": lambda: services.triage_finding(store, fid, {"disposition": "false_positive", "reason": "r"}, "ana"),
        "outcome": lambda: services.set_outcome(store, cid, {"outcome": "inconclusive", "note": "n"}, "ana"),
        "phase": lambda: services.advance_phase(store, cid, {"outcome": "inconclusive", "note": "n"}, "ana"),
        "add_constraint": lambda: services.add_constraint(store, cid, {"kind": "deny", "text": "mine"}, "ana"),
        "delete_constraint": lambda: services.delete_constraint(store, cid, first["id"], "ana"),
        "edit": lambda: services.update_case_fields(store, cid, {"summary": "Edited by ana"}, "ana"),
        "intel": lambda: services.add_case_intel(store, cid, {"indicator": "185.220.101.42"}, "ana"),
        "close": lambda: services.close_case(store, cid, {"reason": "n"}, "ana"),
        "recheck": lambda: services.recheck_finding(store, fid, {}, "ana"),
        "escalate": lambda: services.escalate_hunt(store, cid, {"severity": "high", "note": "n"}, "ana"),
    }
    data = interleave(store, monkeypatch, cid, actions[name])
    texts = [c["text"] for c in data["constraints"]]
    assert "t" in texts and data["case_notes"] == "typed meanwhile"
    assert ("first" in texts) is (name != "delete_constraint") and ("mine" in texts) is (name == "add_constraint")


# ------------------------------------------------ 5. the question changed
@pytest.mark.parametrize("field,value", [("hypothesis", "Another question"), ("asset_scope", "All servers"), ("time_range", "30d")])
def test_answer_to_an_old_question_is_not_benign(store, monkeypatch, field, value):
    llm = ScriptedLLM(None)
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    def analysis(ids):
        store.update_case(case["id"], data_patch={field: value})
        return all_clear(ids)
    llm.analysis = analysis
    out = Workflow(store).run_case(case["id"])
    data = out["case"]["data"]
    assert data[field] == value and data["outcome_recommendation"] == "inconclusive"
    assert any("changed" in r for r in data["assurance"]["reasons"]) and any("changed" in w for w in out["warnings"])


def test_editing_the_question_later_also_counts(store, monkeypatch):
    case = setup_case(store, monkeypatch, ScriptedLLM(all_clear), [rows_result(ROWS)])
    Workflow(store).run_case(case["id"])
    done = store.get_case(case["id"])
    done["data"]["assurance"].update(can_conclude_clear=True, reasons=[])
    done["data"]["hypothesis"] = "Another question"
    with pytest.raises(services.ServiceError, match="changed"):
        services._check_benign(done, "benign_explained", {"note": "IT job"}, "ana")


# ------------------------------------------------ 6. groupBy and made-up unions
@pytest.mark.parametrize("query,returned,limit", [
    ("groupBy([ComputerName], limit=10)", 10, 10), ("groupBy([ComputerName], limit=10) | sort(_count)", 10, 10),
    ("groupBy([ComputerName])", 20_000, 20_000), ("groupBy([ComputerName])", 50, None),
    ("groupBy([ComputerName]) | _count > 3", 5, None), ("groupBy([ComputerName], limit=10) | _count > 3", 2, 10), ("groupBy([ComputerName], limit=max)", 50, None),
    ("table([a], limit=max)", 200_000, 200_000),
])
def test_groupby_limits(query, returned, limit):
    assert assurance.self_limit(query, returned) == limit


def test_union_of_made_up_values_is_not_telemetry():
    assert not assurance.reads_telemetry("union (print x=1), (print x=2)")
    assert assurance.reads_telemetry("union DeviceInfo, (print x=2)")


def test_events_written_at_the_same_moment_keep_their_own_number(store):
    from concurrent.futures import ThreadPoolExecutor
    case = store.create_case("hunt", "H", {}, phase="intake")
    store.create_run(case["id"], None, run_id="RUN-1")
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda i: store.add_run_event("RUN-1", stage="run", type="t", title=str(i))["seq"], range(80)))
    assert sorted(got) == list(range(1, 81))


# ================================================ third review
def label(store, disposition):
    return lambda cid: services.triage_finding(store, store.list_case_findings(cid)[0]["id"], {"disposition": disposition, "reason": "checked"}, "ana")


@pytest.mark.parametrize("disposition", ["true_positive", "inconclusive"])
def test_ai_cannot_close_what_a_person_left_open(store, monkeypatch, disposition):
    cid, out = two_runs(store, monkeypatch, lambda ids: {"findings": [quoted(ids, "confirmed", "critical")], "outcome_recommendation": "suspicious"},
                        lambda ids: benign(quoted(ids, "ruled_out", "info")), between=label(store, disposition))
    row = store.list_case_findings(cid)[0]
    assert (row["ai_status"], row["severity"], row["human_disposition"]) == ("confirmed", "critical", disposition)
    with pytest.raises(services.ServiceError, match="still open|confirmed by a person"):
        services.set_outcome(store, cid, {"outcome": "benign_explained", "note": "IT job"}, "ana")


def test_confirmed_by_a_person_is_open_whatever_the_ai_says():
    assert assurance.open_findings([{"status": "ruled_out", "severity": "info", "human_disposition": "true_positive"}])


def test_confirmation_survives_changed_facts(store):
    case = store.create_case("hunt", "H", {}, phase="execute")
    fid = store.replace_case_findings(case["id"], "R1", [f([], "suspected", "low", entities=HOST)])[0]["id"]
    store.triage_finding(fid, disposition="true_positive", reason="x", actor="ana")
    row = store.replace_case_findings(case["id"], "R2", [f([], "ruled_out", "info", entities=HOST + [{"type": "user", "value": "bob"}])])[0]
    assert row["human_disposition"] == "true_positive"


@pytest.mark.parametrize("name", ["outcome", "phase"])
def test_benign_is_checked_against_the_case_as_it_is_when_written(store, monkeypatch, name):
    case = setup_case(store, monkeypatch, ScriptedLLM(all_clear), [rows_result(ROWS)])
    cid = case["id"]
    Workflow(store).run_case(cid)
    data = store.get_case(cid)["data"]
    store.update_case(cid, phase="execute", data_patch={"assurance": {**data["assurance"], "can_conclude_clear": True, "reasons": []}, "findings": [{"id": "F0", "title": "Old", "status": "ruled_out", "severity": "info"}]})
    real, done = store.get_case, []
    def get_case(case_id):
        found = real(case_id)
        if not done:
            done.append(1)
            store.update_case(cid, data_patch={"findings": [{"id": "F1", "title": "New", "status": "confirmed", "severity": "critical"}]})
        return found
    monkeypatch.setattr(store, "get_case", get_case)
    act = services.set_outcome if name == "outcome" else services.advance_phase
    with pytest.raises(services.ServiceError, match="still open"):
        act(store, cid, {"outcome": "benign_explained", "note": "IT job"}, "ana")
    assert real(cid)["outcome"] != "benign_explained" and real(cid)["phase"] == "execute"


def test_benign_is_refused_while_a_run_is_active(store):
    case = store.create_case("hunt", "H", {}, phase="execute")
    store.create_run(case["id"], None, run_id="RUN-A")
    with pytest.raises(services.ServiceError, match="still running"):
        services.set_outcome(store, case["id"], {"outcome": "benign_explained", "note": "IT job", "override_limits": True}, "ana")


def things(*pairs):
    return [{"type": t, "value": v} for t, v in pairs]


def test_a_later_run_never_shrinks_the_scope_of_an_open_finding(store, monkeypatch):
    first = things(("host", "FIN-1"), ("host", "FIN-2"), ("host", "DC-1"))
    for later in (things(("host", "FIN-1")), []):
        cid, out = two_runs(store, monkeypatch, lambda ids: {"findings": [quoted(ids, "confirmed", "critical", entities=first)], "outcome_recommendation": "suspicious"},
                            lambda ids: {"findings": [quoted(ids, "confirmed", "critical", entities=later)], "outcome_recommendation": "suspicious"})
        rows = store.list_case_findings(cid)
        assert len(rows) == 1 and [e["value"] for e in rows[0]["entities"]] == ["FIN-1", "FIN-2", "DC-1"]
        assert [e["value"] for e in out["case"]["data"]["findings"][0]["entities"]] == ["FIN-1", "FIN-2", "DC-1"]


def test_different_hosts_never_pair_even_with_the_same_user():
    old = {"id": "A", "title": "T", "entities": things(("host", "FIN-1"), ("user", "alice")), "technique_ids": [], "iocs": []}
    def new(*pairs):
        return {"title": "T", "entities": things(*pairs), "technique_ids": [], "iocs": []}
    assert pair_findings([old], [new(("host", "HR-9"), ("user", "alice"))]) == [None]
    assert pair_findings([old], [new(("host", "fin-1.corp.local"), ("user", "alice"))]) == [old]
    assert pair_findings([old], [new()]) == [old]
    ip = {**old, "entities": things(("host", "10.0.0.1"))}
    assert pair_findings([ip], [new(("host", "10.9.9.9"))]) == [None]


GUID_A, GUID_B = "11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555"


@pytest.mark.parametrize("before,after,kept", [
    ({"UserId": "alice@corp"}, {"UserId": "globaladmin@corp"}, False), ({"TargetDeviceId": "ws-1"}, {"TargetDeviceId": "dc-01"}, False),
    ({"AppId": GUID_A}, {"AppId": GUID_B}, False), ({"CorrelationId": GUID_A, "U": "b"}, {"CorrelationId": GUID_B, "U": "b"}, True),
    ({"InitiatingProcessId": 4, "LogonId": 5, "U": "b"}, {"InitiatingProcessId": 6, "LogonId": 7, "U": "b"}, True),
    ({"BytesSent": 1_000_000, "U": "b"}, {"BytesSent": 9_900_000, "U": "b"}, False), ({"count_": 1000, "U": "b"}, {"count_": 9000, "U": "b"}, False),
    ({"count_": 1000, "U": "b"}, {"count_": 1100, "U": "b"}, True),
])
def test_label_follows_identity_and_amount(store, monkeypatch, before, after, kept):
    test_label_needs_the_same_evidence(store, monkeypatch, [before], [after], kept)


def test_slow_growth_is_compared_with_what_the_person_saw(store):
    case = store.create_case("hunt", "H", {}, phase="execute")
    def run(n, name):
        ev = store.add_evidence(case["id"], kind="query", title="q", source="s", query_text="x", rows=[{"U": "bob"}] * n)["id"]
        return store.replace_case_findings(case["id"], name, [f([ev], "suspected", "medium")])[0]
    store.triage_finding(run(4, "R1")["id"], disposition="false_positive", reason="x", actor="ana")
    assert run(12, "R2")["human_disposition"] == "false_positive"
    assert not run(36, "R3")["human_disposition"]


@pytest.mark.parametrize("field,value", [("affected_identities", ["bob"]), ("technique_ids", ["T1003"]), ("scope_notes", "also servers"), ("description", "other")])
def test_more_of_the_question_is_watched(field, value):
    asked = {"question": assurance.question_of({})}
    assert assurance.question_changed(asked, {field: value})
    assert not assurance.question_changed({"question": {"hypothesis": ""}}, {field: value})  # runs made before this field was saved


def test_nested_limit_is_not_mistaken_for_the_outer_one():
    assert assurance.self_limit("groupBy([a], function=collect(b, limit=20000), limit=10)", 10) == 10


# ================================================ fourth review
def decided(store, monkeypatch, second=None):
    """A hunt whose clean result a person recorded as benign, and moved to reporting."""
    llm = ScriptedLLM(lambda ids: benign(quoted(ids, "ruled_out", "info")))
    case = setup_case(store, monkeypatch, llm, [rows_result(ROWS)])
    Workflow(store).run_case(case["id"])
    store.update_case(case["id"], phase="execute")
    services.set_outcome(store, case["id"], {"outcome": "benign_explained", "note": "IT job"}, "ana")
    store.update_case(case["id"], phase="report")
    return llm, case["id"]


CLOSE = {"reason": "ok"}


def test_new_critical_finding_withdraws_a_benign_outcome(store, monkeypatch):
    llm, cid = decided(store, monkeypatch)
    llm.analysis = lambda ids: {"findings": [quoted(ids, "confirmed", "critical", title="Beacon")], "outcome_recommendation": "suspicious"}
    out = Workflow(store).run_case(cid)
    case = store.get_case(cid)
    assert not case["outcome"] and not case["data"]["outcome"] and "Beacon" in case["data"]["outcome_withdrawn"]["reason"]
    assert any("withdrawn" in w for w in out["warnings"])
    assert any(e["action"] == "outcome.withdrawn" for e in store.list_audit(object_id=cid))
    with pytest.raises(services.ServiceError, match="recorded outcome"):
        services.close_case(store, cid, CLOSE, "ana")


def test_confirming_a_dismissed_finding_withdraws_benign(store, monkeypatch):
    _, cid = decided(store, monkeypatch)
    fid = store.list_case_findings(cid)[0]["id"]
    for disposition, outcome in (("false_positive", "benign_explained"), ("true_positive", None)):
        services.triage_finding(store, fid, {"disposition": disposition, "reason": "x"}, "ana")
        assert store.get_case(cid)["outcome"] == outcome
    new = services.set_outcome(store, cid, {"outcome": "probable_malicious", "note": "n"}, "ana")
    assert not new["data"].get("outcome_withdrawn")


def test_close_checks_benign_again(store, monkeypatch):
    _, cid = decided(store, monkeypatch)
    store.update_case(cid, data_patch={"hypothesis": "Another question"})
    assert "changed after" in store.get_case(cid)["data"]["outcome_withdrawn"]["reason"]
    with pytest.raises(services.ServiceError, match="recorded outcome"):
        services.close_case(store, cid, CLOSE, "ana")


def test_accepted_limits_do_not_block_closing(store, monkeypatch):
    _, cid = decided(store, monkeypatch)
    store.update_case(cid, data_patch={"hypothesis": "Another question"})
    services.set_outcome(store, cid, {"outcome": "benign_explained", "note": "IT job", "override_limits": True}, "ana")
    assert services.close_case(store, cid, CLOSE, "ana")["status"] == "closed"


def test_override_cannot_cover_a_confirmed_finding_and_names_the_others(store):
    def case(**finding):
        rows = [{"id": f"F{i}", "title": f"Finding {i}", "status": "suspected", "severity": "high", **finding} for i in range(5)]
        return store.create_case("hunt", "H", {"findings": rows}, phase="execute")["id"]
    decision = {"outcome": "benign_explained", "note": "IT job", "override_limits": True}
    with pytest.raises(services.ServiceError, match="confirmed by a person"):
        services.set_outcome(store, case(human_disposition="true_positive"), decision, "ana")
    out = services.set_outcome(store, case(), decision, "ana")
    assert out["outcome"] == "benign_explained"
    assert all(f"Finding {i}" in " ".join(out["data"]["outcome_override"]["reasons"]) for i in range(5))


@pytest.mark.parametrize("before,after,kept", [
    ({"InitiatingProcessAccountObjectId": "alice"}, {"InitiatingProcessAccountObjectId": "admin"}, False),
    ({"SessionUserId": "alice"}, {"SessionUserId": "admin"}, False), ({"InstanceId": "i-web"}, {"InstanceId": "i-dc"}, False),
    ({"Caller": GUID_A}, {"Caller": GUID_B}, False), ({"user": {"id": "alice"}}, {"user": {"id": "admin"}}, False),
    ({"source": {"ip": "10.0.0.1"}, "destination": {"ip": "10.0.0.2"}}, {"source": {"ip": "10.0.0.2"}, "destination": {"ip": "10.0.0.1"}}, False),
    ({"process": {"entity_id": "a1", "pid": 4}, "_id": "q", "U": "b"}, {"process": {"entity_id": "b2", "pid": 5}, "_id": "r", "U": "b"}, True),
    ({"InitiatingProcessUniqueId": 5, "TargetLogonId": 1, "U": "b"}, {"InitiatingProcessUniqueId": 6, "TargetLogonId": 2, "U": "b"}, True),
])
def test_label_sees_who_and_which_way(store, monkeypatch, before, after, kept):
    test_label_needs_the_same_evidence(store, monkeypatch, [before], [after], kept)


def test_same_short_name_in_two_domains_is_two_machines():
    def one(host, kind="host"):
        return {"id": host, "title": "T", "entities": things((kind, host), ("user", "alice")), "technique_ids": [], "iocs": []}
    assert pair_findings([one("web.prod.corp")], [one("web.dev.corp")]) == [None]
    assert pair_findings([old := one("web")], [one("web.dev.corp")]) == [old]
    assert pair_findings([one("FIN-1", "server")], [one("HR-9", "server")]) == [None]


# ================================================ fifth review
@pytest.mark.parametrize("query", ["T | where p has @'C:\\' | take 10 | where q has @'D:\\'", "T | where p has ```it's``` | take 10 | where q == 'x'",
                                   "T | extend a = b / 2 | take 10 | extend c = d / 3", 'T | where p has @"C:\\" | take 10 | where q has @"D:\\"'])
def test_strings_cannot_hide_a_limit(query):
    assert assurance.self_limit(query, 10) == 10


def test_withdrawn_case_reports_no_all_clear(store, monkeypatch):
    from app.reports import AUDIENCES, build_report_payload, render_markdown
    _, cid = decided(store, monkeypatch)
    store.update_case(cid, data_patch={"report": {"executive_summary": "No threat was found.", "customer_notice": "No threat was found.", "technical_summary": "Clean."}})
    store.update_case(cid, data_patch={"hypothesis": "Another question"})
    for audience in AUDIENCES:
        text = render_markdown(build_report_payload(store.get_case(cid), [], [], audience))
        assert "No threat was found" not in text and "withdrawn" in text and "Clean." not in text


def test_closed_case_cannot_be_retriaged(store, monkeypatch):
    _, cid = decided(store, monkeypatch)
    fid = store.list_case_findings(cid)[0]["id"]
    services.close_case(store, cid, CLOSE, "ana")
    with pytest.raises(services.ServiceError, match="Reopen it first"):
        services.triage_finding(store, fid, {"disposition": "true_positive", "reason": "x"}, "ana")
    assert store.get_case(cid)["outcome"] == "benign_explained"
