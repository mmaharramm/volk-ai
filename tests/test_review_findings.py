"""Findings of the SOC review of 26 December: quotes of another user, and signs of an attack that come after "benign"."""
from __future__ import annotations

import pytest

from app import services
from app.reports import build_report_payload, render_markdown
from app.source_checks import user_key, users_in
from app.workflow import Workflow
from tests.test_safety_answers import ScriptedLLM, setup_case
from tests.test_safety_critic import benign, f
from tests.test_safety_round2 import rows_result

pytestmark = pytest.mark.usefixtures("sources_proven")
ATTACK = "mimikatz.exe sekurlsa::logonpasswords"


def accuse(store, monkeypatch, row, user, status="confirmed"):
    quote = lambda ids: [{"evidence_id": ids[-1], "row_index": 0, "field": "ProcessCommandLine", "quote": ATTACK}]  # noqa: E731
    who = [{"type": "host", "value": "FIN-1"}, {"type": "user", "value": user}]
    llm = ScriptedLLM(lambda ids: {"findings": [f(ids[-1:], status, "critical", title="Credentials dumped", entities=who, evidence_quotes=quote(ids))], "outcome_recommendation": "suspicious"})
    case = setup_case(store, monkeypatch, llm, [rows_result([{"DeviceName": "FIN-1", "ProcessCommandLine": ATTACK, **row}])])
    out = Workflow(store).run_case(case["id"])
    return out["case"]["data"]["findings"][0], out


def test_a_row_of_another_user_does_not_confirm_an_accusation(store, monkeypatch):
    found, out = accuse(store, monkeypatch, {"AccountName": "alice"}, "bob")
    assert found["status"] == "suspected" and found["evidence_quotes"][0]["other_user"] == "alice"  # still visible, not proven
    assert any("another user" in w for w in out["warnings"])


def test_nor_does_it_rule_a_threat_out(store, monkeypatch):
    assert accuse(store, monkeypatch, {"AccountName": "alice"}, "bob", "ruled_out")[0]["status"] == "inconclusive"


@pytest.mark.parametrize("row,user", [
    ({"AccountName": "bob"}, "CORP\\bob"), ({"AccountUpn": "Bob@corp.com"}, "bob"), ({"user": {"name": "bob"}}, "bob"), ({"UserName": "CORP\\BOB"}, "bob@corp.com"),
    ({"AccountName": "SYSTEM"}, "bob"), ({"AccountName": "FIN-1$"}, "bob"), ({}, "bob"),  # nobody else is named, so nothing speaks against it
    ({"AccountName": "alice", "InitiatingProcessAccountName": "bob"}, "bob")])
def test_the_same_person_in_other_spellings_still_counts(store, monkeypatch, row, user):
    found, _ = accuse(store, monkeypatch, row, user)
    assert found["status"] == "confirmed" and "other_user" not in found["evidence_quotes"][0]


def test_user_names():
    assert users_in({"AccountName": "a", "TargetUserName": "B", "user.name": "c", "DeviceName": "d", "winlog": {"user.name": "e"}}) == {"a", "b", "c", "e"}
    assert [user_key(x) for x in ("NT AUTHORITY\\SYSTEM", "root", "PC$", None, "Zoë@x.org")] == ["", "", "", "", "zoë"]


def decided(store, monkeypatch):
    case = setup_case(store, monkeypatch, ScriptedLLM(lambda ids: benign()), [rows_result([{"DeviceName": "FIN-1", "ProcessCommandLine": "notepad.exe"}])])
    Workflow(store).run_case(case["id"])
    services.set_outcome(store, case["id"], {"outcome": "benign_explained", "note": "IT job", "override_limits": True}, "ana")
    return case["id"]


def attack_arrives(store, cid):
    store.add_evidence(cid, kind="query", title="Later", source="S", query_text="DeviceProcessEvents", rows=[{"DeviceName": "FIN-1", "ProcessCommandLine": ATTACK}], row_count=1)


def test_signs_of_an_attack_after_benign_have_to_be_accepted(store, monkeypatch):
    cid = decided(store, monkeypatch)
    attack_arrives(store, cid)
    with pytest.raises(services.ServiceError, match="may be new since the outcome was recorded") as refused:
        services.close_case(store, cid, {"reason": "Done"}, "ana")
    assert refused.value.code == "confirm_limits" and "mimikatz" in str(refused.value) and store.get_case(cid)["status"] == "open"
    done = services.close_case(store, cid, {"reason": "Approved red team test", "override_limits": True}, "ana")
    assert any("mimikatz" in r for r in done["data"]["outcome_override"]["reasons"])


def test_benign_without_news_closes_without_a_question(store, monkeypatch):
    assert services.close_case(store, decided(store, monkeypatch), {"reason": "Done"}, "ana")["status"] == "closed"


def test_signs_known_at_the_decision_are_named_and_not_asked_twice(store, monkeypatch):
    cid = decided(store, monkeypatch)
    attack_arrives(store, cid)
    with pytest.raises(services.ServiceError, match="mimikatz"):
        services.set_outcome(store, cid, {"outcome": "benign_explained", "note": "Red team"}, "ana")
    services.set_outcome(store, cid, {"outcome": "benign_explained", "note": "Red team", "override_limits": True}, "ana")
    assert services.close_case(store, cid, {"reason": "Done"}, "ana")["status"] == "closed"


@pytest.mark.parametrize("data,ok", [({}, False), ({"response_plan": {"actions": []}}, False), ({"response_plan": {"actions": [{"action": "isolate"}]}}, True),
                                     ({"response_plan": {"actions": []}, "manual_plan": {"text": "No action needed: test machine."}}, True)])
def test_an_empty_response_plan_is_no_plan(store, data, ok):
    from app.methodology import gate_checks
    case = store.create_case("incident", "I", data, phase="respond")
    assert [g["ok"] for g in gate_checks(case, 0) if g["label"] == "Response plan exists"] == [ok]


def test_an_earlier_closure_keeps_who_decided(store, monkeypatch):
    cid = decided(store, monkeypatch)
    services.close_case(store, cid, {"reason": "Done"}, "ana")
    again = services.reopen_case(store, cid, {"reason": "New facts"}, "ana")
    assert again["data"]["earlier_closures"][0]["outcome_label"] == "Benign, recorded by a person"


@pytest.mark.parametrize("outcome", ["benign_explained", "probable_malicious"])
def test_a_case_without_a_run_never_says_that_nothing_is_open(csrf_client, demo_app, outcome):
    store = demo_app.state.store
    cid = store.create_case("hunt", "Early", {"hypothesis": "x"}, phase="intake")["id"]
    services.close_case(store, cid, {"reason": "Backup job", "outcome": outcome, "override_limits": True}, "ana")
    page = csrf_client.get(f"/hunts/{cid}").text
    assert "No AI run has checked this case." in page and "No open limitation" not in page


def test_a_finished_run_with_nothing_open_may_say_so(csrf_client, demo_app, monkeypatch):
    from app import assurance
    store = demo_app.state.store
    real = assurance.statement
    monkeypatch.setattr(assurance, "statement", lambda case, ev: {**real(case, ev), "not_seen": [], "main_limitations": [], "verdict": "supported"})
    cid = store.create_case("hunt", "Done", {"hypothesis": "x", "last_run_outcome": "complete", "assurance": {"can_conclude_clear": True, "reasons": []}}, phase="execute")["id"]
    rid = store.create_run(cid, None)["id"]
    with store.connect() as conn:
        conn.execute("UPDATE runs SET status='completed', data_json='{\"run_outcome\": \"complete\"}' WHERE id=?", (rid,))
    assert "No open limitation" in csrf_client.get(f"/hunts/{cid}").text


def test_without_accounts_the_assessment_names_nobody(store):
    from app.assurance import statement
    label = lambda who: statement(services.close_case(store, store.create_case("hunt", "H", {"hypothesis": "x"}, phase="intake")["id"],  # noqa: E731
                                                      {"reason": "Backup job", "outcome": "benign_explained", "override_limits": True}, who), [])["label"]
    assert label("ana") == "Benign, recorded by ana" and label("local-analyst") == "Benign, recorded by a person"


@pytest.mark.parametrize("row,users", [
    ({"winlog": {"event_data": {"TargetUserName": "CORP\\Bob"}}}, {"bob"}),  # the usual form of Windows events in Elastic
    ({"source": {"user": {"name": "bob"}}}, {"bob"}),
    ({"a": {"b": {"c": {"user": {"name": ["bob", "ana"]}}}}}, {"bob", "ana"}),
    ({"related": [{"user": {"name": "bob"}}, "x"]}, {"bob"}),
    ({"winlog": {"event_data": {"TargetUserName": "SYSTEM"}}}, set()),
    ({"user": {"id": "S-1-5-18", "domain": "CORP"}}, set())])
def test_a_user_is_found_however_deep_it_is_nested(row, users):
    from app.source_checks import users_in
    assert users_in(row) == users


def test_a_very_deep_row_is_read_without_an_error():
    from app.source_checks import users_in
    row = {"user": {"name": "bob"}}
    for _ in range(5000):
        row = {"x": row}
    assert users_in(row) in ({"bob"}, set())


@pytest.mark.parametrize("row", [
    {"user.email": "alice@corp.com"}, {"UserPrincipalName": "alice@corp.com"}, {"userIdentity": {"userName": "alice"}}, {"userIdentity": {"arn": "arn:aws:iam::1:user/alice"}}, {"actor": {"alternateId": "alice@corp.com"}},
    {"source": {"user": {"name": "alice"}}}, {"UserId": "alice@corp.com"}, {"Account": "CORP\\alice"}, {"related": {"user": ["alice"]}}, {"user.target.name": "alice"}, {"user": {"effective": {"name": "alice"}}},
    {"winlog": {"event_data": {"TargetUserName": "alice", "TargetUserSid": "S-1-5-21-1-2-3-1001"}}}, {"AccountName": "www-data"}, {"AccountName": "CONTOSO-NT\\alice"}], ids=str)
def test_another_user_in_the_fields_of_common_sources(store, monkeypatch, row):
    found, _ = accuse(store, monkeypatch, row, "bob")
    assert found["status"] == "suspected" and found["evidence_quotes"][0]["other_user"]


@pytest.mark.parametrize("row,user", [
    ({"user.name": "bob"}, "Bob "), ({"user.name": ["alice", "bob"]}, "bob"), ({"AccountName": "WEB01\\Administrator"}, "Administrator"), ({"AccountName": "bob"}, "corp/bob"), ({"user.name": "bob"}, "bob (CORP)"),
    ({"AccountName": "NT AUTHORITY\\NETWORK SERVICE"}, "bob"), ({"AccountName": "NT-AUTORITÄT\\Netzwerkdienst"}, "bob"), ({"AccountName": "AUTORITE NT\\Système"}, "bob"),
    ({"UserId": "1000"}, "bob"), ({"account": "123456789012"}, "bob"),
    ({"event": {"original": "sshd: Accepted for alice"}}, "bob")], ids=str)  # the last one is a known limit: a name only in free text is not read
def test_the_same_person_or_nobody(store, monkeypatch, row, user):
    found, _ = accuse(store, monkeypatch, row, user)
    assert found["status"] == "confirmed" and not {"other_user", "user_not_compared"} & set(found["evidence_quotes"][0])


@pytest.mark.parametrize("row,user", [({"AccountName": "bsmith"}, "Bob Smith"), ({"AccountName": "bob"}, "S-1-5-21-1-2-3-1001"), ({"UserId": "8f14e45f-ceea-467f-a0b1-9d3c5d6f7a81"}, "bob")])
def test_names_of_different_kinds_are_not_called_another_user(store, monkeypatch, row, user):
    found, out = accuse(store, monkeypatch, row, user)
    assert found["status"] == "confirmed" and found["evidence_quotes"][0]["user_not_compared"] and "other_user" not in found["evidence_quotes"][0]
    case = store.get_case(out["case"]["id"])
    assert "user could not be compared" in render_markdown(build_report_payload(case, store.list_evidence(case["id"]), [], "analyst"))
    dismissed, out = accuse(store, monkeypatch, row, user, "ruled_out")  # to dismiss a threat, "unknown" is not enough
    assert dismissed["status"] == "inconclusive" and any("could not compare the user" in w for w in out["warnings"])


def test_two_signs_after_benign_are_both_named_and_only_a_real_yes_confirms(store, monkeypatch):
    cid = decided(store, monkeypatch)
    rows = [{"DeviceName": f"PC-{i % 7}", "ProcessCommandLine": f"svchost {i}"} for i in range(900)]
    rows[871] = {"DeviceName": "FIN-9", "ProcessCommandLine": ATTACK}
    store.add_evidence(cid, kind="query", title="Big", source="S", query_text="x", rows=rows, row_count=900)
    store.add_evidence(cid, kind="query", title="Later", source="S", query_text="x", rows=[{"DeviceName": "FIN-2", "ProcessCommandLine": "vssadmin delete shadows /all /quiet"}], row_count=1)
    for more in ({}, {"override_limits": "true"}, {"override_limits": 1}, {"override_limits": "yes"}, {"outcome": "benign_explained"}):
        with pytest.raises(services.ServiceError) as refused:
            services.close_case(store, cid, {"reason": "Done", **more}, "ana")
    assert "mimikatz" in str(refused.value) and "vssadmin" in str(refused.value)
