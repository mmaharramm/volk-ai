"""One analyst investigates and closes a case alone. Nothing waits for a second person."""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

import pytest

from app import services
from app.closing import closure_notes, last_closure, open_points
from app.methodology import gate_checks
from app.reports import build_report_payload, render_markdown

OLD_WORDS = re.compile(r"peer.?review|reviewer|second person|rework|approver", re.IGNORECASE)


def case(store, *, kind="hunt", outcome="benign_explained", **data):
    base = {"hypothesis": "An attacker runs encoded PowerShell on DC-01.", "report": {"executive_summary": "First report"}, **data}
    c = store.create_case(kind, "Case", base, phase="report", severity="high")
    if kind == "hunt" and outcome:
        # As a person records it, with the limits accepted.
        services.set_outcome(store, c["id"], {"outcome": outcome, "note": "Backup job", "override_limits": True}, "ana")
    return c["id"]


def finding(title, **more):
    return {"id": title, "title": title, "status": "suspected", "severity": "medium", **more}


def test_close_reopen_close(store):
    cid = case(store)
    closed = services.close_case(store, cid, {}, "ana")
    assert closed["status"] == "closed" and closed["data"]["closure"]["reason"] == "Backup job"
    with pytest.raises(services.ServiceError, match="reason"):
        services.reopen_case(store, cid, {"reason": " "}, "ana")
    again = services.reopen_case(store, cid, {"reason": "The owner denies it."}, "ben")
    first = again["data"]["earlier_closures"][0]
    assert again["status"] == "open" and again["data"]["closure"] is None
    assert (first["by"], first["reason"], first["outcome"], first["report"], first["reopened_by"], first["reopen_reason"]) == \
        ("ana", "Backup job", "benign_explained", {"executive_summary": "First report"}, "ben", "The owner denies it.")
    # Whoever reopens a case doubts it, so "benign" does not stand meanwhile.
    assert not again["outcome"] and "The owner denies it." in again["data"]["outcome_withdrawn"]["reason"]
    with pytest.raises(services.ServiceError, match="recorded outcome"):
        services.close_case(store, cid, {"reason": "x"}, "ana")
    for audience in ("analyst", "manager"):
        text = render_markdown(build_report_payload(again, [], [], audience))
        assert "Reopened by ben on" in text and "The owner denies it." in text and "Closed by" not in text
    services.set_outcome(store, cid, {"outcome": "probable_malicious", "note": "n"}, "ana")
    done = services.close_case(store, cid, {"reason": "Handed over."}, "ana")
    assert [n.split(" on ")[0] for n in closure_notes(done)] == ["Reopened by ben", "Closed by ana"]
    assert [h["to"] for h in done["data"]["phase_history"]] == ["closed", "report", "closed"]
    assert store.case_matches_seal(cid) and store.verify_audit()["ok"]
    assert {"case.closed", "case.reopened", "outcome.withdrawn"} <= {a["action"] for a in store.list_audit(object_id=cid)}


def test_a_suspicious_outcome_stays_after_reopening(store):
    cid = case(store, outcome="probable_malicious")
    services.close_case(store, cid, {}, "ana")
    assert services.reopen_case(store, cid, {"reason": "New host"}, "ana")["outcome"] == "probable_malicious"


def test_an_empty_reason_is_not_filled_in(store):
    with pytest.raises(services.ServiceError, match="Give a reason"):
        services.close_case(store, case(store), {"reason": ""}, "ana")
    with pytest.raises(services.ServiceError, match="Give a reason"):
        services.close_case(store, case(store, kind="incident"), {}, "ana")


def test_open_points_inform_in_order_and_do_not_block(store):
    cid = case(store, outcome="inconclusive", findings=[finding("Beacon"), finding("Seen", human_disposition="false_positive"), finding("Gone", status="ruled_out")],
               last_run_outcome="complete", assurance={"can_conclude_clear": False, "reasons": [f"The log source of '{i}' is not confirmed. It was not checked." for i in range(4)] + ["2 of 5 planned queries did not run."]},
               coverage_rows=[{"technique": f"T{i}", "data_source": "D", "status": "partial"} for i in range(9)])
    left = open_points(store.get_case(cid), [])
    texts = [p["text"] for p in left["points"]]
    assert left["points"][0] == {"text": "1 finding has no decision yet: Beacon.", "target": "findings"}
    assert left["points"][2] == {"text": "2 of 5 planned queries did not run.", "target": "evidence"}
    assert {p["target"] for p in left["points"]} <= {"findings", "evidence", "assessment", "coverage"}
    assert any("4 searches are not confirmed" in p for p in texts) and "Coverage of 9 techniques is not confirmed." in texts
    assert len(left["points"]) <= 5
    # One fact, one wording: what the assessment says is not said differently here.
    from app.assurance import statement
    said = [x["text"] for x in statement(store.get_case(cid), [])["main_limitations"]]
    assert all(p in said for p in texts if "decision yet" not in p and "No evidence" not in p and not p.startswith("Coverage of"))
    closed = services.close_case(store, cid, {"reason": "Enough for now."}, "ana")
    assert closed["data"]["closure"]["open_points"] == texts


def test_many_open_points_are_counted(store):
    cid = case(store, outcome="inconclusive", assurance={"can_conclude_clear": False, "reasons": [f"Reason {i}." for i in range(8)]})
    left = open_points(store.get_case(cid), [])
    assert len(left["points"]) == 5 and left["more"] == 4


@pytest.mark.parametrize("decision,status", [("returned_for_rework", "open"), ("approved", "closed"), ("approved_with_changes", "closed"), (None, "open")])
def test_cases_from_older_versions(store, decision, status):
    review = {"reviewer": "rob", "decision": decision, "note": "Looks right", "reviewed_at": "2026-12-01T10:00:00Z", "recorded_by": "rob"} if decision else None
    cid = case(store, outcome="probable_malicious", peer_review=review)
    if status == "closed":
        store.update_case(cid, status="closed")
        assert last_closure(store.get_case(cid)["data"])["reason"] == "Looks right"
        services.reopen_case(store, cid, {"reason": "New facts"}, "ana")
        assert store.get_case(cid)["data"]["earlier_closures"][0]["by"] == "rob"
    done = services.close_case(store, cid, {"reason": "Done"}, "ana")
    assert done["status"] == "closed" and done["data"]["peer_review"] == review  # what took place stays recorded
    assert last_closure(done["data"])["by"] == "ana"


def test_nothing_asks_for_a_second_person(csrf_client, demo_app):
    store = demo_app.state.store
    cid = case(store, outcome="probable_malicious")
    texts = [json.dumps(gate_checks(store.get_case(cid), 1)), json.dumps(csrf_client.get("/api/attention").json()),
             json.dumps(csrf_client.get("/api/notify/events").json())]
    assert csrf_client.post(f"/api/cases/{cid}/close", json={"reason": "Done"}).status_code == 200
    texts += [json.dumps(csrf_client.get(f"/api/cases/{cid}").json())]
    texts += [csrf_client.get(f"/api/cases/{cid}/report?format={f}&audience={a}").text for f in ("md", "json") for a in ("analyst", "lead", "manager", "executive")]
    for text in texts:
        assert not (found := OLD_WORDS.search(text)), text[max(0, found.start() - 80):found.end() + 40]


def test_stop_the_run_and_close(store, monkeypatch):
    cid = case(store, outcome="probable_malicious")
    run = store.create_run(cid, None)["id"]
    with pytest.raises(services.ServiceError, match="still running"):
        services.close_case(store, cid, {"reason": "x"}, "ana")
    assert not store.is_run_cancel_requested(run)

    def worker(also=None):
        while not store.is_run_cancel_requested(run):
            time.sleep(0.02)
        if also:
            store.mutate_case(cid, also)
        with store.connect() as conn:
            conn.execute("UPDATE runs SET status = 'cancelled' WHERE id = ?", (run,))

    threading.Thread(target=worker, daemon=True).start()
    assert services.close_case(store, cid, {"reason": "x", "stop_run": True}, "ana")["status"] == "closed"


def test_a_stopped_run_that_found_something_keeps_the_case_open(store):
    cid = case(store, outcome="probable_malicious")
    run = store.create_run(cid, None)["id"]

    def worker():
        while not store.is_run_cancel_requested(run):
            time.sleep(0.02)
        store.mutate_case(cid, lambda now: {"data": {**now["data"], "findings": [finding("New")]}})
        with store.connect() as conn:
            conn.execute("UPDATE runs SET status = 'cancelled' WHERE id = ?", (run,))

    threading.Thread(target=worker, daemon=True).start()
    with pytest.raises(services.ServiceError, match="changed"):
        services.close_case(store, cid, {"reason": "x", "stop_run": True}, "ana")
    assert store.get_case(cid)["status"] == "open"


def test_only_a_request_of_a_person_can_decide(client, demo_app):
    """No tool, skill or model output reaches these functions: only the web routes use them, and those need the session's token."""
    decide = re.compile(r"\b(?:close_case|reopen_case|set_detection_status|set_outcome)\b")
    users = {p.name for p in Path("app").rglob("*.py") if decide.search(p.read_text())}
    assert users == {"main.py", "services.py"}
    store = demo_app.state.store
    cid = case(store, outcome="probable_malicious")
    for path in (f"/api/cases/{cid}/close", f"/api/cases/{cid}/reopen"):
        assert client.post(path, json={"reason": "x"}, headers={"X-CSRF-Token": ""}).status_code == 403
    assert store.get_case(cid)["status"] == "open"


def test_without_accounts_nobody_is_named(store):
    done = services.close_case(store, case(store), {"reason": "Done"}, "local-analyst")
    assert re.fullmatch(r"Closed on \S+ \S+ UTC\. Reason: Done", closure_notes(done)[0])


def early(store, kind="hunt", phase=None, **data):
    return store.create_case(kind, "Early", {"hypothesis": "x", **data}, phase=phase or ("intake" if kind == "hunt" else "triage"))["id"]


@pytest.mark.parametrize("kind,phase", [("hunt", "intake"), ("hunt", "prepare"), ("hunt", "execute"), ("hunt", "act"), ("incident", "triage"), ("incident", "analyze"), ("incident", "respond")])
def test_close_from_every_phase_in_one_step(store, kind, phase):
    cid = early(store, kind, phase)
    more = {"outcome": "inconclusive"} if kind == "hunt" else {"disposition": "no_action"}
    done = services.close_case(store, cid, {"reason": "Duplicate alert.", **more}, "ana")
    assert (done["status"], done["phase"], done["outcome"] or "") == ("closed", "report", more.get("outcome", ""))
    assert done["data"]["report"]["generated_by"] == "code"
    assert [(h["from"], h["to"], h["by"]) for h in done["data"]["phase_history"]] == [(phase, "closed", "ana")]
    assert "No evidence is stored in this case." in done["data"]["closure"]["open_points"]
    assert services.reopen_case(store, cid, {"reason": "Not a duplicate."}, "ana")["phase"] == phase
    assert store.case_matches_seal(cid)


def test_what_stays_refused_when_closing_early(store):
    refuse = lambda cid, words, **body: pytest.raises(services.ServiceError, match=words)  # noqa: E731
    for body, words in (({"reason": "x"}, "needs a recorded outcome"), ({"reason": "x", "outcome": "nope"}, "must be one of"), ({"reason": "x", "outcome": "escalated"}, "linked incident"),
                        ({"reason": "Backup job", "outcome": "benign_explained"}, "cannot conclude"), ({"outcome": "inconclusive"}, "Give a reason")):
        cid = early(store)
        with refuse(cid, words):
            services.close_case(store, cid, body, "ana")
        after = store.get_case(cid)
        assert after["status"] == "open" and not after["outcome"] and not after["data"].get("report")  # nothing half done
    with refuse("", "Only hunts"):
        services.close_case(store, early(store, "incident"), {"reason": "x", "outcome": "inconclusive"}, "ana")
    cid = early(store, findings=[finding("Beacon", human_disposition="true_positive")])
    with refuse(cid, "confirmed by a person"):
        services.close_case(store, cid, {"reason": "Backup job", "outcome": "benign_explained", "override_limits": True}, "ana")


def test_benign_without_a_run_is_the_decision_of_a_person_and_says_so(store):
    cid = early(store)
    done = services.close_case(store, cid, {"reason": "Backup job", "outcome": "benign_explained", "override_limits": True}, "ana")
    assert "No AI run has checked this case." in done["data"]["outcome_override"]["reasons"]
    text = render_markdown(build_report_payload(done, [], [], "analyst"))
    assert "a person's decision that Volk's checks do not support" in text and "Benign, recorded by ana" in text
    assert {"hunt.outcome.recorded", "case.closed"} <= {a["action"] for a in store.list_audit(object_id=cid)}


def test_refusals_that_have_a_way_on_name_it(csrf_client, demo_app):
    store = demo_app.state.store
    send = lambda cid, **b: csrf_client.post(f"/api/cases/{cid}/close", json={"reason": "Backup job", **b}).json()  # noqa: E731
    cid = early(store)
    assert send(cid, outcome="benign_explained")["code"] == "confirm_limits" and send(cid, outcome="escalated")["code"] == "needs_incident"
    store.create_run(cid, None)
    assert send(cid, outcome="inconclusive")["code"] == "run_active"


def test_no_text_assumes_a_bigger_team_or_office_hours(store):
    from app import methodology, templates_lib
    texts = json.dumps([methodology.OUTCOMES, methodology.phases_for("hunt"), methodology.phases_for("incident")]) + Path(methodology.__file__).read_text() + Path(templates_lib.__file__).read_text()
    assert not re.search(r"on-call|senior analyst|business day|Detection Engineering|security management", texts, re.IGNORECASE)
    made = services.create_hunt(store, {"title": "T", "hypothesis": "An attacker runs encoded PowerShell on DC-01.", "disproving_condition": "None.", "asset_scope": "DC-01"}, "ana")
    assert made["data"]["escalation_contact"] == ""


def test_benign_by_a_person_never_looks_like_a_conclusion_of_volk(csrf_client, demo_app, monkeypatch):
    from app import notify
    store = demo_app.state.store
    cid = early(store)
    done = services.close_case(store, cid, {"reason": "Backup job", "outcome": "benign_explained", "override_limits": True}, "ana")
    listed = next(c for c in csrf_client.get("/api/cases?q=Early").json()["cases"] if c["id"] == cid)
    assert listed["outcome_label"] == "Benign, recorded by a person"
    assert services.dashboard_metrics(store)["benign_by_person"] == 1
    for path in (f"/api/cases/{cid}/export", f"/api/cases/{cid}/report?format=json&audience=analyst", f"/api/cases/{cid}/report?format=md&audience=analyst", "/hunts"):
        text = csrf_client.get(path).text
        assert "recorded by a person" in text and "Benign (explained)" not in text.split('id="filters"')[-1].replace('<option value="benign_explained">Benign (explained)</option>', ""), path
    for audience in ("manager", "executive"):
        assert "Volk's checks do not support this" in csrf_client.get(f"/api/cases/{cid}/report?format=md&audience={audience}").text
    assert "Decided by a person, not supported by Volk's checks" in notify.build_event_payload(store, "case.closed", done)["message"]
