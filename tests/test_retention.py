"""Workspaces choose how long closed hunt and incident data stays; by default nothing is removed."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.main import create_app
from tests.test_users import fast, signed_in, team  # noqa: F401


def ago(**change):
    return (datetime.now(timezone.utc) - timedelta(**change)).isoformat(timespec="seconds").replace("+00:00", "Z")


def make_case(store, title, *, status, closed_at, kind="hunt"):
    data = {"hypothesis": "An adversary is testing data retention.", "closure": {"by": "ana", "at": closed_at, "reason": "Done"}}
    c = store.create_case(kind, title, data, phase="report", status=status, outcome="inconclusive" if kind == "hunt" else None)
    return c


def old_closed_with_data(store):
    c = make_case(store, "Old closed hunt", status="open", closed_at=ago(days=10))
    cid = c["id"]
    store.add_evidence(cid, kind="query", title="Old evidence", source="test", rows=[{"host": "FIN-WS-014"}])
    det = store.add_detection({"case_id": cid, "type": "scheduled_search", "title": "Old detection"})
    rec = store.add_llm_record(case_id=cid, run_id=None, stage="plan", provider_name="Demo", model="demo", request_text="q", response_text="a")
    store.add_llm_usage(case_id=cid, run_id=None, provider=None, stage="plan", usage={"input_tokens": 10, "output_tokens": 5})
    store.add_approval({"case_id": cid, "kind": "containment"})
    with store.connect() as conn:
        conn.execute("INSERT INTO finding_rechecks(id, finding_id, case_id, ts, verdict, query_count, evidence_ids_json, results_json, note) VALUES (?,?,?,?,?,?,?,?,?)",
                     ("RCK-OLD", "FND-OLD", cid, ago(days=10), "still", 1, "[]", "[]", ""))
        conn.execute("INSERT INTO notify_deliveries(id, channel_id, channel_name, event, case_id, status, attempts, payload_json, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                     ("NTF-OLD", 1, "Chat", "case.closed", cid, "delivered", 1, "{}", ago(days=10)))
    closed = store.update_case(cid, status="closed", data={**c["data"], "closure": {"by": "ana", "at": ago(days=10), "reason": "Done"}})
    assert closed["status"] == "closed"
    return closed, det, rec


def test_only_closed_cases_older_than_the_chosen_days_are_removed(store):
    old, det, rec = old_closed_with_data(store)
    recent = make_case(store, "Recent closed incident", status="closed", closed_at=ago(hours=12), kind="incident")
    open_case = make_case(store, "Open hunt", status="open", closed_at=ago(days=10))
    assert store.purge_closed_cases(0) == []
    removed = store.purge_closed_cases(7, actor="adm")
    assert [x["id"] for x in removed] == [old["id"]]
    assert store.get_case(old["id"]) is None and store.get_case(recent["id"]) and store.get_case(open_case["id"])
    assert store.list_evidence(old["id"]) == [] and store.get_detection(det["id"]) is None and store.get_llm_record(rec["id"]) is None
    with store.connect() as conn:
        for table in ("llm_usage", "approvals", "finding_rechecks", "notify_deliveries", "runs", "evidence", "findings", "late_results"):
            assert conn.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE case_id = ?", (old["id"],)).fetchone()["n"] == 0, table
    entry = next(a for a in store.list_audit(limit=100) if a["action"] == "case.retention_deleted")
    assert entry["object_id"] == old["id"] and entry["actor"] == "adm" and store.verify_audit()["ok"]


def test_startup_applies_the_workspace_retention(store):
    old, _, _ = old_closed_with_data(store)
    recent = make_case(store, "Recent closed hunt", status="closed", closed_at=ago(days=1))
    store.set_setting("case_retention_days", 7)
    create_app(store)
    assert store.get_case(old["id"]) is None and store.get_case(recent["id"])


def test_only_an_admin_chooses_retention_and_bad_values_change_nothing(team, store):  # noqa: F811
    old, _, _ = old_closed_with_data(store)
    ana, adm = signed_in(team, "ana"), signed_in(team, "adm")
    assert adm.get("/api/settings").json()["case_retention_days"] == 0
    assert ana.post("/api/settings", json={"case_retention_days": 7}).status_code == 403
    for wrong in (-1, 3651, "many", None, True):
        assert adm.post("/api/settings", json={"case_retention_days": wrong}).status_code == 400
    assert store.get_case(old["id"]) and store.get_setting("case_retention_days", 0) == 0
    r = adm.post("/api/settings", json={"case_retention_days": 7})
    assert r.status_code == 200 and r.json()["changes"]["purged_cases"] == 1
    assert store.get_case(old["id"]) is None and adm.get("/api/settings").json()["case_retention_days"] == 7
    page = adm.get("/settings").text
    assert 'name="case_retention_days"' in page and 'value="7"' in page
    assert 'name="case_retention_days"' in ana.get("/settings").text and "disabled" in ana.get("/settings").text
