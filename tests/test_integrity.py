"""Changes to stored evidence or to the audit log must be noticed."""
from __future__ import annotations

import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.db import Store
from app.services import case_export_bundle, verify_case_evidence


def sql(store, text, args=()):
    with sqlite3.connect(store.path) as conn:
        conn.execute(text, args)


@pytest.fixture()
def recorded(store):
    case = store.create_case("hunt", "H", {}, phase="execute")
    ev = store.add_evidence(case["id"], kind="query", title="Logons", source="Defender", query_text="q", query_language="kql",
                            params={"time_range": "7d"}, summary="2 rows", rows=[{"a": 1}, {"a": 2}], row_count=2, metadata={"complete": True})
    return case["id"], ev["id"]


def test_untouched_evidence_verifies(store, recorded):
    out = verify_case_evidence(store, recorded[0])
    assert out["ok"] and out["checked"] == 1 and not out["missing"] and not out["older_format"]


@pytest.mark.parametrize("column,value", [
    ("source", "Other"), ("executed_at", "2020-01-01T00:00:00+00:00"), ("summary", "0 rows"), ("row_count", 0), ("title", "x"),
    ("rows_json", "[]"), ("query_text", "z"), ("params_json", "{}"), ("query_language", "cql"), ("kind", "mcp"), ("metadata_json", '{"complete": false}'),
])
def test_every_part_of_the_record_is_covered(store, recorded, column, value):
    sql(store, f"UPDATE evidence SET {column} = ? WHERE id = ?", (value, recorded[1]))
    out = verify_case_evidence(store, recorded[0])
    assert not out["ok"] and out["mismatches"][0]["evidence_id"] == recorded[1]


def test_recomputing_the_hash_does_not_hide_a_change(store, recorded):
    from app.security import hash_value
    fake = hash_value({"rows": [], "query": "q", "params": {"time_range": "7d"}})
    sql(store, "UPDATE evidence SET rows_json = '[]', result_hash = ?, hash_version = 1 WHERE id = ?", (fake, recorded[1]))
    assert not verify_case_evidence(store, recorded[0])["ok"]


def test_deleted_evidence_is_noticed(store, recorded):
    sql(store, "DELETE FROM evidence WHERE id = ?", (recorded[1],))
    out = verify_case_evidence(store, recorded[0])
    assert not out["ok"] and out["missing"] == [recorded[1]]


def fill(store):
    for i in range(5):
        store.audit("ana", f"step.{i}", "case", "HUNT-1", {"i": i})
    return store.verify_audit()


def test_audit_chain_verifies(store):
    out = fill(store)
    assert out["ok"] and out["entries"] == 5 and len(out["head"]) == 64


@pytest.mark.parametrize("change", [
    "UPDATE audit_log SET actor = 'bob' WHERE id = 3", "UPDATE audit_log SET ts = '2020' WHERE id = 3",
    "UPDATE audit_log SET detail_json = '{}' WHERE id = 3", "DELETE FROM audit_log WHERE id = 3", "DELETE FROM audit_log WHERE id = 1",
    "INSERT INTO audit_log(ts, actor, action) VALUES ('2026', 'x', 'y')",
])
def test_changed_audit_log_is_noticed(store, change):
    fill(store)
    sql(store, change)
    out = store.verify_audit()
    assert not out["ok"] and out["first_problem"]


def test_cut_off_end_is_noticed_with_an_exported_head(store):
    head = fill(store)["head"]
    store.audit("ana", "later")
    assert store.verify_audit(head)["ok"]
    sql(store, "DELETE FROM audit_log WHERE id >= 4")
    assert store.verify_audit()["ok"]  # this is the documented limit without an exported hash
    assert not store.verify_audit(head)["ok"]


def test_chain_holds_with_many_writers(store):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: store.audit("ana", f"a{i}"), range(60)))
    out = store.verify_audit()
    assert out["ok"] and out["entries"] == 60


def test_older_database_is_sealed_and_says_so(tmp_path, store, recorded):
    from app.security import hash_value
    old = hash_value({"rows": [{"a": 1}, {"a": 2}], "query": "q", "params": {"time_range": "7d"}})
    sql(store, "UPDATE evidence SET result_hash = ?", (old,))
    sql(store, "DELETE FROM audit_log")
    sql(store, "INSERT INTO audit_log(ts, actor, action) VALUES ('2025', 'x', 'y')")
    for table, column in (("evidence", "hash_version"), ("audit_log", "entry_hash"), ("audit_log", "prev_hash")):
        sql(store, f"ALTER TABLE {table} DROP COLUMN {column}")
    sql(store, "DELETE FROM settings WHERE key = 'audit_chain_started'")
    again = Store(store.path)
    chain = again.verify_audit()
    assert chain["ok"] and chain["entries_before_chain"] == 1
    assert again.list_audit(skip_records=True)[0]["action"] == "audit.chain_started"
    out = verify_case_evidence(again, recorded[0])
    assert out["ok"] and out["older_format"] == [recorded[1]]


def test_api_and_export_give_the_latest_hash(demo_app):
    store = demo_app.state.store
    client = TestClient(demo_app)
    out = client.get("/api/audit/verify").json()
    assert out["ok"] and out["head"]
    assert client.get("/api/audit/verify", params={"head": out["head"]}).json()["ok"]
    assert not client.get("/api/audit/verify", params={"head": "0" * 64}).json()["ok"]
    cid = store.list_cases()[0]["id"]
    assert len(case_export_bundle(store, cid)["integrity"]["audit"]["head"]) == 64


def test_planted_evidence_is_noticed(store, recorded):
    from app.security import hash_value
    head = store.verify_audit()["head"]
    sql(store, "INSERT INTO evidence(id, case_id, kind, title, source, executed_at, rows_json, result_hash, hash_version) VALUES ('EV-X', ?, 'query', 't', 's', '2026', '[]', ?, 1)",
        (recorded[0], hash_value({"rows": [], "query": None, "params": {}})))
    assert store.verify_audit(head)["ok"]
    out = verify_case_evidence(store, recorded[0])
    assert not out["ok"] and out["mismatches"][0]["evidence_id"] == "EV-X"


@pytest.mark.parametrize("change", [
    "UPDATE findings SET severity = 'info', ai_status = 'ruled_out'", "UPDATE findings SET human_disposition = 'false_positive', triaged_by = 'boss'", "DELETE FROM findings",
    "UPDATE cases SET outcome = 'benign_explained'", "UPDATE cases SET status = 'closed'", "UPDATE cases SET data_json = json_set(data_json, '$.report', 'All fine')",
    "UPDATE cases SET data_json = json_set(data_json, '$.assurance.can_conclude_clear', 1)", "UPDATE cases SET data_json = json_set(data_json, '$.findings', json('[]'))",
])
def test_changed_conclusions_are_noticed(store, recorded, change):
    cid = recorded[0]
    rows = store.replace_case_findings(cid, "R1", [{"id": "F1", "title": "T", "status": "confirmed", "severity": "critical"}])
    store.update_case(cid, outcome="probable_malicious", data_patch={"report": "Bad", "assurance": {"can_conclude_clear": False}, "findings": [{"id": "F1"}]})
    store.triage_finding(rows[0]["id"], disposition="true_positive", reason="x", actor="ana")
    assert verify_case_evidence(store, cid)["ok"]
    sql(store, change)
    out = verify_case_evidence(store, cid)
    assert not out["ok"] and out["conclusions_changed"]


def test_chain_is_not_rebuilt_after_it_was_started(store):
    fill(store)
    sql(store, "UPDATE audit_log SET actor = 'bob' WHERE id = 3")
    sql(store, "ALTER TABLE audit_log DROP COLUMN entry_hash")
    assert not Store(store.path).verify_audit()["ok"]


def test_reports_print_the_latest_audit_hash(demo_app):
    store = demo_app.state.store
    cid = next(c["id"] for c in store.list_cases() if c["data"].get("report"))
    text = TestClient(demo_app).get(f"/api/cases/{cid}/report").text
    assert store.verify_audit()["head"] in text


@pytest.mark.parametrize("save", ["note", "triage", "run"])
def test_a_later_save_does_not_approve_a_forgery(store, recorded, save):
    cid = recorded[0]
    fid = store.replace_case_findings(cid, "R1", [{"id": "F1", "title": "T", "status": "confirmed", "severity": "critical"}])[0]["id"]
    sql(store, "UPDATE findings SET severity = 'info', ai_status = 'ruled_out', triaged_by = 'boss'")
    {"note": lambda: store.update_case(cid, data_patch={"notes": "x"}), "triage": lambda: store.triage_finding(fid, disposition="inconclusive", reason="x", actor="ana"),
     "run": lambda: store.replace_case_findings(cid, "R2", [])}[save]()
    store.update_case(cid, data_patch={"notes": "y"})
    out = verify_case_evidence(store, cid)
    assert not out["ok"] and out["conclusions_changed"]
    assert sum(e["action"] == "case.seal_broken" for e in store.list_audit(object_id=cid)) == 1
