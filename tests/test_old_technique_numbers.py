"""MITRE gives techniques new numbers. Alerts, reports, people and models keep using the old ones for years."""
from __future__ import annotations

import pytest

from app import attack, default_skills, services, skills
from app.coverage import derive_coverage_rows

MOVED = attack._catalogue()["replaced_by"]
OLD = sorted(MOVED)


def names(chosen):
    return [s["name"] for s in chosen["used"]] + chosen["not_used"]


def test_every_replacement_ends_at_a_number_that_is_valid_today():
    assert len(OLD) > 190 and all(attack.current(o) in attack._catalogue()["techniques"] for o in OLD)
    assert attack.current("t1073") == "T1574.001"  # over two steps: T1073, T1574.002, T1574.001
    assert attack.current(" t1070.001 ") == "T1685.005" and attack.current("T1059.001") == "T1059.001" and attack.current("") == "" and attack.current(None) == ""


def test_an_old_number_finds_the_same_skills_as_its_new_one(store):
    pack, _ = default_skills.install(store)
    for s in store.list_skills():
        assert default_skills.hints(store, {"status": "open", "data": {"technique_ids": s["technique_ids"][:1]}}, pack)
        store.save_skill(s["id"], {k: s[k] for k in skills.CONTENT}, s["hash"], "ana", enabled=True)
    found = 0
    for old in OLD:
        by_old, by_new = (skills.choose(store, {"technique_ids": [t]}, None) for t in (old, attack.current(old)))
        assert names(by_old) == names(by_new) and bool(by_old["missing_techniques"]) == bool(by_new["missing_techniques"]), old
        found += bool(by_old["used"])
    assert found > 30 and names(skills.choose(store, {"technique_ids": ["T1070.001"]}, None))


def test_a_team_skill_with_an_old_number_is_found_and_keeps_what_the_team_wrote(store):
    content, _ = skills.clean({"name": "Logs cleared", "guidance": "Search for cleared event logs.", "technique_ids": ["T1070.001"], "sources": []})
    store.save_skill(None, content, "x", "ana")
    case = services.create_hunt(store, {"title": "Logs", "hypothesis": "Somebody cleared the Windows event logs on a server", "technique_ids": "T1070.001", "disproving_condition": "No log was cleared", "asset_scope": "SRV-1"}, "ana")
    assert case["data"]["technique_ids"] == ["T1685.005"]
    assert names(skills.choose(store, case["data"], None)) == ["Logs cleared"] and store.list_skills()[0]["technique_ids"] == ["T1070.001"]


def test_coverage_counts_both_numbers_as_one_technique(store):
    row = lambda t, status: {"technique": t, "data_source": "Defender", "status": status, "reason": "x", "source": "manual"}  # noqa: E731
    for order in (("T1070.001", "T1685.005"), ("T1685.005", "T1070.001")):
        for states in (("covered", "blind"), ("blind", "covered")):
            got = derive_coverage_rows([], [], existing=[row(t, s) for t, s in zip(order, states)])
            assert [(r["technique"], r["status"]) for r in got] == [("T1685.005", "blind")]  # the worse one counts
    a, b = (store.create_case("hunt", t, {"hypothesis": "x"}, phase="execute")["id"] for t in "AB")
    services.set_case_coverage(store, a, {"rows": [row("T1070.001", "blind")]}, "ana")
    store.update_case(b, data_patch={"coverage_rows": [row("T1070.001", "partial")]})  # as an older version stored it
    rows = services.workspace_coverage(store)["rows"]
    assert [r["technique"] for r in rows] == ["T1685.005"] and len(rows[0]["cases"]) == 2
    with pytest.raises(services.ServiceError, match="T1685.005"):
        services.set_case_coverage(store, a, {"rows": [row("T1070.001", "blind"), row("T1685.005", "covered")]}, "ana")


def test_searching_for_an_old_number_finds_the_case_and_the_finding(csrf_client, demo_app):
    store = demo_app.state.store
    case = services.create_hunt(store, {"title": "Logs", "hypothesis": "Somebody cleared the Windows event logs on a server", "technique_ids": "T1070.001", "disproving_condition": "No log was cleared", "asset_scope": "SRV-1"}, "ana")
    assert [c["id"] for c in csrf_client.get("/api/cases?q=t1070.001").json()["cases"]] == [case["id"]]
    run = store.create_run(case["id"], None)["id"]
    store.replace_case_findings(case["id"], run, [{"id": "F1", "title": "Cleared", "severity": "high", "confidence": "high", "status": "suspected", "summary": "s", "technique_ids": ["T1685.005"], "evidence_ids": []}])
    for query in ("technique=T1070.001", "technique=T1685.005", "q=T1070.001"):
        assert [f["title"] for f in csrf_client.get(f"/api/findings?{query}").json()["findings"]] == ["Cleared"], query
