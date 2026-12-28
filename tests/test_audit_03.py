"""Critic audit 03: scope, source identity, escalation scope, coverage and full exports."""
from __future__ import annotations

import pytest

from app import assurance, coverage, services as svc, source_checks as sc
from app.security import hash_value
from tests import test_audit_02 as f


def _hash(data):
    return hash_value(assurance.question_of(data))


# ----------------------------------------------------------------- A: decision scope race
def test_decision_cannot_expand_while_closing(store, monkeypatch):
    cid, _ = f.searched(store, monkeypatch)
    svc.write_report(store, cid, "ana")
    original = svc.open_points
    changed = []

    def edit(*args, **kwargs):
        monkeypatch.setattr(svc, "open_points", original)
        svc.update_case_fields(store, cid, {"asset_scope": "FIN-01 and HR-02", "time_range": "30d"}, "ben")
        changed.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(svc, "open_points", edit)
    with pytest.raises(svc.ServiceError) as exc:
        svc.close_case(store, cid, {**f.BENIGN, "reason": "FIN-01 verified for seven days only"}, "ana")
    assert exc.value.code == "question_changed" and changed
    case = store.get_case(cid)
    assert case["status"] == "open" and case["outcome"] != "benign_explained"


@pytest.mark.parametrize("change,blocked", [
    ({"hypothesis": "An attacker dumps passwords from domain controllers at night."}, True),
    ({"asset_scope": "FIN-01 and HR-02"}, True),
    ({"affected_assets": ["FIN-01", "HR-02"]}, True),
    ({"affected_identities": ["alice"]}, True),
    ({"technique_ids": ["T1059", "T1110"]}, True),
    ({"time_range": "30d"}, True),
    ({"scope_notes": "also servers"}, True),
    ({"description": "A different description of the work."}, True),
    ({"title": "Harmless title edit"}, False),
])
def test_question_change_during_close_blocks_override_but_title_does_not(store, monkeypatch, change, blocked):
    cid, _ = f.searched(store, monkeypatch)
    svc.write_report(store, cid, "ana")
    original = svc.open_points

    def edit(*args, **kwargs):
        monkeypatch.setattr(svc, "open_points", original)
        svc.update_case_fields(store, cid, change, "ben")
        return original(*args, **kwargs)

    monkeypatch.setattr(svc, "open_points", edit)
    body = {**f.BENIGN, "reason": "FIN-01 reviewed for seven days"}
    if blocked:
        with pytest.raises(svc.ServiceError) as exc:
            svc.close_case(store, cid, body, "ana")
        assert exc.value.code == "question_changed"
        case = store.get_case(cid)
        assert case["status"] == "open" and case["outcome"] != "benign_explained"
        # A fresh, deliberate decision on the question as it now stands still works.
        done = svc.close_case(store, cid, {**body, "question_hash": _hash(case["data"])}, "ana")
        assert done["status"] == "closed" and done["outcome"] == "benign_explained"
    else:
        done = svc.close_case(store, cid, body, "ana")
        assert done["status"] == "closed" and done["title"] == "Harmless title edit"


def test_a_stale_page_cannot_decide_on_a_changed_question(store, monkeypatch):
    cid, _ = f.searched(store, monkeypatch)
    old = _hash(store.get_case(cid)["data"])
    svc.update_case_fields(store, cid, {"asset_scope": "FIN-01, HR-02", "time_range": "30d"}, "ben")
    for call in (
        lambda: svc.close_case(store, cid, {**f.BENIGN, "reason": "Done", "question_hash": old}, "ana"),
        lambda: svc.set_outcome(store, cid, {"outcome": "inconclusive", "note": "Done", "question_hash": old}, "ana"),
    ):
        with pytest.raises(svc.ServiceError) as exc:
            call()
        assert exc.value.code == "question_changed"
    assert store.get_case(cid)["status"] == "open" and not store.get_case(cid)["outcome"]
    fresh = _hash(store.get_case(cid)["data"])
    out = svc.set_outcome(store, cid, {"outcome": "inconclusive", "note": "Done", "question_hash": fresh}, "ana")
    assert out["outcome"] == "inconclusive"
    # During an in-flight close the same check runs inside the write transaction.
    svc.update_case_fields(store, cid, {"asset_scope": "FIN-01, HR-02, DC-01"}, "ben")
    with pytest.raises(svc.ServiceError) as exc:
        svc.close_case(store, cid, {"reason": "Done", "question_hash": fresh}, "ana")
    assert exc.value.code == "question_changed"


def test_phase_decision_refuses_a_changed_question(store, monkeypatch):
    cid, _ = f.searched(store, monkeypatch)
    f.finding(store, cid, [store.list_evidence(cid)[0]["id"]], status="ruled_out")
    store.update_case(cid, phase="execute")
    asked = _hash(store.get_case(cid)["data"])
    svc.update_case_fields(store, cid, {"time_range": "30d"}, "ben")
    with pytest.raises(svc.ServiceError) as exc:
        svc.advance_phase(store, cid, {"target_phase": "act", **f.BENIGN, "question_hash": asked}, "ana")
    assert exc.value.code == "question_changed"
    assert store.get_case(cid)["phase"] == "execute" and not store.get_case(cid)["outcome"]
    fresh = _hash(store.get_case(cid)["data"])
    out = svc.advance_phase(store, cid, {"target_phase": "act", **f.BENIGN, "question_hash": fresh}, "ana")
    assert out["phase"] == "act" and out["outcome"] == "benign_explained"


# ----------------------------------------------------------------- B: source identity
def test_recheck_does_not_follow_an_edited_tenant(store, monkeypatch):
    a = store.add_connector({"name": "Finance", "kind": "defender", "enabled": True, "secret": {"tenant_id": "tenant-A"}})
    cid, asked = f.hunt(store), []

    def respond(cfg):
        tenant = cfg["secret"]["tenant_id"]
        asked.append(tenant)
        return f.OK if tenant == "tenant-A" else []

    f.answer(monkeypatch, respond)
    ev = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    fid = f.finding(store, cid, [ev["id"]])
    assert svc.recheck_finding(store, fid, {}, "ana")["verdict"] == "still_reproducible"
    store.update_connector(a, {"secret": {"tenant_id": "tenant-B"}})
    result = svc.recheck_finding(store, fid, {}, "ana")
    assert (asked, result["verdict"]) == (["tenant-A", "tenant-A"], "inconclusive")
    assert result["results"][0]["code"] == "source_changed" and "not called" in result["results"][0]["error"]


def test_recheck_accepts_renamed_source_and_rotated_secret(store, monkeypatch):
    a = store.add_connector({"name": "Finance", "kind": "defender", "enabled": True,
                             "secret": {"tenant_id": "tenant-A", "client_id": "app-1", "client_secret": "old"}})
    cid, asked = f.hunt(store), []
    f.answer(monkeypatch, lambda cfg: asked.append(cfg["secret"]["client_secret"]) or f.OK)
    ev = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    fid = f.finding(store, cid, [ev["id"]])
    store.update_connector(a, {"name": "Finance renamed", "secret": {"tenant_id": "tenant-A", "client_id": "app-1", "client_secret": "new"}})
    result = svc.recheck_finding(store, fid, {}, "ana")
    assert result["verdict"] == "still_reproducible" and asked == ["old", "new"]


def test_recheck_refuses_a_changed_elastic_index(store, monkeypatch):
    a = store.add_connector({"name": "Logs", "kind": "elastic", "enabled": True, "config": {"base_url": "http://127.0.0.1:9", "index": "security-*"}})
    cid, asked = f.hunt(store), []
    f.answer(monkeypatch, lambda cfg: asked.append(cfg["config"]["index"]) or f.OK)
    ev = svc.manual_query(store, cid, {"query": "host:x", "connector_id": a}, "ana")
    fid = f.finding(store, cid, [ev["id"]])
    store.update_connector(a, {"config": {"base_url": "http://127.0.0.1:9", "index": "other-*"}})
    result = svc.recheck_finding(store, fid, {}, "ana")
    assert asked == ["security-*"] and result["verdict"] == "inconclusive" and result["results"][0]["code"] == "source_changed"


def test_recheck_of_legacy_evidence_without_identity_is_inconclusive(store, monkeypatch):
    a = f.source(store, "Legacy")
    cid = f.hunt(store)
    ev = store.add_evidence(cid, kind="query", title="Old search", source="Legacy", query_text=f.Q, rows=f.OK,
                            metadata={"connector_id": a, "connector_kind": "defender"})
    fid = f.finding(store, cid, [ev["id"]])
    asked = []
    f.answer(monkeypatch, lambda cfg: asked.append(cfg["name"]) or f.OK)
    result = svc.recheck_finding(store, fid, {}, "ana")
    assert asked == [] and result["verdict"] == "inconclusive"
    assert result["results"][0]["code"] == "source_identity_missing" and "destination identity" in result["note"]


def test_recheck_keeps_two_destinations_behind_one_connector_id_apart(store, monkeypatch):
    a = store.add_connector({"name": "Finance", "kind": "defender", "enabled": True, "secret": {"tenant_id": "tenant-A"}})
    cid, asked = f.hunt(store), []
    f.answer(monkeypatch, lambda cfg: asked.append(cfg["secret"]["tenant_id"]) or f.OK)
    first = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    store.update_connector(a, {"secret": {"tenant_id": "tenant-B"}})
    second = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    fid = f.finding(store, cid, [first["id"], second["id"]])
    asked.clear()
    result = svc.recheck_finding(store, fid, {}, "ana")
    assert asked == ["tenant-B"] and len(result["results"]) == 2
    assert sorted(r["code"] for r in result["results"]) == ["", "source_changed"]
    assert result["verdict"] in ("still_reproducible", "inconclusive")


# ----------------------------------------------------------------- C: alarm source context
def _two_tenant_evidence(store, monkeypatch, rows):
    a = store.add_connector({"name": "Tenant A", "kind": "defender", "enabled": True, "secret": {"tenant_id": "tenant-A"}})
    b = store.add_connector({"name": "Tenant B", "kind": "defender", "enabled": True, "secret": {"tenant_id": "tenant-B"}})
    cid = f.hunt(store)
    f.answer(monkeypatch, rows)
    return cid, a, b


def test_same_event_text_in_another_tenant_needs_review(store, monkeypatch):
    cid, a, b = _two_tenant_evidence(store, monkeypatch, f.news())
    svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    svc.set_outcome(store, cid, f.BENIGN, "ana")
    second = svc.manual_query(store, cid, {"query": f.Q, "connector_id": b}, "ana")
    with pytest.raises(svc.ServiceError) as err:
        svc.close_case(store, cid, {"reason": "Only tenant A reviewed"}, "ana")
    assert err.value.code == "confirm_limits"
    signs = assurance.alarms(store.list_evidence(cid, include_rows=True))
    left = assurance.not_accepted(store.get_case(cid)["data"], signs)
    assert left and {a["id"] for a in left} == {second["id"]}
    done = svc.close_case(store, cid, {"reason": "Reviewed both tenants", "override_limits": True}, "ana")
    assert done["status"] == "closed"


@pytest.mark.parametrize("different_tenant,asked", [(False, False), (True, True)])
def test_same_source_duplicate_is_still_excused_but_another_tenant_is_not(store, monkeypatch, different_tenant, asked):
    cid, a, b = _two_tenant_evidence(store, monkeypatch, f.news())
    first = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    svc.set_outcome(store, cid, f.BENIGN, "ana")
    svc.manual_query(store, cid, {"query": f.Q, "connector_id": b if different_tenant else a}, "ana")
    signs = assurance.alarms(store.list_evidence(cid, include_rows=True))
    assert bool(assurance.not_accepted(store.get_case(cid)["data"], signs)) is asked
    if not asked:
        assert svc.close_case(store, cid, {"reason": "Done"}, "ana")["status"] == "closed"


def test_a_dismissal_does_not_excuse_the_same_row_from_another_tenant(store, monkeypatch):
    cid, a, b = _two_tenant_evidence(store, monkeypatch, f.news())
    first = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    fid = f.finding(store, cid, [first["id"]])
    svc.triage_finding(store, fid, {"disposition": "benign_true_positive", "reason": "mimikatz and sekurlsa::logonpasswords on FIN-1 was our red team"}, "ana")
    svc.set_outcome(store, cid, f.BENIGN, "ana")
    second = svc.manual_query(store, cid, {"query": f.Q, "connector_id": b}, "ana")
    signs = assurance.alarms(store.list_evidence(cid, include_rows=True))
    left = assurance.unexplained(store.get_case(cid)["data"], signs)
    assert left and {a["id"] for a in left} == {second["id"]}
    with pytest.raises(svc.ServiceError) as err:
        svc.close_case(store, cid, {"reason": "Only tenant A dismissed"}, "ana")
    assert err.value.code == "confirm_limits"


@pytest.mark.parametrize("different_connector,asked", [(False, False), (True, True)])
def test_archived_cases_without_identity_use_the_connector_as_context(store, monkeypatch, different_connector, asked):
    a = store.add_connector({"name": "A", "kind": "defender", "enabled": True})
    b = store.add_connector({"name": "B", "kind": "defender", "enabled": True}) if different_connector else a
    cid = f.hunt(store)
    first = store.add_evidence(cid, kind="query", title="Shell", source="S", query_text=f.Q, rows=f.news(), metadata={"connector_id": a, "connector_kind": "defender"})
    svc.set_outcome(store, cid, f.BENIGN, "ana")
    store.add_evidence(cid, kind="query", title="Shell", source="S", query_text=f.Q, rows=f.news(), metadata={"connector_id": b, "connector_kind": "defender"})
    signs = assurance.alarms(store.list_evidence(cid, include_rows=True))
    assert bool(assurance.not_accepted(store.get_case(cid)["data"], signs)) is asked


def test_copied_evidence_keeps_its_source_identity(store, monkeypatch):
    cid, a, _ = _two_tenant_evidence(store, monkeypatch, f.news())
    ev = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    f.finding(store, cid, [ev["id"]])
    inc = svc.escalate_hunt(store, cid, {"severity": "high", "note": "n"}, "ana")
    copied = next(e for e in store.list_evidence(inc["id"], include_rows=True) if e["metadata"].get("copied_from") == ev["id"])
    assert copied["metadata"]["source_identity"] == ev["metadata"]["source_identity"]
    assert assurance.alarms([copied])[0]["events"] == assurance.alarms([ev])[0]["events"]


# ----------------------------------------------------------------- D: escalation scope
def test_escalation_carries_reviewed_entities(store, monkeypatch):
    f.source(store)
    cid = f.hunt(store)
    f.answer(monkeypatch, f.BAD)
    ev = svc.manual_query(store, cid, {"query": "DeviceProcessEvents"}, "ana")
    f.finding(store, cid, [ev["id"]], status="confirmed", entities=[{"type": "host", "value": "FIN-01"}, {"type": "user", "value": "alice@corp.test"}])
    ctx = svc.escalation.context(store.get_case(cid), store.list_evidence(cid, include_rows=True))
    assert ctx["computers"]["total"] == 2 and ctx["users"]["total"] == 1
    data = svc.escalate_hunt(store, cid, {"severity": "high", "note": "Review both hosts"}, "ana")["data"]
    assert {v.lower() for v in data["affected_assets"]} >= {"fin-01", "fin-02"}
    assert "alice@corp.test" in data.get("affected_identities", [])
    scope = data["escalation_scope"]
    assert scope["confirmed"]["assets"] == ["FIN-01"] and {x.lower() for x in scope["candidates"]["assets"]} == {"fin-02"}
    assert scope["provenance"]["assets"]["FIN-01"][0]["kind"] == "finding" and scope["provenance"]["assets"]["FIN-01"][0]["status"] == "confirmed"
    alarm_name = next(x for x in scope["candidates"]["assets"])
    assert scope["provenance"]["assets"][alarm_name][0]["kind"] == "unexplained_attack"
    assert scope["provenance"]["identities"]["alice@corp.test"][0]["evidence_ids"] == [ev["id"]]


def test_escalation_keeps_all_entities_not_only_the_first_twenty(store, monkeypatch):
    f.source(store)
    cid = f.hunt(store)
    f.answer(monkeypatch, f.BAD)
    ev = svc.manual_query(store, cid, {"query": "DeviceProcessEvents"}, "ana")
    hosts = [{"type": "host", "value": f"PC-{i:02d}"} for i in range(25)] + [{"type": "host", "value": "pc-00"}]
    users = [{"type": "user", "value": f"user{i}@corp.test"} for i in range(22)]
    f.finding(store, cid, [ev["id"]], entities=hosts + users)
    ctx = svc.escalation.context(store.get_case(cid), store.list_evidence(cid, include_rows=True))
    assert ctx["computers"]["total"] == 26 and len(ctx["computers"]["names"]) == 20 and ctx["users"]["total"] == 22
    inc = svc.escalate_hunt(store, cid, {"severity": "high", "note": "n"}, "ana")
    data = inc["data"]
    assert len(data["affected_assets"]) == 26 and len(data["affected_identities"]) == 22
    assert {x.lower() for x in data["affected_assets"]} == {*(f"pc-{i:02d}" for i in range(25)), "fin-02"}
    assert set(data["uncut_lists"]) == {"affected_assets", "affected_identities"}


def test_escalation_scope_keeps_the_200_host_limit_explicit(store, monkeypatch):
    f.source(store)
    cid = f.hunt(store)
    f.answer(monkeypatch, f.OK)
    ev = svc.manual_query(store, cid, {"query": f.Q}, "ana")
    hosts = [{"type": "host", "value": f"WS-{i:03d}"} for i in range(205)]
    f.finding(store, cid, [ev["id"]], entities=hosts)
    inc = svc.escalate_hunt(store, cid, {"severity": "high", "note": "n"}, "ana")
    assert len(inc["data"]["affected_assets"]) == 205
    hosts_checked, unread = sc.scope_of(inc["data"])
    assert len(hosts_checked) == 200 and unread == ["5 more hosts than Volk checks at once"]


def test_dismissed_findings_and_explained_alarms_do_not_enter_scope(store, monkeypatch):
    cid, a, _ = _two_tenant_evidence(store, monkeypatch, f.news())
    ev = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    fid = f.finding(store, cid, [ev["id"]], entities=[{"type": "host", "value": "HR-09"}, {"type": "user", "value": "dismissed@corp.test"}])
    svc.triage_finding(store, fid, {"disposition": "benign_true_positive", "reason": "mimikatz and sekurlsa::logonpasswords on FIN-1 was our red team"}, "ana")
    data = store.get_case(cid)["data"]
    data["findings"] = [
        *data["findings"],
        {"id": "F2", "finding_id": "FND-OLD", "title": "Old", "status": "ruled_out", "severity": "low", "summary": "old", "evidence_ids": [ev["id"]], "entities": [{"type": "host", "value": "OLD-01"}]},
        {"id": "F3", "finding_id": "FND-OPEN", "title": "Open", "status": "suspected", "severity": "high", "summary": "open", "evidence_ids": [ev["id"]], "entities": [{"type": "host", "value": "FIN-01"}]},
    ]
    store.update_case(cid, data=data)
    ctx = svc.escalation.context(store.get_case(cid), store.list_evidence(cid, include_rows=True))
    assert ctx["computers"]["total"] == 1 and ctx["computers"]["names"] == ["FIN-01"]
    assert ctx["users"]["total"] == 0 and ctx["attack_signs_total"] == 0


def test_an_analyst_exclusion_of_a_candidate_is_recorded(store, monkeypatch):
    cid, a, _ = _two_tenant_evidence(store, monkeypatch, f.news())
    ev = svc.manual_query(store, cid, {"query": f.Q, "connector_id": a}, "ana")
    f.finding(store, cid, [ev["id"]], entities=[{"type": "host", "value": "FIN-01"}])
    inc = svc.escalate_hunt(store, cid, {"severity": "high", "note": "n"}, "ana")
    iid = inc["id"]
    candidates = [x for x in inc["data"]["affected_assets"] if x != "FIN-01"]
    assert len(candidates) == 1 and candidates[0].lower() == "fin-1"
    svc.update_case_fields(store, iid, {"affected_assets": ["FIN-01"]}, "ben")
    data = store.get_case(iid)["data"]
    decision = data["escalation_scope"]["decisions"][-1]
    assert decision["field"] == "affected_assets" and decision["removed"] == candidates and decision["by"] == "ben"
    assert any(a["action"] == "case.updated" and a["object_id"] == iid for a in store.list_audit(limit=100))


# ----------------------------------------------------------------- E: coverage purpose
def _coverage_status(evidence, findings=(), hypotheses=(), question=None, checks=None, existing=()):
    from app.source_checks import NAMES
    checks = checks if checks is not None else {evidence[0]["id"]: {"checks": [{"name": n, "label": t, "status": "pass"} for n, t in NAMES.items() if n != "case"], "tests": [{"found": True, "detail": "The known test was found."}]}}
    rows = coverage.derive_coverage_rows(findings, [], existing=list(existing), evidence=evidence, question=question,
                                         hypotheses=list(hypotheses), checks=checks)
    return {r["technique"]: r for r in rows}


def _query_ev(eid="EV-1", source="Defender", hypothesis="H1"):
    return {"id": eid, "kind": "query", "source": source, "query_text": "DeviceProcessEvents", "rows": [{"DeviceName": "FIN-1"}], "row_count": 1,
            "params": {"hypothesis_id": hypothesis}}


def test_one_finding_does_not_validate_a_shared_search(store, monkeypatch):
    cid, ev = f.searched(store, monkeypatch)
    ev["params"] = {"hypothesis_id": "H1"}
    checks = {ev["id"]: {"checks": [{"name": k, "status": "pass"} for k in sc.NAMES], "tests": [{"found": True, "detail": "The known test was found."}]}}
    q = assurance.question_of(store.get_case(cid)["data"])

    def status(findings):
        rows = coverage.derive_coverage_rows(findings, [], evidence=[ev], question=q, checks=checks,
                                             hypotheses=[{"id": "H1", "technique_ids": ["T1059", "T1110"]}])
        return {r["technique"]: r["status"] for r in rows}

    assert status([])["T1110"] == "partial"
    assert status([{"technique_ids": ["T1110"], "evidence_ids": [ev["id"]]}])["T1110"] == "partial"


def test_dedicated_and_sibling_queries_are_still_covered():
    ev = _query_ev()
    one = _coverage_status([ev], hypotheses=[{"id": "H1", "technique_ids": ["T1110"]}])
    assert one["T1110"]["status"] == "covered"
    siblings = _coverage_status([ev], hypotheses=[{"id": "H1", "technique_ids": ["T1059", "T1059.001"]}])
    assert {k: v["status"] for k, v in siblings.items()} == {"T1059": "covered", "T1059.001": "covered"}


def test_a_finding_label_cannot_cover_a_different_technique_on_the_same_query():
    ev = _query_ev()
    rows = _coverage_status([ev], findings=[{"technique_ids": ["T1110"], "evidence_ids": ["EV-1"]}],
                            hypotheses=[{"id": "H1", "technique_ids": ["T1059"]}])
    assert {k: v["status"] for k, v in rows.items()} == {"T1059": "covered", "T1110": "partial"}


def test_two_findings_citing_one_query_with_different_families_stay_partial():
    ev = _query_ev()
    rows = coverage.derive_coverage_rows([{"technique_ids": ["T1059"], "evidence_ids": ["EV-1"]},
                                          {"technique_ids": ["T1110"], "evidence_ids": ["EV-1"]}], [], evidence=[ev])
    assert {r["technique"]: r["status"] for r in rows} == {"T1059": "partial", "T1110": "partial"}


def test_coverage_is_consistent_in_case_workspace_and_report(store):
    from app.reports import build_report_payload
    from app.services import case_coverage, workspace_coverage
    case = store.create_case("hunt", "H", {"hypothesis": "x"}, phase="report")
    ev = store.add_evidence(case["id"], kind="query", title="q", source="Defender", query_text="DeviceProcessEvents",
                            rows=[{"DeviceName": "FIN-1", "ProcessCommandLine": "notepad.exe"}], params={"hypothesis_id": "H1"},
                            metadata={"connector_kind": "defender"})
    case = store.get_case(case["id"])
    data = case["data"]
    data.update(queries=[{"id": "Q1", "title": "q", "query": "DeviceProcessEvents", "evidence_id": ev["id"], "status": "completed"}],
                hypotheses=[{"id": "H1", "technique_ids": ["T1059", "T1110"]}],
                findings=[{"id": "F1", "finding_id": "FND-1", "title": "f", "status": "suspected", "severity": "medium",
                           "evidence_ids": [ev["id"]], "technique_ids": ["T1110"]}],
                source_checks={ev["id"]: {"checks": [{"name": n, "label": t, "status": "pass"} for n, t in sc.NAMES.items() if n != "case"]}})
    store.update_case(case["id"], data=data)
    cc = case_coverage(store, case["id"])["rows"]
    assert {r["technique"]: r["status"] for r in cc} == {"T1059": "partial", "T1110": "partial"}
    ws = workspace_coverage(store)
    for tech in ("T1059", "T1110"):
        row = next(x for x in ws["rows"] if x["technique"] == tech)
        assert next(c["status"] for c in row["cases"] if c["case_id"] == case["id"]) == "partial"
    payload = build_report_payload(store.get_case(case["id"]), [ev], [], "analyst")
    assert payload["coverage_conflicts"] == []


# ----------------------------------------------------------------- F: identity population in coverage scope
def test_coverage_not_current_after_user_scope_expands(store, monkeypatch):
    cid, ev = f.searched(store, monkeypatch)
    ev["params"] = {"hypothesis_id": "H1"}
    checks = {ev["id"]: {"checks": [{"name": k, "status": "pass"} for k in sc.NAMES], "tests": [{"found": True, "detail": "The known test was found."}]}}
    q = {**assurance.question_of(store.get_case(cid)["data"]), "affected_identities": ["alice"]}
    rows = coverage.derive_coverage_rows([], [], evidence=[ev], question=q, checks=checks,
                                         hypotheses=[{"id": "H1", "technique_ids": ["T1059"]}])
    assert rows[0]["status"] == "covered"
    wider = coverage.recheck(rows, checks, {**q, "affected_identities": ["alice", "bob"]})
    assert wider[0]["status"] == "partial" and "identities changed" in wider[0]["reason"]


@pytest.mark.parametrize("field,value", [
    ("scope_notes", "also servers"), ("hypothesis", "A different behaviour"), ("technique_ids", ["T1059", "T1110"]),
])
def test_coverage_marks_changed_purpose_or_notes(field, value):
    ev = {"id": "EV-1", "kind": "query", "source": "Defender", "params": {"hypothesis_id": "H1"}, "query_text": "T", "rows": [{"DeviceName": "FIN-1"}], "row_count": 1}
    from app.source_checks import NAMES
    checks = {"EV-1": {"checks": [{"name": n, "label": t, "status": "pass"} for n, t in NAMES.items() if n != "case"], "tests": [{"found": True, "detail": "The known test was found."}]}}
    q = {"asset_scope": "FIN-1", "time_range": "7d", "hypothesis": "H", "technique_ids": ["T1059"], "scope_notes": "", "affected_identities": []}
    rows = coverage.derive_coverage_rows([], [], evidence=[ev], question=q, checks=checks, hypotheses=[{"id": "H1", "technique_ids": ["T1059"]}])
    assert rows[0]["status"] == "covered"
    assert coverage.recheck(rows, checks, q) == rows  # same question, no change
    after = coverage.recheck(rows, checks, {**q, field: value})
    assert after[0]["status"] == "partial" and "earlier scope" in after[0]["reason"]


def test_old_coverage_without_identity_scope_surfaces_uncertainty_and_manual_override_conflict():
    old = {"technique": "T1059", "data_source": "Defender", "status": "covered", "reason": "old", "evidence_ids": ["EV-1"],
           "source": "analysis", "scope": {"asset_scope": "FIN-01", "time_range": "7d"}}
    q = {"asset_scope": "FIN-01", "time_range": "7d", "affected_identities": ["alice"], "affected_assets": [], "scope_notes": "", "hypothesis": "", "technique_ids": []}
    rows = coverage.recheck([old], {"EV-1": {"checks": [{"name": n, "status": "pass", "label": n} for n in sc.NAMES], "tests": [{"found": True, "detail": "The known test was found."}]}}, q)
    assert rows[0]["status"] == "partial" and "not recorded" in rows[0]["reason"]
    manual = {**old, "source": "manual", "updated_by": "ana"}
    rows = coverage.recheck([manual], {"EV-1": {"checks": [{"name": n, "status": "pass", "label": n} for n in sc.NAMES], "tests": [{"found": True, "detail": "The known test was found."}]}}, q)
    assert rows[0]["status"] == "covered" and "not recorded" in rows[0]["conflict"] and "ana" in rows[0]["conflict"]


# ----------------------------------------------------------------- G: complete recheck archive
def test_export_lists_every_recheck(store, monkeypatch):
    cid, ev = f.searched(store, monkeypatch)
    fid = f.finding(store, cid, [ev["id"]])
    ids = {store.add_finding_recheck(fid, cid, verdict="inconclusive", time_range="7d",
                                     query_count=0, evidence_ids=[], results=[], actor="ana")["id"] for _ in range(201)}
    out = svc.case_export_bundle(store, cid)
    assert len(ids) == 201
    assert len(out["rechecks"]) == 201
    assert ids == {r["id"] for r in out["rechecks"]} == set(out["contents"]["rechecks"])


@pytest.mark.parametrize("count", [1, 199, 200, 201])
def test_export_rechecks_cover_199_200_201_and_keep_the_page_limit(store, monkeypatch, count):
    cid, ev = f.searched(store, monkeypatch)
    fid = f.finding(store, cid, [ev["id"]])
    ids = {store.add_finding_recheck(fid, cid, verdict="inconclusive", time_range="7d", query_count=0,
                                     evidence_ids=[], results=[], actor="ana")["id"] for _ in range(count)}
    out = svc.case_export_bundle(store, cid)
    assert {r["id"] for r in out["rechecks"]} == ids == set(out["contents"]["rechecks"])
    assert len(store.list_finding_rechecks(fid, limit=500)) == min(count, 200)  # UI stays bounded


def test_export_rechecks_include_all_findings_and_timestamp_ties(store, monkeypatch):
    cid, ev = f.searched(store, monkeypatch)
    first = f.finding(store, cid, [ev["id"]])
    second = store.add_case_finding(cid, {"title": "Second", "severity": "low", "confidence": "low", "status": "inconclusive",
                                          "summary": "s", "evidence_ids": [ev["id"]], "entities": [], "evidence_quotes": [], "confidence_rationale": ""})["id"]
    ids = set()
    for i in range(101):
        ids.add(store.add_finding_recheck(first, cid, verdict="inconclusive", time_range="7d", query_count=0,
                                          evidence_ids=[], results=[{"n": i}], actor="ana")["id"])
    for i in range(100):
        ids.add(store.add_finding_recheck(second, cid, verdict="inconclusive", time_range="7d", query_count=0,
                                          evidence_ids=[], results=[{"n": i}], actor="ana")["id"])
    # Force identical timestamps to exercise the ID tie-break.
    with store.connect() as conn:
        conn.execute("UPDATE finding_rechecks SET ts = '2026-12-27T00:00:00Z' WHERE case_id = ?", (cid,))
    out = svc.case_export_bundle(store, cid)
    assert {r["id"] for r in out["rechecks"]} == ids == set(out["contents"]["rechecks"]) and len(out["rechecks"]) == 201
