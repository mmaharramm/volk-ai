"""Application services that sit between HTTP routes and the store/workflow."""
from __future__ import annotations

import copy
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import settings
from .attack import check_techniques, current
from . import agent_activity, escalation
from .errors import ServiceError, case_closed
from .escalation import renumber
from .assurance import QUESTION_FIELDS, alarms, known_bad, not_accepted, unexplained, short_answer, enforce_on_answer, benign_doubts, finding_key, question_of, statement, has_data, unaccepted_doubts, result_metadata, result_note, open_findings
from .connectors import ConnectorError, build_connector, parse_time_range, source_identity
from .coverage import COVERAGE_STATUSES, coverage_counts, derive_coverage_rows, recheck, scope_snapshot
from .db import MAX_NAMES, NOT_HANDED_OVER, Store, evidence_hash, finding_hosts, merge_data, scan_evidence
from .hiding import Hidden, cut, hide
from .methodology import (
    INCIDENT_DISPOSITIONS,
    DETECTION_STATUSES,
    FINDING_STATUSES,
    OUTCOMES,
    SEVERITIES,
    can_advance,
    compute_priority,
    gate_checks,
    hypothesis_standard_errors,
    next_phase,
    phase_ids,
    priority_band,
)
from .notify import dispatch_event
from .policy import check_query, validate_constraint_pattern
from .users import accounts_in_use, get_user
from .closing import by_person, last_closure, open_points, outcome_label
from .security import hash_value, new_id, parse_ts, utcnow
from .ti import TIError, TIProvider, TIPolicyError
from .ti_policy import get_ti_policy_from_store, prepare_indicator
from .workflow import Workflow, WorkflowError


def enrich_case(case: dict[str, Any]) -> dict[str, Any]:
    """Attach display labels to a case dict for templates."""
    from .methodology import AUDIENCES, DETECTION_OUTPUT_TYPES, HUNT_TYPES, phase_info, phase_ids

    data = case.get("data") or {}
    info = phase_info(case["kind"], case.get("phase") or "") or {}
    case["phase_label"] = info.get("label", case.get("phase"))
    case["phase_method"] = info.get("method", "")
    _pids = phase_ids(case["kind"])
    case["phase_index"] = _pids.index(case["phase"]) if case.get("phase") in _pids else 0
    case["phase_total"] = len(_pids)
    case["outcome_label"] = outcome_label(case)
    case["severity_label"] = SEVERITIES.get(case.get("severity") or "", case.get("severity") or "Unassigned")
    case["band"] = priority_band(case.get("priority_score") or 0) if case["kind"] == "hunt" else None
    case["hunt_type_label"] = (HUNT_TYPES.get(data.get("hunt_type") or "", {}) or {}).get("label", "—") if case["kind"] == "hunt" else "Incident Response"
    case["finding_count"] = len(data.get("findings") or [])
    case["confirmed_count"] = sum(1 for f in (data.get("findings") or []) if f.get("status") == "confirmed")
    case["gap_count"] = len(data.get("coverage_gaps") or [])
    case["detection_count"] = len(data.get("detection_ids") or [])
    return case


# ------------------------------------------------------------------ creation
MAX_TECHNIQUES = 15


def _parse_technique_ids(raw: Any) -> list[str]:
    """Accept a string (space/comma separated) or a JSON list of ATT&CK technique IDs."""
    if isinstance(raw, (list, tuple)):
        items = [str(x).strip().upper() for x in raw if str(x).strip()]
    elif isinstance(raw, str):
        items = [x.strip().upper() for x in raw.replace(",", " ").split() if x.strip()]
    else:
        items = []
    out: list[str] = []
    for x in items:
        if x and x not in out:
            out.append(x)
    valid, unknown = check_techniques(out)
    if unknown:
        raise ServiceError(f"Not a current ATT&CK technique ID: {', '.join(unknown[:5])}.")
    if len(valid) > MAX_TECHNIQUES:
        raise ServiceError(f"{len(valid)} techniques are too many for one case, the limit is {MAX_TECHNIQUES}. Nothing was saved. Split the case.")
    return valid


def _time_range(value: Any) -> str:
    """Validate a search window on entry, so a case can never carry one that cannot be searched."""
    text = str(value or "7d").strip() or "7d"
    try:
        parse_time_range(text)
    except ConnectorError as exc:
        raise ServiceError(str(exc)) from exc
    return text


def create_hunt(store: Store, body: dict[str, Any], actor: str) -> dict[str, Any]:
    title = str(body.get("title") or "").strip()
    if not title:
        raise ServiceError("Title is required.")
    technique_ids = _parse_technique_ids(body.get("technique_ids"))
    data: dict[str, Any] = {
        "hunt_type": body.get("hunt_type") if body.get("hunt_type") in ("intelligence_driven", "hypothesis_driven", "baseline", "situational") else "hypothesis_driven",
        "trigger_source": str(body.get("trigger_source") or "Analyst hypothesis").strip(),
        "hypothesis": str(body.get("hypothesis") or "").strip(),
        "disproving_condition": str(body.get("disproving_condition") or "").strip(),
        "technique_ids": technique_ids,
        "asset_scope": str(body.get("asset_scope") or "").strip(),
        "time_range": _time_range(body.get("time_range")),
        "scope_notes": str(body.get("scope_notes") or "").strip(),
        "escalation_contact": str(body.get("escalation_contact") or "").strip(),
        "connector_id": int(body["connector_id"]) if body.get("connector_id") not in (None, "", "0") else None,
        "phase_history": [],
    }
    errors = hypothesis_standard_errors(data)
    if errors:
        raise ServiceError(" ".join(errors))
    score, clean_factors, _ = compute_priority(body.get("priority_factors") or {})
    data["priority_factors"] = clean_factors
    data["priority_score"] = score
    case = store.create_case(
        "hunt", title, data, phase="intake", priority_score=score, owner=str(body.get("owner") or "unassigned").strip() or "unassigned",
        tags=[t for t in ([technique_ids[0]] if technique_ids else [])][:5],
    )
    store.audit(actor, "hunt.created", "case", case["id"], {"title": title, "priority_score": score})
    return case




def _name_list(body: dict[str, Any], field: str) -> list[str]:
    """Every name that was entered. A list that is too long is refused: a missing computer would look like a checked one."""
    raw = body.get(field) or []
    if not isinstance(raw, (str, list)):
        raise ServiceError(f"{field} must be a string or list.")
    entered = [x.strip() for x in (re.split(r"[,;\n]", raw) if isinstance(raw, str) else map(str, raw)) if x.strip()]
    spelled: dict[str, str] = {}
    for x in entered:
        spelled.setdefault(x.lower(), x)
    names = list(spelled.values())
    if len(names) > MAX_NAMES:
        raise ServiceError(f"{len(names)} names are too many for one case, the limit is {MAX_NAMES}. Nothing was saved. Use a pattern such as FIN-WS-*, or split the case.")
    return names


def create_incident(store: Store, body: dict[str, Any], actor: str) -> dict[str, Any]:
    title = str(body.get("title") or "").strip()
    if not title:
        raise ServiceError("Title is required.")
    severity = str(body.get("severity") or "high").lower()
    if severity not in SEVERITIES:
        severity = "high"
    data: dict[str, Any] = {
        "alert_source": str(body.get("alert_source") or "").strip(),
        "description": str(body.get("description") or "").strip(),
        "affected_assets": _name_list(body, "affected_assets"),
        "affected_identities": _name_list(body, "affected_identities"),
        "uncut_lists": ["affected_assets", "affected_identities"],
        "technique_ids": _parse_technique_ids(body.get("technique_ids")),
        "time_range": _time_range(body.get("time_range")),
        "scope_notes": str(body.get("scope_notes") or "").strip(),
        "connector_id": int(body["connector_id"]) if body.get("connector_id") not in (None, "", "0") else None,
        "phase_history": [],
    }
    if not data["alert_source"] and not data["description"]:
        raise ServiceError("Provide the alert source or a short description of the incident.")
    score, clean_factors, _ = compute_priority(body.get("priority_factors") or {})
    data["priority_factors"] = clean_factors
    data["priority_score"] = score
    case = store.create_case("incident", title, data, phase="triage", severity=severity, priority_score=score, owner=str(body.get("owner") or "unassigned").strip() or "unassigned", tags=["incident"])
    store.audit(actor, "incident.opened", "case", case["id"], {"title": title, "severity": severity})
    return case


def tell_something(store: Store, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Record a person's direct report as a hunt in Intake. No prior case or incident is needed."""
    text = str(body.get("text") or "").strip()
    if not text:
        raise ServiceError("Write what you noticed.")
    if len(text) > 4000:
        raise ServiceError("A report can be at most 4,000 characters. Split it into two reports.")
    given = " ".join(str(body.get("title") or "").split())
    if len(given) > 180:
        raise ServiceError("Title is too long (maximum 180 characters).")
    if not given:
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        given = first[:80] + ("…" if len(first) > 80 else "")
    title = given or "Reported observation"
    scope = " ".join(str(body.get("asset_scope") or "").split())
    if len(scope) > 400:
        raise ServiceError("Where or who is affected is too long (maximum 400 characters).")
    score, factors, _ = compute_priority({})
    data: dict[str, Any] = {
        "hunt_type": "hypothesis_driven",
        "trigger_source": "Direct report",
        "hypothesis": "",
        "disproving_condition": "",
        "technique_ids": [],
        "asset_scope": scope,
        "time_range": "7d",
        "scope_notes": "",
        "escalation_contact": "",
        "connector_id": None,
        "phase_history": [],
        "priority_factors": factors,
        "priority_score": score,
        "reported_text": text,
        "reported_by": actor,
        "reported_at": utcnow(),
    }
    case = store.create_case("hunt", title, data, phase="intake", priority_score=score, owner=actor, tags=["report"])
    store.audit(actor, "hunt.reported", "case", case["id"], {"title": title, "reported_chars": len(text)})
    return case


# ------------------------------------------------------------ phase / outcomes
def _check_benign(case: dict[str, Any], outcome: str, body: dict[str, Any], actor: str, signs: list[dict[str, Any]] | tuple = (), seen_ids: Any = ()) -> dict[str, Any] | None:
    """Benign needs a written reason, and a conscious override when Volk cannot support it."""
    if outcome != "benign_explained":
        return None
    note = str(body.get("note") or "").strip()[:2000]
    if len(note) < 3:
        raise ServiceError("Give a reason for the benign outcome: what explains the activity, and what evidence supports it.")
    data = case.get("data") or {}
    reasons, still_open = benign_doubts(data)
    if confirmed := [f for f in still_open if f.get("human_disposition") == "true_positive"]:
        raise ServiceError("This hunt has findings confirmed by a person: " + "; ".join(str(f.get("title")) for f in confirmed) + ". It cannot be benign. Triage them again first if that was wrong.", 409)
    reasons += [a["text"] for a in unexplained(data, signs) if a["text"] not in reasons]
    if still_open:
        reasons.append(f"{len(still_open)} finding(s) are still open: " + "; ".join(str(f.get("title")) for f in still_open) + ".")
    if not reasons:
        return None
    if body.get("override_limits") is not True:
        raise ServiceError("Volk cannot conclude that this hunt is benign. " + " ".join(reasons) + " To record it anyway, confirm that you accept these limits.", 409, "confirm_limits")
    return {"outcome": outcome, "reasons": reasons, "open_findings": [finding_key(f) for f in still_open], "note": note, "by": actor, "at": utcnow(), "seen_evidence": list(seen_ids)}


def _same_evidence(store: Store, case_id: str, seen: list[dict[str, Any]]) -> None:
    """Asked in the transaction that writes a conclusion: it must rest on all the evidence there is."""
    if {e["id"] for e in seen} != set(store.evidence_ids(case_id)):
        raise ServiceError("New evidence was added to this case a moment ago. Look at it, then try again.", 409, "new_evidence")


def _refuse_benign_during_run(store: Store, case_id: str, outcome: str | None) -> None:
    if outcome == "benign_explained" and any(r["status"] == "running" for r in store.list_runs(case_id=case_id)):
        raise ServiceError("An AI run is still running on this case. Wait for its result before you record a benign outcome.", 409)


def _question_changed_message(changed: list[str]) -> str:
    return f"The {' and '.join(changed)} changed since you reviewed this decision. Reload the case and look at the question again before you decide."


def _check_question_hash(body: dict[str, Any], data: dict[str, Any]) -> None:
    """A page may carry the fingerprint of the question it showed. A stale page must not decide on another one."""
    if "question_hash" not in body:
        return
    asked = body.get("question_hash")
    if not isinstance(asked, str) or not asked or asked != hash_value(question_of(data)):
        raise ServiceError("The case changed since you opened it. Reload the case and review the question again.", 409, "question_changed")


def _check_question_unchanged(asked: dict[str, Any], data: dict[str, Any]) -> None:
    changed = [label for key, label in QUESTION_FIELDS.items() if asked.get(key, "") != (data.get(key) or "")]
    if changed:
        raise ServiceError(_question_changed_message(changed), 409, "question_changed")


def advance_phase(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case["status"] == "closed":
        raise ServiceError("Closed cases cannot change phase.")
    current = case["phase"]
    nxt = next_phase(case["kind"], current)
    if not nxt:
        raise ServiceError("Case is already in its final phase. Close it instead.")
    target = body.get("target_phase") or nxt
    if target != nxt:
        raise ServiceError(f"Phases cannot be skipped. The next phase is '{nxt}'.")
    evidence_count = store.count_evidence(case_id)
    data = copy.deepcopy(case.get("data") or {})
    asked_question = question_of(data)
    _check_question_hash(body, data)
    outcome = case.get("outcome")
    # Hunt: Execution -> Action requires an outcome decision.
    if case["kind"] == "hunt" and current == "execute" and target == "act":
        outcome = str(body.get("outcome") or "").strip()
        if outcome not in OUTCOMES:
            raise ServiceError("Select an outcome before moving from Execution to Action: " + ", ".join(OUTCOMES.keys()))
        if outcome == "escalated" and not data.get("escalated_to"):
            raise ServiceError("Before recording 'Escalated', use 'Escalate to Incident Response' to create the linked incident.")
    # Hunt: Action -> Reporting requires outcome present and linked incident for escalated.
    if case["kind"] == "hunt" and current == "act" and target == "report":
        outcome = outcome or data.get("outcome")
        if not outcome:
            raise ServiceError("Record an outcome before moving to Reporting.")
        if outcome == "escalated" and not data.get("escalated_to"):
            raise ServiceError("Escalated hunts need a linked incident. Use 'Escalate to Incident Response' first.")
    ok, msg, _ = can_advance(case, evidence_count)
    if not ok:
        raise ServiceError(msg)
    deciding = case["kind"] == "hunt" and current == "execute"
    if deciding:
        _refuse_benign_during_run(store, case_id, outcome)
    seen = store.list_evidence(case_id, include_rows=True) if deciding else []
    signs = alarms(seen)
    override = _check_benign(case, outcome, body, actor, signs) if deciding else None
    now = utcnow()
    hist = list(data.get("phase_history") or [])
    hist.append({"from": current, "to": target, "at": now, "by": actor, "note": str(body.get("note") or "")[:500]})
    data["phase_history"] = hist
    updates: dict[str, Any] = {"phase": target}
    if outcome:
        updates["outcome"] = outcome
    if body.get("outcome") and case["kind"] == "hunt":
        data["outcome"] = str(body.get("outcome"))
    if current == "execute" and case["kind"] == "hunt":
        data["outcome_override"] = override
        data["outcome_note"] = str(body.get("note") or "").strip()[:2000]
    if body.get("note"):
        data.setdefault("phase_notes", []).append({"phase": target, "note": str(body.get("note"))[:1000], "at": now, "by": actor})
    def change(there: dict[str, Any]) -> dict[str, Any]:
        # The case may have changed since it was read: check again before writing.
        nonlocal override
        if there["phase"] != current or there["status"] == "closed":
            raise ServiceError("Someone else moved this case meanwhile. Reload it and try again.", 409)
        merged = merge_data(case["data"], data, there["data"])
        if deciding:
            _check_question_unchanged(asked_question, merged)
            _same_evidence(store, case_id, seen)
            merged["outcome_withdrawn"], merged["outcome_question"] = None, question_of(merged)
            override = merged["outcome_override"] = _check_benign({**there, "data": merged}, outcome, body, actor, signs, [e["id"] for e in seen])
        return {**updates, "data": merged}

    with store.transaction():
        updated = store.mutate_case(case_id, change)
    store.audit(actor, "case.phase.advanced", "case", case_id, {"from": current, "to": target, "outcome": outcome, "override_reasons": (override or {}).get("reasons") or [], "note": str(body.get("note") or "")[:300]})
    return updated


def set_outcome(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case or case["kind"] != "hunt":
        raise ServiceError("Hunt not found.", 404)
    if case["status"] == "closed":
        raise ServiceError("Closed hunts cannot change outcome.")
    outcome = str(body.get("outcome") or "").strip()
    if outcome not in OUTCOMES:
        raise ServiceError("Outcome must be one of: " + ", ".join(OUTCOMES.keys()))
    asked_question = question_of(case.get("data") or {})
    _check_question_hash(body, case.get("data") or {})
    override = None

    def change(now: dict[str, Any]) -> dict[str, Any]:
        # Decided on the case as it is while writing: a run may have finished since the page was loaded.
        nonlocal override
        if now["status"] == "closed":
            raise ServiceError("Closed hunts cannot change outcome.")
        data = now["data"]
        if outcome == "escalated" and not data.get("escalated_to"):
            raise ServiceError("Before recording 'Escalated', use 'Escalate to Incident Response' to create the linked incident.")
        _check_question_unchanged(asked_question, data)
        _same_evidence(store, case_id, seen)
        override = _check_benign(now, outcome, body, actor, signs, [e["id"] for e in seen])
        data.update(outcome_question=question_of(data), outcome_override=override, outcome_withdrawn=None, outcome=outcome, outcome_note=str(body.get("note") or "").strip()[:2000], outcome_recorded_at=utcnow())
        return {"outcome": outcome, "data": data}

    _refuse_benign_during_run(store, case_id, outcome)
    seen = store.list_evidence(case_id, include_rows=True)
    signs = alarms(seen)
    with store.transaction():
        updated = store.mutate_case(case_id, change)
    store.audit(actor, "hunt.outcome.recorded", "case", case_id, {"outcome": outcome, "override_reasons": (override or {}).get("reasons") or [], "note": str(body.get("note") or "")[:300]})
    return updated


def escalation_context(store: Store, hunt_id: str) -> dict[str, Any]:
    """What an analyst sees before choosing the severity of the incident."""
    hunt = store.get_case(hunt_id)
    if not hunt or hunt["kind"] != "hunt":
        raise ServiceError("Hunt not found.", 404)
    _can_escalate(store, hunt)
    return escalation.context(hunt, store.list_evidence(hunt_id, include_rows=True))


def _can_escalate(store: Store, hunt: dict[str, Any]) -> None:
    if hunt["status"] == "closed":
        raise case_closed()
    linked = (hunt.get("data") or {}).get("escalated_to")
    if linked and store.get_case(linked):
        raise ServiceError(f"This hunt is already escalated to {linked}.", 409, "already_escalated", {"incident_id": linked, "redirect": f"/incidents/{linked}"})


def _chosen_severity(body: dict[str, Any], seen: dict[str, Any], actor: str, now: str) -> dict[str, Any]:
    """The analyst decides, at any level. Volk only asks for a reason when its own suggestion says something else."""
    severity, note = str(body.get("severity") or "").strip().lower(), str(body.get("note") or "").strip()[:2000]
    if severity not in SEVERITIES:
        raise ServiceError("Choose a severity.", 400, "severity_needed")
    if "suggested" in body and (body["suggested"] or None) != seen["suggested"]:
        raise ServiceError("The findings changed, so Volk now suggests another severity. Look at them again.", 409, "suggestion_changed", {"escalation": seen})
    if not note and severity != seen["suggested"]:
        raise ServiceError("Say why you chose this severity.", 400, "note_needed")
    return {"severity": severity, "suggested": seen["suggested"], "why": seen["why"], "note": note, "by": actor, "at": now}


def escalate_hunt(store: Store, hunt_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Create the incident with its own copy of the evidence. Everything is stored together or not at all, so a hunt has one incident."""
    before = store.get_case(hunt_id)
    if not before or before["kind"] != "hunt":
        raise ServiceError("Hunt not found.", 404)
    evidence = store.list_evidence(hunt_id, include_rows=True)
    seen = escalation.context(before, evidence)  # slow for a large hunt, so it is done before anybody has to wait
    with store.transaction():
        now = store.get_case(hunt_id) or before
        if now["data"] != before["data"] or {e["id"] for e in evidence} != set(store.evidence_ids(hunt_id)):
            evidence = store.list_evidence(hunt_id, include_rows=True)
            seen = escalation.context(now, evidence)
        incident, hunt = _escalate(store, now, evidence, seen, body, actor)
    try:
        dispatch_event(store, "case.escalated", case=hunt, extra={"actor": actor, "incident_id": incident["id"]})
    except Exception:  # noqa: BLE001 - notifications must never block escalation
        pass
    return incident


def _escalate(store: Store, hunt: dict[str, Any], evidence: list[dict[str, Any]], seen: dict[str, Any], body: dict[str, Any], actor: str) -> tuple[dict[str, Any], dict[str, Any]]:
    hunt_id = hunt["id"]
    _can_escalate(store, hunt)
    if not evidence:
        raise ServiceError("Collect at least one evidence record before escalating.")
    data = copy.deepcopy(hunt.get("data") or {})
    findings = [f for f in data.get("findings") or [] if isinstance(f, dict)]
    if not findings:
        raise ServiceError("No findings are recorded yet. Run the AI workflow or record findings before escalating.")
    now = utcnow()
    chosen = _chosen_severity(body, seen, actor, now)
    note = chosen["note"]
    scope = escalation.scope_entities(hunt, evidence)
    incident = store.create_case(
        "incident", hunt["title"], {"source_hunt_id": hunt_id, "phase_history": []},
        phase="triage", severity=chosen["severity"], owner=hunt.get("owner") or "unassigned", tags=["escalated", hunt_id],
    )
    iid = incident["id"]
    # New numbers first, so that every reference can be replaced before anything is copied.
    numbers = {ev["id"]: new_id("EV", 8) for ev in evidence}
    # A decision goes along and names the hunt; the hunt keeps its history.
    fresh = ("finding_id", "previous_triage", "later_opinion", "handed_to")
    copied = [{k: v for k, v in renumber(f, numbers).items() if k not in fresh} for f in findings]
    for old, new, row in zip(findings, copied, store.replace_case_findings(iid, None, copied, source="escalated_from_hunt")):
        new["finding_id"] = row["id"]
        if old.get("finding_id"):
            numbers[old["finding_id"]] = row["id"]
        if new.get("human_disposition"):
            new["decided_in"] = hunt_id
        store.hand_over_finding(old, row["id"], hunt_id, iid)
        old["handed_to"] = iid
    for ev in evidence:
        store.add_evidence(
            iid, copy_of=ev["id"], evidence_id=numbers[ev["id"]], kind=ev["kind"], title=ev["title"], source=ev["source"], query_text=ev.get("query_text"),
            query_language=ev.get("query_language"), params=renumber(ev.get("params") or {}, numbers), summary=renumber(ev.get("summary") or "", numbers),
            rows=ev.get("rows") or [], row_count=ev.get("row_count") or 0, executed_at=ev.get("executed_at"),
            metadata={**renumber(ev.get("metadata") or {}, numbers), "copied_from": ev["id"], "source_case": hunt_id, "copied_at": now},
        )
    store.update_case(iid, data={
        **renumber(data, numbers), "findings": renumber(copied, numbers), "source_hunt_id": hunt_id, "severity_set": chosen,
        "escalation_note": note, "escalated_at": now, "escalated_by": actor, "escalated_to": None,
        # These belong to the hunt. The incident needs its own report, decisions and history.
        **dict.fromkeys(("report", "outcome", "outcome_note", "outcome_question", "outcome_override", "outcome_withdrawn", "outcome_recorded_at", "closure", "last_run_outcome", "skills")),
        "detection_ids": [], "earlier_closures": [], "late_results": [], "phase_history": [],
        "alert_source": f"Escalated from hunt {hunt_id}: {data.get('hypothesis') or hunt['title']}",
        "description": note or str(data.get("outcome_note") or "").strip() or f"Threat hunt {hunt_id} produced {len(findings)} finding(s) requiring incident response.",
        "asset_scope": "", "affected_assets": scope["assets"], "affected_identities": scope["identities"], "uncut_lists": ["affected_assets", "affected_identities"],
        "escalation_scope": {
            "source_hunt_id": hunt_id,
            "confirmed": {"assets": scope["confirmed_assets"], "identities": scope["confirmed_identities"]},
            "candidates": {"assets": scope["candidate_assets"], "identities": scope["candidate_identities"]},
            "provenance": {"assets": scope["provenance_assets"], "identities": scope["provenance_identities"]},
            "decisions": [],
        },
    })
    phase = "act" if hunt["phase"] in ("intake", "prepare", "execute") else hunt["phase"]
    data.update(findings=findings, escalated_to=iid, outcome="escalated", escalation_note=note, outcome_note=note or str(data.get("outcome_note") or "").strip()[:2000], outcome_recorded_at=now, escalated_at=now, outcome_question=question_of(data))
    data["phase_history"] = [*(data.get("phase_history") or []), {"from": hunt["phase"], "to": phase, "at": now, "by": actor, "note": f"Escalated to {iid}"}]
    updated = store.update_case(hunt_id, phase=phase, outcome="escalated", data=data, base=hunt["data"])
    store.add_approval({"case_id": hunt_id, "kind": "escalation_to_ir", "requested_by": actor, "decided_by": actor, "status": "recorded", "note": f"Linked incident {iid}", "metadata": {"incident_id": iid}})
    store.audit(actor, "hunt.escalated", "case", hunt_id, {"incident_id": iid, "severity": chosen["severity"], "suggested": chosen["suggested"], "note": note[:300]})
    store.audit(actor, "incident.created_from_hunt", "case", iid, {"source_hunt_id": hunt_id, "evidence_copied": len(evidence)})
    return store.get_case(iid), updated  # type: ignore[return-value]


def _stop_runs(store: Store, case_id: str, actor: str, wait: float = 15.0) -> bool:
    """Ask the active runs of a case to stop and wait a short time. True when none is left."""
    until = time.monotonic() + wait
    asked: set[str] = set()
    while active := [r["id"] for r in store.list_runs(case_id=case_id) if r["status"] == "running"]:
        for run_id in active:
            if run_id not in asked:
                store.request_run_cancel(run_id)
                store.audit(actor, "workflow.run.cancel_requested", "case", case_id, {"run_id": run_id})
                asked.add(run_id)
        if time.monotonic() > until:
            return False
        time.sleep(0.2)
    return True


_SAME = ("findings", "report", "assurance")


def close_case(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """The analyst who investigated closes the case, with a reason and from any phase. A hunt without an outcome gets it here."""
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case["status"] == "closed":
        raise ServiceError("Case is already closed.")
    if "reviewer" in body or "decision" in body:
        # Refused, not ignored: a script must not believe that a review was recorded.
        raise ServiceError("Cases are closed with a reason only. Remove 'reviewer' and 'decision' and send 'reason'.")
    data = case.get("data") or {}
    asked_question = question_of(data)
    _check_question_hash(body, data)
    new_outcome = str(body.get("outcome") or "").strip()
    if new_outcome and case["kind"] != "hunt":
        raise ServiceError("Only hunts have an outcome. Close an incident with a disposition and a reason.")
    if new_outcome and new_outcome not in OUTCOMES:
        raise ServiceError("Outcome must be one of: " + ", ".join(OUTCOMES.keys()))
    reason = str(body["reason"] if body.get("reason") is not None else data.get("outcome_note") or "").strip()[:2000]
    if not reason:
        raise ServiceError("Give a reason for closing the case.")
    disposition = str(body.get("disposition") or "").strip()
    if case["kind"] == "incident":
        if not disposition:
            raise ServiceError("An incident needs a response disposition before closure: " + ", ".join(INCIDENT_DISPOSITIONS) + ".", 400, "disposition_needed")
        if disposition not in INCIDENT_DISPOSITIONS:
            raise ServiceError("Disposition must be one of: " + ", ".join(INCIDENT_DISPOSITIONS) + ".", 400, "disposition_needed")
    elif disposition:
        raise ServiceError("Only incidents have a response disposition. Close a hunt with an outcome and a reason.")
    if case["kind"] == "hunt" and not (new_outcome or case.get("outcome")):
        raise ServiceError("A hunt needs a recorded outcome before closure. Send it as 'outcome'.")
    if (new_outcome or case.get("outcome")) == "escalated" and not data.get("escalated_to"):
        raise ServiceError("Escalated hunts need a linked incident.", 400, "needs_incident")
    if any(r["status"] == "running" for r in store.list_runs(case_id=case_id)):
        if body.get("stop_run") is not True:
            raise ServiceError("An AI run is still running on this case. Wait for it, or stop the run and close.", 409, "run_active")
        if not _stop_runs(store, case_id, actor):
            raise ServiceError("The AI run is still stopping. Try to close the case again in a moment.", 409)
        if any(r["status"] == "running" for r in store.list_runs(case_id=case_id)):
            raise ServiceError("An AI run is still running on this case. Wait for it, or stop the run and close.", 409, "run_active")
    # The run may have added findings that this person has not seen, so the case is compared as it was before.
    # Checked before the report is written, so a refused request changes nothing.
    decision = {**body, "note": reason}
    seen = store.list_evidence(case_id, include_rows=True)
    signs = alarms(seen)
    _check_benign(case, new_outcome, decision, actor, signs)
    accepted = (data.get("outcome_override") or {}).get("reasons") or []
    later = list(dict.fromkeys(a["text"] for a in not_accepted(data, signs))) if case.get("outcome") == "benign_explained" and not new_outcome else []
    if later and body.get("override_limits") is not True:
        raise ServiceError("Volk cannot conclude that this hunt is benign. " + " ".join(later) + " This may be new since the outcome was recorded. To close it anyway, confirm that you accept this.", 409, "confirm_limits")
    if not data.get("report"):
        write_report(store, case_id, actor)
        data = {**data, "report": (store.get_case(case_id) or case)["data"].get("report")}
    left = open_points(store.get_case(case_id) or case, seen)
    now, override = utcnow(), None

    def close(there: dict[str, Any]) -> dict[str, Any]:
        same = all(there[k] == case[k] for k in ("status", "phase", "outcome")) and all(there["data"].get(k) == data.get(k) for k in _SAME)
        if not same:
            raise ServiceError("The findings, report or outcome changed while the case was being closed. Look at it again.", 409)
        _check_question_unchanged(asked_question, there["data"])
        _same_evidence(store, case_id, seen)
        if any(r["status"] == "running" for r in store.list_runs(case_id=case_id)):
            raise ServiceError("An AI run is still running on this case. Wait for it, or stop the run and close.", 409, "run_active")
        new = dict(there["data"])
        if new_outcome:
            nonlocal override
            override = _check_benign(there, new_outcome, decision, actor, signs, [e["id"] for e in seen])
            new.update(outcome_question=question_of(new), outcome_override=override, outcome_withdrawn=None, outcome=new_outcome, outcome_note=reason, outcome_recorded_at=now)
        elif there["outcome"] == "benign_explained" and (doubts := unaccepted_doubts(there["data"])):
            raise ServiceError("The benign outcome is not supported any more. " + " ".join(doubts) + " Record the outcome again.", 409)
        if later:
            new["outcome_override"] = {**(new.get("outcome_override") or {"outcome": "benign_explained", "note": reason, "open_findings": []}), "by": actor, "at": now, "reasons": list(dict.fromkeys([*accepted, *later])), "seen_evidence": [e["id"] for e in seen]}
        new["closure"] = {"by": actor, "at": now, "reason": reason, "phase": there["phase"], "open_points": [p["text"] for p in left["points"]], "more_open_points": left["more"],
                          **({"disposition": disposition, "disposition_label": INCIDENT_DISPOSITIONS[disposition]} if disposition else {})}
        new["phase_history"] = [*(new.get("phase_history") or []), {"from": there["phase"], "to": "closed", "at": now, "by": actor, "note": reason[:500]}]
        return {"status": "closed", "phase": "report", "data": new, **({"outcome": new_outcome} if new_outcome else {})}

    with store.transaction():
        updated = store.mutate_case(case_id, close)
    if new_outcome:
        store.audit(actor, "hunt.outcome.recorded", "case", case_id, {"outcome": new_outcome, "override_reasons": (override or {}).get("reasons") or [], "note": reason[:300]})
    store.audit(actor, "case.closed", "case", case_id, {"from": case["phase"], "reason": reason[:300], "open_points": len(left["points"]) + left["more"], **({"disposition": disposition} if disposition else {})})
    _tell(store, "case.closed", updated, actor)
    return updated


def _tell(store: Store, event: str, case: dict[str, Any], actor: str) -> None:
    try:
        dispatch_event(store, event, case=case, extra={"actor": actor})
    except Exception:  # noqa: BLE001
        pass


def reopen_case(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Open a closed case again. How it was closed stays readable, with the report of that time."""
    if not store.get_case(case_id):
        raise ServiceError("Case not found.", 404)
    reason = str(body.get("reason") or "").strip()[:2000]
    if not reason:
        raise ServiceError("Give a reason for reopening the case.")
    now = utcnow()

    def reopen(there: dict[str, Any]) -> dict[str, Any]:
        if there["status"] != "closed":
            raise ServiceError("Only a closed case can be reopened.")
        data = dict(there["data"])
        back = (data.get("closure") or {}).get("phase")
        back = back if back in phase_ids(there["kind"]) else there["phase"]  # to where the work was
        earlier = {**(last_closure(data) or {}), "outcome": there.get("outcome") or "", "outcome_label": outcome_label(there, ""), "outcome_note": data.get("outcome_note") or "", "report": data.get("report"),
                   "reopened_by": actor, "reopened_at": now, "reopen_reason": reason}
        data["earlier_closures"] = [*(data.get("earlier_closures") or []), earlier]
        data["closure"] = None
        data["phase_history"] = [*(data.get("phase_history") or []), {"from": "closed", "to": back, "at": now, "by": actor, "note": f"Reopened: {reason}"[:500]}]
        # Whoever reopens a case doubts its conclusion. "Benign" must not stand while the question is open again.
        return {"status": "open", "phase": back, "data": data, "withdraw_benign": f"The case was reopened. {reason}"}

    with store.transaction():
        store.mutate_case(case_id, reopen)
        _add_late_results(store, case_id)
        updated = store.get_case(case_id) or {}
    store.audit(actor, "case.reopened", "case", case_id, {"reason": reason[:300]})
    _tell(store, "case.reopened", updated, actor)
    return updated


# -------------------------------------------------------------- manual tools
def _store_results(store: Store, case_id: str, actor: str, results: list[dict[str, Any]], also: Any = None) -> list[dict[str, Any]]:
    """Store what a slow search or lookup returned, together with its entry in the case.

    Each result has ``evidence`` (for ``Store.add_evidence``) and maybe ``field`` and ``entry``. If somebody closed the case
    meanwhile, the results are kept outside the case and the person is told, because losing them silently could hide an attack.
    """
    late = None
    with store.transaction():
        case = store.get_case(case_id)
        if not case:
            raise ServiceError("Case not found.", 404)
        if case["status"] != "closed":
            stored = [_add_result(store, case_id, r) for r in results]
            if also:
                also(stored)
            return stored
        if results:
            late = []
            for r in results:
                ev = r["evidence"]
                rows = ev.get("rows") or []
                probe = {**ev, "id": "", "metadata": {**(ev.get("metadata") or {}), "injection_warnings": scan_evidence(ev["title"], ev.get("summary"), rows, ev.get("metadata"))}}
                payload = {**r, "arrived_by": actor}
                late.append({"id": store.keep_late_result(case_id, payload, actor), "title": ev["title"], "source": ev["source"], "query": str(ev.get("query_text") or "")[:2000], "row_count": ev.get("row_count") or 0,
                             "at": ev["executed_at"], "by": actor, "hash": hash_value(json.loads(json.dumps(payload, default=str))), "warnings": [a["text"] for a in alarms([probe])]})
            store.mutate_case(case_id, lambda now: {"data": {**now["data"], "late_results": [*(now["data"].get("late_results") or []), *late]}})
    if not late:
        raise case_closed()
    names = "; ".join(x["title"] for x in late[:3])
    raise ServiceError(f"This case was closed while the search was running. The result of '{names}' is kept, but it is not part of the case. Reopen the case to add it.", 409, "case_closed_late",
                       {"late_results": [{k: v for k, v in x.items() if k != "hash"} for x in late]})


def _add_result(store: Store, case_id: str, result: dict[str, Any]) -> dict[str, Any]:
    ev = store.add_evidence(case_id, **result["evidence"])
    if field := result.get("field"):
        entry = {**result["entry"], "evidence_id": ev["id"]}
        store.mutate_case(case_id, lambda now: {"data": {**now["data"], field: [*(now["data"].get(field) or []), entry]}})
    return ev


def _add_late_results(store: Store, case_id: str) -> None:
    """Reopening brings in what arrived after closing. A result that somebody changed or removed meanwhile stays listed as lost."""
    expected = ((store.get_case(case_id) or {}).get("data") or {}).get("late_results") or []
    kept = {x["id"]: x["payload"] for x in store.take_late_results(case_id)}
    lost = []
    for x in expected:
        payload = kept.get(x["id"])
        if x.get("lost") or payload is None or hash_value(payload) != x["hash"]:
            lost.append({**x, "lost": True})
            continue
        payload["evidence"]["metadata"] = {**(payload["evidence"].get("metadata") or {}), "arrived_after_closing": True}
        _add_result(store, case_id, payload)
    if expected:
        store.mutate_case(case_id, lambda now: {"data": {**now["data"], "late_results": lost}})


def manual_query(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case["status"] == "closed":
        raise case_closed()
    query = str(body.get("query") or "").strip()
    if not query:
        raise ServiceError("Query is required.")
    cid = body.get("connector_id") or (case.get("data") or {}).get("connector_id")
    connector = store.get_connector(int(cid), include_secret=True) if cid else store.get_connector(None, include_secret=True)
    if not connector or not connector.get("enabled"):
        raise ServiceError("No enabled read-only connector is available.")
    if not connector.get("read_only"):
        raise ServiceError("Connector is not marked read-only; refusing to run.")
    decision = check_query(query, language=connector.get("query_language") or connector.get("kind"), constraints=(case.get("data") or {}).get("constraints") or [])
    if not decision["allowed"]:
        msgs = "; ".join(v["message"] for v in decision["violations"])
        store.audit(actor, "policy.query_blocked", "case", case_id, {"query": query[:300], "violations": decision["violations"], "manual": True})
        raise ServiceError(f"Query blocked by read-only policy: {msgs}", 403)
    limit = min(int(body.get("limit") or 50), settings.max_query_rows, 500)
    limit = max(1, limit)
    time_range = _time_range(body.get("time_range") or (case.get("data") or {}).get("time_range"))
    conn = build_connector(connector)
    q_started = datetime.now(timezone.utc)
    requested_window = {"start": (q_started - parse_time_range(time_range)).strftime("%Y-%m-%dT%H:%M:%SZ"), "end": q_started.strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        res = conn.run_query(query, time_range=time_range, limit=limit)
    except ConnectorError as exc:
        raise ServiceError(f"Read-only query failed: {exc}", 502) from exc
    except Exception as exc:  # noqa: BLE001
        raise ServiceError(f"Read-only query failed: {exc}", 502) from exc
    q_finished = datetime.now(timezone.utc)
    rows = res.rows[:limit]
    summary = f"Manual read-only query returned {len(rows)} row(s) shown ({res.row_count} matched)." + result_note(res, query)
    api_meta = res.metadata if isinstance(res.metadata, dict) else {}
    if api_meta.get("custom"):
        eff = requested_window if api_meta.get("transmitted_window") else {}
    else:
        eff = api_meta.get("window") if isinstance(api_meta.get("window"), dict) and api_meta["window"].get("start") else requested_window
    evidence = dict(
        executed_at=utcnow(), kind="query", title=str(body.get("title") or "Manual read-only query").strip(), source=connector.get("name") or connector["kind"],
        query_text=query, query_language=conn.query_language, params={"time_range": time_range, "limit": limit, "manual": True, "hypothesis_id": body.get("hypothesis_id")},
        summary=summary, rows=rows, row_count=res.row_count, metadata={"connector_id": connector["id"], "connector_kind": connector["kind"], "source_identity": source_identity(connector), "truncated": res.truncated, "api": res.metadata, "manual": True,
            "requested_window": requested_window, "effective_window": eff, "query_started_at": q_started.strftime("%Y-%m-%dT%H:%M:%SZ"), "query_finished_at": q_finished.strftime("%Y-%m-%dT%H:%M:%SZ"), "assessed_at": utcnow(), **result_metadata(res)},
    )
    item = {"id": new_id("MQ", 6), "title": evidence["title"], "hypothesis_id": body.get("hypothesis_id") or "", "language": conn.query_language, "query": query, "rationale": "Manual read-only query entered by analyst.", "status": "completed", "row_count": res.row_count, "manual": True}
    ev = _store_results(store, case_id, actor, [{"evidence": evidence, "field": "queries", "entry": item}])[0]
    store.audit(actor, "query.manual.executed", "case", case_id, {"evidence_id": ev["id"], "connector": connector.get("name"), "row_count": res.row_count})
    return ev


# ------------------------------------------------------ operational constraints
def record_test(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """A person states where and when they ran a harmless test of the hunted behaviour. Volk runs nothing itself."""
    host = str(body.get("host") or "").strip()
    if not re.fullmatch(r"(?=.*[A-Za-z])[\w.\-]{1,200}", host):
        raise ServiceError("Give the name of the host on which the test ran.")
    text = str(body.get("text") or "").strip()[:500]
    if len(text) < 6 or not re.search(r"[A-Za-z]{2}", text):
        raise ServiceError("Give a part of the event that shows the tested behaviour, for example the command line. At least 6 characters.")
    if text.lower() in host.lower() or host.lower().split(".")[0] == text.lower():
        raise ServiceError("The host name does not describe the tested behaviour. Give a part of the command line or another value of the event.")
    if body.get("confirmed") is not True:
        raise ServiceError("Confirm that this event shows the behaviour in the hypothesis. Volk cannot judge that.")
    try:
        at = datetime.fromisoformat(str(body.get("at") or "").strip().replace("Z", "+00:00"))
    except ValueError:
        raise ServiceError("Give the time of the test in UTC, for example 2026-12-01T14:30.") from None
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    if not timedelta(0) < datetime.now(timezone.utc) - at < timedelta(days=365):
        raise ServiceError("The test must have run in the past year.")
    item = {"host": host, "at": at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "text": text, "by": actor, "recorded_at": utcnow()}

    def change(case: dict[str, Any]) -> dict[str, Any]:
        return {"data": {**case["data"], "known_positives": [{**item, "hypothesis": case["data"].get("hypothesis") or ""}, *(case["data"].get("known_positives") or [])][:10]}}
    try:
        store.mutate_case(case_id, change)
    except KeyError:
        raise ServiceError("Case not found.", 404) from None
    store.audit(actor, "case.test_recorded", "case", case_id, item)
    return item


def add_constraint(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Add a per-case allow/deny operational constraint (prompt context; deny regex enforced by policy guard)."""
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    kind = str(body.get("kind") or "").strip().lower()
    if kind not in ("allow", "deny"):
        raise ServiceError("Constraint kind must be 'allow' or 'deny'.")
    text = str(body.get("text") or "").strip()[:500]
    if not text:
        raise ServiceError("Constraint text is required.")
    pattern, error = validate_constraint_pattern(body.get("pattern"))
    if error:
        raise ServiceError(error)
    if pattern and kind != "deny":
        raise ServiceError("Only deny constraints can carry an enforced regex pattern.")
    data = copy.deepcopy(case.get("data") or {})
    items = list(data.get("constraints") or [])
    item = {
        "id": new_id("CON", 6), "kind": kind, "text": text, "pattern": pattern,
        "created_at": utcnow(), "created_by": actor,
    }
    items.append(item)
    data["constraints"] = items
    store.update_case(case_id, data=data, base=case["data"])
    store.audit(actor, "case.constraint.added", "case", case_id, {
        "constraint_id": item["id"], "kind": kind, "text": text[:200], "enforced": bool(pattern),
    })
    return item


def delete_constraint(store: Store, case_id: str, constraint_id: str, actor: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    data = copy.deepcopy(case.get("data") or {})
    items = list(data.get("constraints") or [])
    remaining = [c for c in items if not (isinstance(c, dict) and c.get("id") == constraint_id)]
    if len(remaining) == len(items):
        raise ServiceError("Constraint not found.", 404)
    data["constraints"] = remaining
    store.update_case(case_id, data=data, base=case["data"])
    store.audit(actor, "case.constraint.deleted", "case", case_id, {"constraint_id": constraint_id})
    return {"ok": True, "deleted": constraint_id}


# ---------------------------------------------------- evidence integrity/export
INTEGRITY_COVERAGE: dict[str, list[dict[str, str]]] = {
    "protected": [
        {"family": "evidence records",
         "detail": "Rows, query/parameters and result hash are covered by each evidence record hash and the evidence.recorded entry in the hash-chained audit log."},
        {"family": "case document, status, outcome, findings and triage",
         "detail": "Covered by the case seal (case.sealed) recorded in the hash-chained audit log."},
        {"family": "late results",
         "detail": "Covered by the result.late hash recorded in the hash-chained audit log."},
        {"family": "audit log",
         "detail": "Entries are chained with prev_hash and entry_hash and verified by the audit chain check."},
    ],
    "not_fully_protected": [
        {"family": "finding rechecks",
         "detail": "Each stored recheck result is linked to evidence that is protected, but the recheck record, verdict and note are not sealed."},
        {"family": "detections",
         "detail": "Rule text, validation fields and review status are stored, but not covered by the case seal or a separate chain."},
        {"family": "AI runs and run events",
         "detail": "Run state, outcomes, warnings and event logs are not sealed; the evidence and case records they point to are."},
        {"family": "approvals, AI usage, model recordings, tell threads and the entity index",
         "detail": "Workspace records stored without tamper-evident hashes; treat them as operational records rather than sealed evidence."},
    ],
}


def integrity_coverage() -> dict[str, Any]:
    return copy.deepcopy(INTEGRITY_COVERAGE)


def evidence_manifest(store: Store, case_id: str) -> dict[str, Any]:
    evs = store.list_evidence(case_id, include_rows=False)
    manifest = [
        {
            "evidence_id": e["id"], "result_hash": e.get("result_hash"), "row_count": e.get("row_count"),
            "executed_at": e.get("executed_at"), "kind": e.get("kind"),
        }
        for e in evs
    ]
    return {
        "case_id": case_id, "count": len(manifest), "evidence": manifest,
        "manifest_sha256": hash_value(manifest),
    }


def verify_case_evidence(store: Store, case_id: str) -> dict[str, Any]:
    """Compare evidence, findings and conclusions with the hashes in the audit log."""
    if not store.get_case(case_id):
        raise ServiceError("Case not found.", 404)
    out = _verify_case(store, case_id)
    # Somebody may have saved while this was reading. A real change is still there the second time.
    return out if out["ok"] else _verify_case(store, case_id)


def _verify_case(store: Store, case_id: str) -> dict[str, Any]:
    recorded = store.recorded_evidence(case_id)
    evs = store.list_evidence(case_id, include_rows=True)
    mismatches: list[dict[str, Any]] = []
    for e in evs:
        computed = evidence_hash(e, e.get("hash_version") or 1)
        if computed != e.get("result_hash") or recorded.get(e["id"]) != computed:
            mismatches.append({
                "evidence_id": e["id"], "stored": e.get("result_hash"), "computed": computed,
                "reason": "changed" if e["id"] in recorded else "not in the audit log, so it was not stored by Volk",
            })
    missing = sorted(set(recorded) - {e["id"] for e in evs})
    changed = not store.case_matches_seal(case_id)
    here = {e["id"] for e in evs}
    case = store.get_case(case_id) or {}
    kept = store.late_result_hashes(case_id)
    late = [x["id"] for x in (case.get("data") or {}).get("late_results") or [] if not x.get("lost") and kept.pop(x["id"], None) != x["hash"]]
    late += sorted(kept)  # stored by somebody else than Volk
    broken = sorted(escalation.references([case.get("data") or {}, store.list_case_findings(case_id), [{"params": e.get("params"), "metadata": e.get("metadata")} for e in evs]]) - here)
    audit = store.verify_audit()
    return {
        "case_id": case_id, "ok": not mismatches and not missing and not broken and not late and not changed and audit["ok"], "checked": len(evs),
        "mismatches": mismatches, "missing": missing, "broken_references": broken, "late_results_changed": late, "conclusions_changed": changed, "audit": audit,
        # Their hash covers rows, query and parameters, but not source, time, summary or row count.
        "older_format": [e["id"] for e in evs if e.get("hash_version") != 2],
        "manifest_sha256": evidence_manifest(store, case_id)["manifest_sha256"],
        "coverage": integrity_coverage(),
        "verified_at": utcnow(),
    }


def case_export_bundle(store: Store, case_id: str) -> dict[str, Any]:
    """Self-contained JSON bundle for archival, peer review or downstream ticketing."""
    with store.snapshot():  # what is written meanwhile belongs to the next export, not to half of this one
        bundle, integrity = _export_parts(store, case_id)
    out = hide(bundle, seen := Hidden())
    out["evidence"] = [{**e, "exported_hash": evidence_hash(e)} for e in out["evidence"]]
    out["contents"] = {
        "evidence": [{"id": e["id"], "result_hash": e["result_hash"], "exported_hash": e["exported_hash"]} for e in out["evidence"]],
        "findings": [f["id"] for f in out["findings"]], "runs": [r["id"] for r in out["runs"]], "rechecks": [r["id"] for r in out["rechecks"]], "detections": [d["id"] for d in out["detections"]], "audit_entries": len(out["audit"]),
    }
    out["left_out"] = [
        "The texts sent to and received from AI models.",
        "Audit entries about other cases, people and settings. The chain of the whole audit log can therefore only be checked in Volk itself.",
        *([f"{len(late)} result(s) that arrived after the case was closed and are not part of it."] if (late := bundle["case"]["data"].get("late_results")) else []),
        *(["Values that Volk hides, such as passwords and keys."] if seen.values else []),
    ]
    return {**out, "hash_note": "result_hash belongs to the record stored in Volk, exported_hash to the record in this file. They differ if a value was hidden.", "integrity": integrity, "integrity_coverage": integrity_coverage(), "hidden_values": seen.values}


def _export_parts(store: Store, case_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    bundle = {
        "format": "volk-case-bundle-v1",
        "exported_at": utcnow(),
        "app": settings.app_name,
        "version": settings.version,
        "case": enrich_case(case),
        "evidence": store.list_evidence(case_id, include_rows=True),
        "findings": (findings := store.list_case_findings(case_id)),
        "runs": store.list_runs(case_id=case_id, limit=-1),
        "rechecks": [r for f in findings for r in store.list_all_finding_rechecks(f["id"])],
        "detections": store.list_detections(case_id=case_id),
        "approvals": store.list_approvals(case_id=case_id),
        "audit": store.case_audit(case_id),
        "entities": store.list_case_entities(case_id),
        "usage": store.usage_for_case(case_id),
    }
    return bundle, verify_case_evidence(store, case_id)


CASE_LIST_SORTS = ("default", "updated_desc", "updated_asc", "created_desc", "created_asc", "priority_desc", "priority_asc", "title_asc", "status")


def mark_running(store: Store, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    active = store.cases_with_active_run()
    return [{**c, "running": c["id"] in active} for c in cases]


def list_cases_filtered(store: Store, *, kind: str | None = None, status: str = "", phase: str = "", owner: str = "",
                        q: str = "", sort: str = "default", page: int = 1, page_size: int = 50) -> dict[str, Any]:
    """Search/sort/page cases for the list pages and GET /api/cases."""
    page = max(1, int(page or 1))
    page_size = max(1, min(int(page_size or 50), 200))
    needle = (q or "").strip().lower()
    owner = (owner or "").strip()[:80]
    today = current(needle).lower()  # cases hold the present number of a technique, people search for the old one
    # Every case is looked at, but only the ones on this page are read completely.
    cases = store.case_index(kind=kind, status=status, phase=phase, owner=owner, texts=bool(needle))
    if needle:
        cases = [c for c in cases if any(needle in h or today in h for h in (str(t or "").lower() for t in c["texts"]))]
    sort = sort if sort in CASE_LIST_SORTS else "default"
    if sort == "updated_desc":
        cases.sort(key=lambda c: (c.get("updated_at") or "", c.get("id") or ""), reverse=True)
    elif sort == "updated_asc":
        cases.sort(key=lambda c: (c.get("updated_at") or "", c.get("id") or ""))
    elif sort == "created_desc":
        cases.sort(key=lambda c: (c.get("created_at") or "", c.get("id") or ""), reverse=True)
    elif sort == "created_asc":
        cases.sort(key=lambda c: (c.get("created_at") or "", c.get("id") or ""))
    elif sort == "priority_desc":
        cases.sort(key=lambda c: (-(c.get("priority_score") or 0), c.get("title") or ""))
    elif sort == "priority_asc":
        cases.sort(key=lambda c: ((c.get("priority_score") or 0), c.get("title") or ""))
    elif sort == "title_asc":
        cases.sort(key=lambda c: (c.get("title") or "").lower())
    elif sort == "status":
        cases.sort(key=lambda c: ((c.get("status") or ""), -(c.get("priority_score") or 0), c.get("title") or ""))
    elif kind == "hunt":
        # Default hunt backlog order: open items first, highest priority score first.
        cases.sort(key=lambda c: (c.get("status") == "closed", -(c.get("priority_score") or 0)))
    total = len(cases)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, pages)
    start = (page - 1) * page_size
    return {
        "cases": mark_running(store, [enrich_case(c) for x in cases[start:start + page_size] if (c := store.get_case(x["id"]))]), "total": total, "page": page,
        "page_size": page_size, "pages": pages,
        "filters": {"status": status, "phase": phase, "owner": owner, "q": q, "sort": sort, "page": page, "page_size": page_size},
        "generated_at": utcnow(),
    }


def update_case_fields(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Correct case metadata/context after creation. Never changes phase, status, findings or evidence."""
    from .methodology import HUNT_TYPES

    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case.get("status") == "closed":
        raise case_closed()
    data = copy.deepcopy(case.get("data") or {})
    changes: dict[str, dict[str, Any]] = {}
    updates: dict[str, Any] = {}

    def _short(value: Any) -> Any:
        if isinstance(value, str):
            return value[:300]
        text = json.dumps(value, default=str) if isinstance(value, (list, dict)) else value
        return str(text)[:300]

    def record(field: str, old: Any, new: Any) -> None:
        if old != new:
            changes[field] = {"old": _short(old), "new": _short(new)}

    if "title" in body:
        title = str(body.get("title") or "").strip()
        if not title:
            raise ServiceError("Title cannot be empty.")
        if len(title) > 200:
            raise ServiceError("Title is too long (maximum 200 characters).")
        record("title", case.get("title"), title)
        updates["title"] = title
    if "owner" in body:
        owner = str(body.get("owner") or "").strip()[:80] or "unassigned"
        record("owner", case.get("owner"), owner)
        updates["owner"] = owner
    if "severity" in body:
        sev = str(body.get("severity") or "").strip().lower()
        if sev not in SEVERITIES:
            raise ServiceError("Severity must be one of: " + ", ".join(SEVERITIES.keys()))
        record("severity", case.get("severity"), sev)
        updates["severity"] = sev
    if "tags" in body:
        raw_tags = body.get("tags")
        if not isinstance(raw_tags, list):
            raise ServiceError("tags must be a list of strings.")
        tags = [str(t).strip()[:40] for t in raw_tags if str(t).strip()][:20]
        record("tags", case.get("tags") or [], tags)
        updates["tags"] = tags

    text_fields = (
        "hypothesis", "disproving_condition", "asset_scope", "time_range", "trigger_source",
        "alert_source", "description", "summary", "scope_notes", "notes", "case_notes", "escalation_contact",
    )
    for field in text_fields:
        if field in body:
            val = str(body.get(field) or "").strip()[:4000]
            if field == "time_range":
                val = _time_range(val)
            record(f"data.{field}", data.get(field), val)
            data[field] = val
    if "hunt_type" in body:
        ht = str(body.get("hunt_type") or "").strip()
        if ht not in HUNT_TYPES:
            raise ServiceError("Unknown hunt_type.")
        record("data.hunt_type", data.get("hunt_type"), ht)
        data["hunt_type"] = ht
    if "technique_ids" in body:
        raw = body.get("technique_ids")
        if isinstance(raw, str):
            vals = [x.strip().upper() for x in raw.replace(",", " ").split() if x.strip()]
        elif isinstance(raw, list):
            vals = [str(x).strip().upper() for x in raw if str(x).strip()]
        else:
            raise ServiceError("technique_ids must be a string or list.")
        vals = _parse_technique_ids(vals)
        record("data.technique_ids", data.get("technique_ids") or [], vals)
        data["technique_ids"] = vals
    for list_field in ("affected_assets", "affected_identities"):
        if list_field in body:
            vals = _name_list(body, list_field)
            if case["kind"] == "incident" and isinstance(data.get("escalation_scope"), dict):
                old_vals = {str(x).strip().lower(): str(x).strip() for x in data.get(list_field) or [] if str(x).strip()}
                new_keys = {str(x).strip().lower() for x in vals if str(x).strip()}
                removed = [old_vals[k] for k in sorted(old_vals) if k not in new_keys]
                added = [x for x in vals if str(x).strip().lower() not in old_vals]
                if removed or added:
                    decisions = [*(data["escalation_scope"].get("decisions") or []), {"field": list_field, "removed": removed, "added": added, "by": actor, "at": utcnow()}]
                    data["escalation_scope"] = {**data["escalation_scope"], "decisions": decisions[-50:]}
            whole = sorted({*(data.get("uncut_lists") or []), list_field})
            if len(data.get(list_field) or []) == 30 and list_field not in (data.get("uncut_lists") or []):
                record(f"data.{list_field}_confirmed_complete", False, True)
            data["uncut_lists"] = whole
            record(f"data.{list_field}", data.get(list_field) or [], vals)
            data[list_field] = vals
    if "priority_factors" in body:
        if not isinstance(body.get("priority_factors"), dict):
            raise ServiceError("priority_factors must be an object.")
        score, clean, errors = compute_priority(body["priority_factors"])
        if errors:
            raise ServiceError("; ".join(errors))
        record("data.priority_factors", data.get("priority_factors") or {}, clean)
        data["priority_factors"] = clean
        record("priority_score", case.get("priority_score"), score)
        data["priority_score"] = score
        updates["priority_score"] = score

    if case["kind"] == "hunt":
        errors = hypothesis_standard_errors(data)
        if errors:
            raise ServiceError(" ".join(errors))
    else:
        if not (str(data.get("alert_source") or "").strip() or str(data.get("description") or "").strip()):
            raise ServiceError("An incident needs an alert source or description.")

    if not changes:
        return {"case": enrich_case(store.get_case(case_id)), "changed": []}  # type: ignore[arg-type]
    updated = store.update_case(case_id, data=data, base=case["data"], **updates)
    store.audit(actor, "case.updated", "case", case_id, {"changes": changes})
    return {"case": enrich_case(updated), "changed": sorted(changes.keys())}


def case_graph(store: Store, case_id: str) -> dict[str, Any]:
    """Build the exploration graph: start, goals, queries, facts, findings and detections.

    The older node/edge ids and relation names stay intact for callers. Each node
    also carries a short summary and small metadata for the graph cards.
    """
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    data = case.get("data") or {}
    evs = store.list_evidence(case_id, include_rows=False)
    dets = store.list_detections(case_id=case_id)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    node_ids: set[str] = set()
    edge_keys: set[tuple[str, str, str]] = set()

    def brief(value: Any, limit: int = 280) -> str:
        text = " ".join(str(value or "").split())
        return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"

    def add_node(nid: str, ntype: str, label: str, status: str, summary: str = "",
                 meta: dict[str, Any] | None = None) -> None:
        if nid in node_ids:
            return
        node_ids.add(nid)
        nodes.append({"id": nid, "type": ntype, "label": brief(label, 240), "status": status,
                      "summary": brief(summary), "meta": {k: v for k, v in (meta or {}).items() if v not in (None, "", [], {})}})

    def add_edge(src: str, dst: str, relation: str) -> None:
        if src not in node_ids or dst not in node_ids:
            return
        key = (src, dst, relation)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append({"from": src, "to": dst, "relation": relation})

    root = f"case:{case_id}"
    phase = str(case.get("phase") or "")
    kind_label = "Hunt" if case.get("kind") == "hunt" else "Incident"
    add_node(root, "case", case.get("title") or case_id, case.get("status") or "open",
             f"{kind_label} · {phase or 'intake'} · {case.get('status') or 'open'}",
             {"phase": phase, "status": case.get("status") or "open"})

    if str(data.get("reported_text") or "").strip():
        add_node("hint:report", "hint", "Reported observation", "reported",
                 str(data.get("reported_text") or ""), {"by": data.get("reported_by"), "at": data.get("reported_at")})
        add_edge(root, "hint:report", "has_hint")

    hyp_ids: set[str] = set()
    for i, h in enumerate(data.get("hypotheses") or []):
        if not isinstance(h, dict):
            continue
        hid = str(h.get("id") or f"H{i + 1}")
        hyp_ids.add(hid)
        add_node(f"hyp:{hid}", "hypothesis", str(h.get("statement") or hid), str(h.get("status") or "testing"),
                 str(h.get("disproof") or h.get("disproving_condition") or ""),
                 {"techniques": h.get("technique_ids") or [], "sources": h.get("data_sources") or []})
        add_edge(root, f"hyp:{hid}", "has_hypothesis")
    # A hunt/question carries a hypothesis before its first plan exists.
    if not hyp_ids and (str(data.get("hypothesis") or "").strip() or str(case.get("title") or "").strip()):
        statement = str(data.get("hypothesis") or case.get("title") or "").strip()
        if statement:
            add_node("hyp:root", "hypothesis", statement, "testing",
                     str(data.get("disproving_condition") or ""),
                     {"techniques": data.get("technique_ids") or [], "scope": data.get("asset_scope")})
            add_edge(root, "hyp:root", "has_hypothesis")

    ev_ids: set[str] = set()
    for e in evs:
        ev_ids.add(e["id"])
        meta = e.get("metadata") or {}
        summary = " · ".join(part for part in [str(e.get("kind") or "evidence"), str(e.get("source") or ""),
                                               f"{e.get('row_count', 0)} row{'' if e.get('row_count') == 1 else 's'}"] if part)
        add_node(f"ev:{e['id']}", "evidence", f"{e['id']} · {e.get('title') or e.get('kind') or 'evidence'}",
                 str(e.get("kind") or "evidence"), summary,
                 {"kind": e.get("kind"), "source": e.get("source"), "rows": e.get("row_count"),
                  "at": e.get("executed_at"), "truncated": meta.get("truncated")})

    linked_evidence: set[str] = set()
    for i, q in enumerate(data.get("queries") or []):
        if not isinstance(q, dict):
            continue
        qid = str(q.get("id") or f"Q{i + 1}")
        q_status = str(q.get("status") or "planned")
        q_summary = q.get("rationale") or q.get("query") or ""
        add_node(f"q:{qid}", "query", str(q.get("title") or qid), q_status, str(q_summary),
                 {"language": q.get("language"), "rows": q.get("row_count"), "manual": q.get("manual")})
        hyp = str(q.get("hypothesis_id") or "")
        if hyp and hyp in hyp_ids:
            add_edge(f"hyp:{hyp}", f"q:{qid}", "plans")
        else:
            add_edge(root, f"q:{qid}", "has_query")
        eid = q.get("evidence_id")
        if eid and eid in ev_ids:
            add_edge(f"q:{qid}", f"ev:{eid}", "produced")
            linked_evidence.add(str(eid))
    for e in evs:
        if e["id"] not in linked_evidence:
            add_edge(root, f"ev:{e['id']}", "collected")

    findings_list = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    finding_node_by_local: dict[str, str] = {}
    finding_node_by_stable: dict[str, str] = {}
    for i, f in enumerate(findings_list):
        fid = str(f.get("finding_id") or f.get("id") or f"F{i + 1}")
        node_id = f"f:{fid}"
        label = f"{f.get('id') or ''} · {f.get('title') or 'Finding'}".strip(" ·")
        add_node(node_id, "finding", label, str(f.get("status") or "inconclusive"),
                 str(f.get("summary") or ""),
                 {"severity": f.get("severity"), "confidence": f.get("confidence"),
                  "disposition": f.get("human_disposition")})
        add_edge(root, node_id, "has_finding")
        finding_node_by_local[str(f.get("id") or "")] = node_id
        finding_node_by_stable[fid] = node_id
        for eid in f.get("evidence_ids") or []:
            if eid in ev_ids:
                add_edge(f"ev:{eid}", node_id, "supports")
        for eid in f.get("counter_evidence_ids") or []:
            if eid in ev_ids:
                add_edge(f"ev:{eid}", node_id, "contradicts")

    for d in dets:
        det_node = f"det:{d['id']}"
        validation = d.get("validation") or {}
        sources = validation.get("source_finding_ids") or []
        resolved = [finding_node_by_stable.get(str(sid)) or finding_node_by_local.get(str(sid)) for sid in sources]
        source_note = "" if sources else "No source finding recorded"
        if sources and not validation.get("sources_explicit"):
            source_note = "Legacy links may be inferred"
        if None in resolved or validation.get("unresolved_sources"):
            source_note = "Unresolved source finding"
        add_node(det_node, "detection", f"{d.get('title') or d['id']} · {d.get('type') or 'detection'}",
                 str(d.get("status") or "draft"), str(d.get("summary") or d.get("rule_text") or ""),
                 {"type": d.get("type"), "platform": d.get("target_platform"), "source_note": source_note})
        add_edge(root, det_node, "proposes")
        for node in resolved:
            if node:
                add_edge(node, det_node, "leads_to_detection")

    return {"case_id": case_id, "generated_at": utcnow(), "nodes": nodes, "edges": edges}


def add_case_intel(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case["status"] == "closed":
        raise case_closed()
    indicator = str(body.get("indicator") or "").strip()
    if not indicator:
        raise ServiceError("Indicator is required.")
    owned, _auto = get_ti_policy_from_store(store)
    try:
        safe_indicator, kind = prepare_indicator(indicator, body.get("indicator_type"), owned_domains=owned, mode="manual")
    except TIPolicyError as exc:
        raise ServiceError(str(exc), 400) from exc
    provider = None
    if body.get("provider_id"):
        provider = store.get_ti_provider(int(body["provider_id"]), include_secret=True)
    if not provider:
        enabled = [p for p in store.list_ti_providers(include_secret=True) if p.get("enabled")]
        provider = enabled[0] if enabled else None
    if not provider:
        raise ServiceError("No threat-intelligence provider configured. Add a provider.")
    if not provider.get("enabled"):
        raise ServiceError("Selected threat-intelligence provider is disabled.")
    try:
        result = TIProvider(provider, mode="manual", owned_domains=owned).lookup(safe_indicator, kind)
    except TIPolicyError as exc:
        raise ServiceError(str(exc), 400) from exc
    except TIError as exc:
        raise ServiceError(str(exc), 502) from exc
    provider_name = provider.get("name") or provider["kind"]
    store.set_intel_cache(provider_name, safe_indicator, result)
    result["provider"] = provider_name
    evidence = dict(
        executed_at=utcnow(), kind="intel", title=f"TI · {safe_indicator} · {provider_name}", source=provider_name,
        summary=(result.get("summary") or "")[:1500], rows=[result], row_count=1,
        metadata={"indicator": safe_indicator, "indicator_type": result.get("indicator_type"), "verdict": result.get("verdict"), "score": result.get("score"), "manual": True},
    )
    rec = {
        "indicator": result.get("indicator", safe_indicator), "indicator_type": result.get("indicator_type"), "provider": provider_name,
        "verdict": result.get("verdict"), "score": result.get("score"), "tags": result.get("tags") or [],
        "summary": result.get("summary") or "", "references": result.get("references") or [],
        "details": result.get("details") or {}, "detection_summary": result.get("detection_summary") or {},
        "reputation": result.get("reputation"), "verdict_source": result.get("verdict_source"),
        "score_kind": result.get("score_kind"), "gti_verdict": result.get("gti_verdict"),
        "gti_score": result.get("gti_score"), "gti_severity": result.get("gti_severity"),
        "provider_verdict": result.get("provider_verdict"), "severity": result.get("severity"),
        "top_detections": result.get("top_detections") or [],
    }
    ev = _store_results(store, case_id, actor, [{"evidence": evidence, "field": "intel", "entry": rec}])[0]
    rec["evidence_id"] = ev["id"]
    store.audit(actor, "intel.lookup", "case", case_id, {"indicator": safe_indicator, "provider": provider_name, "verdict": result.get("verdict"), "evidence_id": ev["id"]})
    return {"result": result, "evidence": ev, "record": rec}


TRIAGE_DISPOSITIONS = ("true_positive", "benign_true_positive", "false_positive", "inconclusive", "duplicate")


def _open_case(store: Store, case_id: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case["status"] == "closed":
        raise case_closed()
    return case


def _quote_row(ev: dict[str, Any], index: Any) -> dict[str, Any]:
    """The longest text of one stored row, taken by code so that it is really in the evidence."""
    rows = ev.get("rows") or []
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(rows):
        raise ServiceError(f"Row {index} does not exist in {ev['id']}. Rows are counted from 0.")
    row = rows[index] if isinstance(rows[index], dict) else {"value": rows[index]}
    texts = {k: v if isinstance(v, str) else json.dumps(v, default=str, ensure_ascii=False) for k, v in row.items() if v not in (None, "", [], {})}
    field = max(texts, key=lambda k: len(texts[k]), default="")
    return {"evidence_id": ev["id"], "row_index": index, "field": field, "quote": texts.get(field, "")[:500]}


def record_finding(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """A finding that a person saw in the evidence. No AI run can change or remove it."""
    _open_case(store, case_id)
    title, text = " ".join(str(body.get("title") or "").split())[:300], str(body.get("description") or "").strip()[:4000]
    severity = str(body.get("severity") or "").strip().lower()
    if not title:
        raise ServiceError("Give the finding a title.")
    if severity not in SEVERITIES:
        raise ServiceError("Severity must be one of: " + ", ".join(SEVERITIES))
    if not text:
        raise ServiceError("Add a description: what did you see, and why does it matter?")
    cited, quotes = [], []
    for item in body["evidence"] if isinstance(body.get("evidence"), list) else []:
        ev = store.get_evidence(str(item.get("evidence_id") or "")) if isinstance(item, dict) else None
        if not ev or ev["case_id"] != case_id:
            raise ServiceError("Only evidence of this case can be cited.")
        cited.append(ev["id"])
        if item.get("row_index") is not None:
            quotes.append(_quote_row(ev, item["row_index"]))
    if not cited:
        raise ServiceError("Name at least one evidence record that shows it.")
    if len(quotes) > 40 or len(set(cited)) > 50:
        raise ServiceError("One finding can name 50 evidence records and 40 rows. Nothing was saved.")
    named = body.get("hosts") or []
    if not isinstance(named, list) or not all(isinstance(x, str) for x in named):
        raise ServiceError("Hosts must be a list of computer names.")
    if len(named) > MAX_NAMES:
        raise ServiceError(f"{len(named)} hosts are too many for one finding, the limit is {MAX_NAMES}. Nothing was saved.")
    hosts = [h for x in named if (h := x.strip()[:200])]
    finding = {"title": title, "severity": severity, "confidence": "medium", "status": "suspected", "summary": text, "evidence_ids": list(dict.fromkeys(cited)),
               "evidence_quotes": quotes, "entities": [{"type": "host", "value": h} for h in hosts], "confidence_rationale": f"Recorded by {actor}.", "source": "analyst"}

    def change(now: dict[str, Any]) -> dict[str, Any]:
        entry = {**finding, "id": row["local_id"], "finding_id": row["id"], "recorded_by": actor, "recorded_at": row["created_at"]}
        return {"data": {**now["data"], "findings": [*(now["data"].get("findings") or []), entry]}}
    with store.transaction():
        row = store.add_case_finding(case_id, finding)
        store.mutate_case(case_id, change)
    store.audit(actor, "finding.recorded", "case", case_id, {"finding_id": row["id"], "title": title, "severity": severity, "evidence_ids": finding["evidence_ids"]})
    return row


def record_plan(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """A plan written by a person. It stands next to the AI's plan, so a later run does not replace it."""
    case = _open_case(store, case_id)
    text = str(body.get("text") or "").strip()[:8000]
    if len(text) < 10:
        raise ServiceError("Describe the plan in a few words: what will you search for, and where?")
    plan = {"text": text, "by": actor, "at": utcnow()}
    patch: dict[str, Any] = {"manual_plan": plan}
    if case["kind"] == "incident" and isinstance(body.get("actions"), list):
        if len(body["actions"]) > 30:
            raise ServiceError(f"{len(body['actions'])} actions are too many for one plan, the limit is 30. Nothing was saved.")
        actions = [{k: " ".join(str(a.get(k) or "").split())[:500] for k in ("action", "target", "rationale")} for a in body["actions"] if isinstance(a, dict) and str(a.get("action") or "").strip()]
        patch["response_plan"] = {**(case["data"].get("response_plan") or {}), "actions": [*((case["data"].get("response_plan") or {}).get("actions") or []), *({**a, "source": "analyst"} for a in actions)]}
    store.update_case(case_id, data_patch=patch)
    store.audit(actor, "case.plan_recorded", "case", case_id, {"text": text[:300]})
    return plan


def write_report(store: Store, case_id: str, actor: str) -> dict[str, Any]:
    """A report put together from the stored case, without an AI model."""
    case = _open_case(store, case_id)
    if any(r["status"] == "running" for r in store.list_runs(case_id=case_id)):
        raise ServiceError("An AI run is still working on this case. Wait for it, or cancel it.", 409)
    data = case["data"]
    report = {
        "executive_summary": "",  # reports.py writes it from the case as it is when somebody reads it
        "technical_summary": " ".join(x for x in ("This report was put together by Volk's code from the stored case, without an AI model.",
                                                  f"Question: {data['hypothesis']}" if data.get("hypothesis") else "", f"Note on the outcome: {data['outcome_note']}" if data.get("outcome_note") else "") if x),
        "customer_notice": "", "recommendations": [], "next_steps": [], "generated_at": utcnow(), "generated_by": "code", "requested_by": actor,
    }
    store.update_case(case_id, data_patch={"report": report})
    store.audit(actor, "case.report_written", "case", case_id, {"generated_by": "code"})
    return report


def triage_finding(store: Store, finding_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Record a human disposition without overwriting the AI/harness status."""
    finding = store.get_finding(finding_id)
    if not finding:
        raise ServiceError("Finding not found.", 404)
    if (store.get_case(finding["case_id"]) or {}).get("status") == "closed":
        raise case_closed()
    disposition = str(body.get("disposition") or "").strip().lower()
    if disposition not in TRIAGE_DISPOSITIONS:
        raise ServiceError("Disposition must be one of: " + ", ".join(TRIAGE_DISPOSITIONS))
    reason = str(body.get("reason") or "").strip()[:1000]
    if not reason:
        raise ServiceError("A triage reason is required.")
    with store.transaction():
        updated = store.triage_finding(finding_id, disposition=disposition, reason=reason, actor=actor)
        if not updated:
            raise ServiceError("Finding not found.", 404)
        # Mirror triage fields into the case document (used by templates/reports) without changing ai_status.
        case = store.get_case(updated["case_id"])
        if case:
            data = copy.deepcopy(case.get("data") or {})
            changed = False
            for f in data.get("findings") or []:
                if not isinstance(f, dict):
                    continue
                match_id = f.get("finding_id") == finding_id
                legacy_match = not f.get("finding_id") and str(f.get("id") or "") == str(updated.get("local_id") or "")
                if match_id or legacy_match:
                    f["finding_id"] = finding_id
                    f["human_disposition"] = disposition
                    f.pop("decided_in", None)
                    f["triage_reason"] = reason
                    f["triaged_by"] = actor
                    f["triaged_at"] = updated["triaged_at"]
                    changed = True
            data["triage_seen"] = {**(data.get("triage_seen") or {}), finding_id: store.evidence_ids(case["id"])}
            if changed:
                store.update_case(case["id"], data=data, base=case["data"])
    store.audit(actor, "finding.triaged", "finding", finding_id, {
        "case_id": updated["case_id"], "disposition": disposition, "reason": reason[:300], "ai_status": updated["ai_status"],
    })
    return updated


def _csv_cell(value: Any) -> Any:
    """Spreadsheets run a cell that starts like a formula; a leading quote makes it text."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") or text.lstrip()[:1] in ("=", "@") else value


def export_findings(store: Store, fmt: str, **filters: Any) -> tuple[str, str, str]:
    """Export filtered findings as CSV or Markdown (attachment body, media type, filename)."""
    rows: list[dict[str, Any]] = []
    page = 1
    while True:
        res = store.list_findings(page=page, page_size=500, **filters)
        rows.extend(res["findings"])
        if page >= res["pages"]:
            break
        page += 1
    rows = hide(rows)
    fmt = (fmt or "csv").lower()
    columns = ["id", "local_id", "case_id", "case_title", "title", "severity", "confidence", "ai_status",
               "human_disposition", "triage_reason", "techniques", "entities", "evidence_ids", "created_at"]
    if fmt == "md":
        import csv as _csv
        import io as _io
        buf = _io.StringIO()
        w = _csv.writer(buf)
        w.writerow(columns)
        for f in rows:
            w.writerow([
                f["id"], f.get("local_id") or "", f["case_id"], f.get("case_title") or "", f["title"], f["severity"],
                f["confidence"], f["ai_status"], f.get("human_disposition") or "", f.get("triage_reason") or "",
                ", ".join(f.get("technique_ids") or []),
                "; ".join(f"{e.get('type')}:{e.get('value')}" for e in (f.get("entities") or []) if isinstance(e, dict)),
                ", ".join(f.get("evidence_ids") or []), f.get("created_at") or "",
            ])
        lines = ["# Volk findings export", "", f"Exported: {utcnow()} · {len(rows)} finding(s)", "",
                 "| ID | Case | Title | Severity | Confidence | AI status | Human disposition | Reasons | Techniques |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for r in _csv.reader(_io.StringIO(buf.getvalue())):
            if r and r[0] == "id":
                continue
            if len(r) < 10:
                continue
            cells = [str(x).replace("|", "\\|").replace("\n", " ") for x in r]
            lines.append(f"| {cells[0]} | {cells[2]} {cells[3]} | {cells[4]} | {cells[5]} | {cells[6]} | {cells[7]} | {cells[8]} | {cells[9][:200]} | {cells[10]} |")
        lines.append("")
        return "\n".join(lines), "text/markdown; charset=utf-8", "volk-findings.md"
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(columns)
    for f in rows:
        w.writerow([_csv_cell(cell) for cell in [
            f["id"], f.get("local_id") or "", f["case_id"], f.get("case_title") or "", f["title"], f["severity"],
            f["confidence"], f["ai_status"], f.get("human_disposition") or "", f.get("triage_reason") or "",
            "; ".join(f.get("technique_ids") or []),
            "; ".join(f"{e.get('type')}:{e.get('value')}" for e in (f.get("entities") or []) if isinstance(e, dict)),
            ", ".join(f.get("evidence_ids") or []), f.get("created_at") or "",
        ]])
    return buf.getvalue(), "text/csv; charset=utf-8", "volk-findings.csv"


def set_detection_status(store: Store, detection_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    det = store.get_detection(detection_id)
    if not det:
        raise ServiceError("Detection proposal not found.", 404)
    status = str(body.get("status") or "").strip()
    if status not in DETECTION_STATUSES:
        raise ServiceError("Unknown detection status. Allowed: " + ", ".join(DETECTION_STATUSES.keys()))
    note, accounts = str(body.get("note") or "").strip(), accounts_in_use(store)
    if str(body.get("approver") or actor).strip().lower() != actor.lower() or str(body.get("approver_role") or "").strip():
        # Refused, not ignored: the record must not name somebody who did not do it.
        raise ServiceError(f"The decision is recorded for the person who makes it, here {actor}. Remove 'approver' and 'approver_role'.")
    if status == "approved_for_deployment" and not note:
        raise ServiceError("Say in the note how the rule was validated before approving it.")
    val = dict(det.get("validation") or {})
    val["review_history"] = [*(val.get("review_history") or []), {"at": utcnow(), "by": actor, "status": status, "note": note[:1000]}]
    if status == "approved_for_deployment":
        role = str((get_user(store, actor) or {}).get("role") or "") if accounts else ""
        val.update({"approved_by": actor, "approved_role": role, "approved_at": utcnow(), "deployment_owner": "human", "deployed_by_volk": False, "approver_verified": accounts})
    updated = store.update_detection(detection_id, {"status": status, "validation": val})
    store.audit(actor, "detection.status.changed", "detection", detection_id, {"status": status, "note": note[:300]})
    if status == "approved_for_deployment":
        try:
            case = store.get_case(det["case_id"]) if det.get("case_id") else None
            dispatch_event(store, "detection.approved", case=case, extra={
                "actor": actor, "detection_id": detection_id, "detection_title": updated.get("title") or det.get("title") or "",
            })
        except Exception:  # noqa: BLE001
            pass
    return updated


def review_injection_warning(store: Store, evidence_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    ev = store.get_evidence(evidence_id)
    if not ev:
        raise ServiceError("Evidence not found.", 404)
    if not (ev.get("metadata") or {}).get("injection_warnings"):
        raise ServiceError("This evidence has no prompt-injection warning to review.")
    existing = store.get_injection_review(evidence_id)
    if existing:
        return {"evidence_id": evidence_id, "review": existing, "already_reviewed": True}
    note = cut(str(body.get("note") or "").strip(), 500)
    review = store.review_injection_warning(evidence_id, actor, note)
    store.audit(actor, "evidence.injection_reviewed", "evidence", evidence_id, {"case_id": ev["case_id"], "note": note})
    return {"evidence_id": evidence_id, "review": review, "already_reviewed": False}


def attention_counts(store: Store) -> dict[str, int]:
    """Count-only attention summary for navigation and page chrome: no case documents or rows loaded."""
    failed_status = ("failed", "cancelled", "interrupted")
    bad_outcomes = ("partial", "no_data", "invalid_model_output", "budget_reached", "cancelled", "interrupted", "error")
    marks = ",".join("?" * len(failed_status))
    out_marks = ",".join("?" * len(bad_outcomes))
    with store.connect() as conn:
        late = int(conn.execute(
            """SELECT COALESCE(SUM(CASE WHEN json_valid(data_json) AND json_type(data_json, '$.late_results') = 'array'
                       THEN json_array_length(data_json, '$.late_results') ELSE 0 END), 0) AS n FROM cases"""
        ).fetchone()["n"] or 0)
        failed = int(conn.execute(
            f"""SELECT COUNT(*) AS n FROM (
                    SELECT r.status, COALESCE(NULLIF(CASE WHEN json_valid(r.data_json) THEN json_extract(r.data_json, '$.run_outcome') END, ''),
                        CASE WHEN r.status = 'completed' THEN 'complete' ELSE COALESCE(NULLIF(r.status, ''), 'unknown') END) AS outcome,
                        ROW_NUMBER() OVER (PARTITION BY r.case_id ORDER BY r.started_at DESC, r.rowid DESC) AS rn
                    FROM runs r JOIN cases c ON c.id = r.case_id AND c.status = 'open')
                WHERE rn = 1 AND (status IN ({marks}) OR outcome IN ({out_marks}))""",
            (*failed_status, *bad_outcomes),
        ).fetchone()["n"] or 0)
        undecided = int(conn.execute(
            f"""SELECT COUNT(*) AS n FROM findings f JOIN cases c ON c.id = f.case_id AND c.status = 'open'
                WHERE {NOT_HANDED_OVER} AND f.severity IN ('critical', 'high') AND f.ai_status != 'ruled_out' AND COALESCE(f.human_disposition, '') = ''"""
        ).fetchone()["n"] or 0)
        ready = int(conn.execute("SELECT COUNT(*) AS n FROM cases WHERE status = 'open' AND phase = 'report'").fetchone()["n"] or 0)
        detections = int(conn.execute("SELECT COUNT(*) AS n FROM detections WHERE status IN ('draft', 'in_review')").fetchone()["n"] or 0)
        unhealthy = int(conn.execute("SELECT COUNT(*) AS n FROM connectors WHERE enabled = 1 AND status = 'error'").fetchone()["n"] or 0)
        injections = int(conn.execute(
            """SELECT COUNT(*) AS n FROM evidence e WHERE e.has_injection_warnings = 1
               AND NOT EXISTS (SELECT 1 FROM injection_reviews r WHERE r.evidence_id = e.id)"""
        ).fetchone()["n"] or 0)
    counts = {
        "late_results": late, "undecided_findings": undecided, "failed_runs": failed,
        "cases_ready_to_close": ready, "detections_awaiting_review": detections,
        "unhealthy_connectors": unhealthy, "injection_warnings": injections,
    }
    counts["total"] = sum(counts.values())
    return counts


# ------------------------------------------------------------------- attention
def _urgency(kind: str, item: dict[str, Any]) -> int:
    """1 is looked at first."""
    if kind == "undecided_findings":
        return 1 if item["severity"] == "critical" else 2
    if kind == "late_results":  # a closed case may be wrong
        return 1 if item["warnings"] else 2
    if kind == "failed_runs":
        return 3 if item["run_outcome"] in ("partial", "cancelled", "budget_reached") else 2
    return {"injection_warnings": 2, "unhealthy_connectors": 2, "cases_ready_to_close": 3}.get(kind, 4)


def attention_summary(store: Store, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """Items that need a human look, ordered by urgency and served in pages.

    Exact counts come from count-only SQL. Rows are limited to what the page needs (the
    oldest unresolved item stays reachable by paging), and only the columns the queue shows
    are read. Group arrays on the response describe the returned page; ``counts`` is exact.
    """
    limit = max(1, min(int(limit or 100), 500))
    offset = max(0, int(offset or 0))
    fetch_n = limit + offset
    counts = attention_counts(store)
    with store.connect() as conn:
        # Only the newest run of an open case counts. A good run after a failed one settles it.
        failed_rows = [dict(r) for r in conn.execute(
            """SELECT id, case_id, status, error, started_at, outcome AS run_outcome, case_title FROM (
                   SELECT r.id, r.case_id, r.status, r.error, r.started_at, c.title AS case_title,
                          COALESCE(NULLIF(CASE WHEN json_valid(r.data_json) THEN json_extract(r.data_json, '$.run_outcome') END, ''),
                              CASE WHEN r.status = 'completed' THEN 'complete' ELSE COALESCE(NULLIF(r.status, ''), 'unknown') END) AS outcome,
                          ROW_NUMBER() OVER (PARTITION BY r.case_id ORDER BY r.started_at DESC, r.rowid DESC) AS rn
                   FROM runs r JOIN cases c ON c.id = r.case_id AND c.status = 'open')
               WHERE rn = 1 AND (status IN ('failed', 'cancelled', 'interrupted')
                   OR outcome IN ('partial', 'no_data', 'invalid_model_output', 'budget_reached', 'cancelled', 'interrupted', 'error'))
               ORDER BY started_at DESC LIMIT ?""", (fetch_n,)).fetchall()]
        to_close = [{"case_id": r["id"], "title": r["title"], "kind": r["kind"], "phase": r["phase"]}
                    for r in conn.execute(
                        "SELECT id, title, kind, phase FROM cases WHERE status = 'open' AND phase = 'report' "
                        "ORDER BY updated_at DESC LIMIT ?", (fetch_n,)).fetchall()]
        detections_awaiting = [{"id": r["id"], "title": r["title"], "status": r["status"], "case_id": r["case_id"] or "",
                                "case_title": r["case_title"] or ""} for r in conn.execute(
            """SELECT d.id, d.title, d.status, d.case_id, c.title AS case_title
               FROM detections d LEFT JOIN cases c ON c.id = d.case_id
               WHERE d.status IN ('draft', 'in_review') ORDER BY d.updated_at DESC LIMIT ?""", (fetch_n,)).fetchall()]
        unhealthy_connectors = [{"id": r["id"], "name": r["name"], "kind": r["kind"], "status": r["status"],
                                  "last_error": r["last_error"] or ""} for r in conn.execute(
            "SELECT id, name, kind, status, last_error FROM connectors WHERE enabled = 1 AND status = 'error' "
            "ORDER BY name LIMIT ?", (fetch_n,)).fetchall()]
        src = conn.execute(
            """SELECT COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) AS enabled,
                      COALESCE(SUM(CASE WHEN enabled = 1 AND status = 'error' THEN 1 ELSE 0 END), 0) AS failed,
                      COALESCE(SUM(CASE WHEN enabled = 1 AND status = 'connected' THEN 1 ELSE 0 END), 0) AS passed,
                      COALESCE(SUM(CASE WHEN enabled = 1 AND status = 'unverified' THEN 1 ELSE 0 END), 0) AS untested
               FROM connectors""").fetchone()
        warning_rows = conn.execute(
            """SELECT e.id AS evidence_id, e.case_id, e.title, e.metadata_json, c.title AS case_title
               FROM evidence e JOIN cases c ON c.id = e.case_id
               LEFT JOIN injection_reviews r ON r.evidence_id = e.id
               WHERE e.has_injection_warnings = 1 AND r.evidence_id IS NULL
               ORDER BY e.executed_at DESC LIMIT ?""", (fetch_n,)).fetchall()
        undecided = [dict(r) for r in conn.execute(
            f"""SELECT f.id, f.case_id, f.title, f.severity, f.ai_status, f.created_at, c.title AS case_title
                FROM findings f JOIN cases c ON c.id = f.case_id AND c.status = 'open'
                WHERE {NOT_HANDED_OVER} AND f.severity IN ('critical', 'high') AND f.ai_status != 'ruled_out'
                  AND COALESCE(f.human_disposition, '') = ''
                ORDER BY f.severity = 'critical' DESC, f.created_at LIMIT ?""", (fetch_n,)).fetchall()]
        late_rows = conn.execute(
            """SELECT id, title, json_extract(data_json, '$.late_results') AS late FROM cases
               WHERE json_valid(data_json) AND json_type(data_json, '$.late_results') = 'array'
                 AND json_array_length(data_json, '$.late_results') > 0
               ORDER BY updated_at DESC LIMIT ?""", (fetch_n,)).fetchall()
    failed_runs: list[dict[str, Any]] = []
    for r in failed_rows:
        outcome = r["run_outcome"] or ("complete" if r["status"] == "completed" else r["status"] or "unknown")
        failed_runs.append({
            "run_id": r["id"], "case_id": r["case_id"], "case_title": r["case_title"] or "",
            "status": r["status"], "run_outcome": outcome, "error": r["error"] or "", "started_at": r["started_at"],
        })
    injection_warnings: list[dict[str, Any]] = []
    for r in warning_rows:
        try:
            meta = json.loads(r["metadata_json"] or "{}")
        except json.JSONDecodeError:
            meta = {}
        warnings = meta.get("injection_warnings") or []
        if warnings:
            injection_warnings.append({
                "evidence_id": r["evidence_id"], "case_id": r["case_id"], "case_title": r["case_title"],
                "title": r["title"], "warnings": warnings,
            })
    late: list[dict[str, Any]] = []
    for r in late_rows:
        try:
            entries = json.loads(r["late"] or "[]")
        except (TypeError, ValueError):
            entries = []
        for x in entries if isinstance(entries, list) else []:
            if not isinstance(x, dict):
                continue
            late.append({"case_id": r["id"], "case_title": r["title"], "title": x.get("title") or "",
                         "source": x.get("source") or "", "created_at": x.get("at") or "",
                         "by": x.get("by") or "", "lost": bool(x.get("lost")), "warnings": x.get("warnings") or []})
            if len(late) >= fetch_n:
                break
        if len(late) >= fetch_n:
            break
    groups = {"late_results": late, "undecided_findings": undecided, "injection_warnings": injection_warnings,
              "unhealthy_connectors": unhealthy_connectors, "failed_runs": failed_runs,
              "cases_ready_to_close": to_close, "detections_awaiting_review": detections_awaiting}
    # By urgency, not by type. Python keeps the order above for equal levels.
    combined = sorted(({**x, "kind": kind, "title": x.get("title") or x.get("case_title") or x.get("name") or "", "level": _urgency(kind, x)}
                       for kind, found in groups.items() for x in found), key=lambda x: x["level"])
    page_items = combined[offset:offset + limit]
    page_groups = {kind: [item for item in page_items if item["kind"] == kind] for kind in groups}
    has_more = offset + len(page_items) < counts["total"]
    return {
        "generated_at": utcnow(),
        "counts": counts,
        "limit": limit, "offset": offset, "has_more": has_more,
        "next_offset": offset + len(page_items) if has_more else None,
        "source_counts": {"enabled": int(src["enabled"] or 0), "failed": int(src["failed"] or 0),
                          "passed": int(src["passed"] or 0), "untested": int(src["untested"] or 0)},
        "items": page_items,
        **page_groups,
    }


# ------------------------------------------------------------------- metrics
def _avg(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 1) if values else None


def dashboard_metrics(store: Store) -> dict[str, Any]:
    now = utcnow()
    with store.connect() as conn:
        case_counts = {(r["kind"], r["status"]): int(r["n"]) for r in conn.execute(
            "SELECT kind, status, COUNT(*) AS n FROM cases GROUP BY kind, status").fetchall()}
        hunt_rows = [dict(r) for r in conn.execute(
            "SELECT status, outcome, priority_score, updated_at, CASE WHEN json_valid(data_json) THEN json_extract(data_json, '$.outcome_override') END AS override FROM cases WHERE kind = 'hunt'").fetchall()]
        incident_total = int(conn.execute("SELECT COUNT(*) AS n FROM cases WHERE kind = 'incident'").fetchone()["n"] or 0)
        gaps_row = conn.execute(
            """SELECT COALESCE(SUM(CASE WHEN json_valid(data_json) AND json_type(data_json, '$.coverage_gaps') = 'array' THEN json_array_length(data_json, '$.coverage_gaps') ELSE 0 END), 0) AS gaps,
                      COALESCE(SUM(CASE WHEN json_valid(data_json) AND json_type(data_json, '$.new_hypotheses') = 'array' THEN json_array_length(data_json, '$.new_hypotheses') ELSE 0 END), 0) AS hyps
               FROM cases""").fetchone()
        ev_total = int(conn.execute("SELECT COUNT(*) AS n FROM evidence").fetchone()["n"] or 0)
        ev_by_kind = {r["kind"]: int(r["n"]) for r in conn.execute("SELECT kind, COUNT(*) AS n FROM evidence GROUP BY kind").fetchall()}
        runs_total = int(conn.execute("SELECT COUNT(*) AS n FROM runs").fetchone()["n"] or 0)
        det_rows = conn.execute("SELECT status, COUNT(*) AS n FROM detections GROUP BY status").fetchall()
        det_by_status = {r["status"]: int(r["n"]) for r in det_rows}
        techniques: dict[str, int] = {}
        for row in conn.execute("SELECT technique_ids_json FROM findings WHERE ai_status IN ('confirmed', 'suspected')").fetchall():
            try:
                ids = json.loads(row["technique_ids_json"] or "[]")
            except ValueError:
                continue
            for technique in ids:
                techniques[technique] = techniques.get(technique, 0) + 1
        ready = [{"case_id": r["id"], "title": r["title"], "kind": r["kind"], "phase": r["phase"]} for r in conn.execute(
            "SELECT id, title, kind, phase FROM cases WHERE status = 'open' AND phase = 'report' ORDER BY updated_at DESC").fetchall()]
        recent_detections = [store._detection_row(r) for r in conn.execute(
            "SELECT * FROM detections ORDER BY updated_at DESC LIMIT 5").fetchall()]
    outcomes: dict[str, int] = {}
    benign_by_person = 0
    for h in hunt_rows:
        if h.get("outcome"):
            outcomes[h["outcome"]] = outcomes.get(h["outcome"], 0) + 1
        if by_person({"outcome": h.get("outcome"), "data": {"outcome_override": h.get("override")}}):
            benign_by_person += 1
    backlog = [h for h in hunt_rows if h["status"] == "open"]
    high_priority_backlog = [h for h in backlog if (h.get("priority_score") or 0) >= 10]
    stale_high = []
    for h in high_priority_backlog:
        ts = parse_ts(h.get("updated_at"))
        if ts and (parse_ts(now) - ts).days > 30:  # type: ignore[operator]
            stale_high.append(h)
    recent_cases = mark_running(store, [enrich_case(c) for c in store.list_cases(limit=6)])
    recent_hunts = [enrich_case(c) for c in store.list_cases(kind="hunt", limit=4)]
    recent_incidents = [enrich_case(c) for c in store.list_cases(kind="incident", limit=4)]
    hunts_total = sum(1 for _ in hunt_rows)
    finalized_hunts = sum(1 for h in hunt_rows if h.get("outcome"))
    detections_total = sum(det_by_status.values())
    return {
        "open_hunts": case_counts.get(("hunt", "open"), 0),
        "open_incidents": case_counts.get(("incident", "open"), 0),
        "closed_hunts": case_counts.get(("hunt", "closed"), 0),
        "closed_incidents": case_counts.get(("incident", "closed"), 0),
        "hunts_completed": case_counts.get(("hunt", "closed"), 0),
        "finalized_hunts": finalized_hunts,
        "incidents_open": case_counts.get(("incident", "open"), 0),
        "incidents_total": incident_total,
        "evidence_total": ev_total,
        "evidence_by_kind": ev_by_kind,
        "runs_total": runs_total,
        "detections_total": detections_total,
        "detections_by_status": det_by_status,
        "detection_content_created": sum(n for st, n in det_by_status.items() if st != "rejected"),
        "pending_detection_reviews": sum(n for st, n in det_by_status.items() if st in ("draft", "in_review")),
        "visibility_gaps": int(gaps_row["gaps"] or 0),
        "new_hypotheses": int(gaps_row["hyps"] or 0),
        "backlog_total": len(backlog),
        "backlog_high_priority": len(high_priority_backlog),
        "backlog_stale_high": len(stale_high),
        "outcomes": outcomes,
        "benign_by_person": benign_by_person,
        "techniques": dict(sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))[:12]),
        "ready_to_close": ready,
        "recent_cases": recent_cases,
        "recent_hunts": recent_hunts,
        "recent_incidents": recent_incidents,
        "recent_detections": recent_detections,
    }


# --------------------------------------------------------- finding re-check
_USER_ENTITY_TYPES = {"user", "username", "account", "identity", "email", "upn", "userprincipalname", "accountname", "samaccountname"}
_BEHAVIOR_KEY = re.compile(r"command|process|image|parent|script|file|path|url|domain|hash|indicator|query|technique|title|rule|useragent|args|arguments|payload|signature|subject", re.I)
_SKIP_KEY = re.compile(r"^(?:timestamp|time|executed_at|created_at|updated_at|id|eventid|deviceid|hostname|devicename|computer|computer_name|user|username|account|accountname|upn|userprincipalname|email)$", re.I)
_CONTROL_TITLE = re.compile(r"\b(?:benign\s+)?control\b|\bbaseline\b", re.I)


def _flatten_strings(value: Any, out: list[str] | None = None) -> list[str]:
    out = [] if out is None else out
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _flatten_strings(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _flatten_strings(item, out)
    elif value is not None:
        out.append(str(value))
    return out


def _finding_identity(finding: dict[str, Any]) -> tuple[set[str], set[str]]:
    hosts = finding_hosts(finding)
    users: set[str] = set()
    for entity in finding.get("entities") or []:
        if not isinstance(entity, dict) or not entity.get("value") or str(entity.get("type") or "").lower() not in _USER_ENTITY_TYPES:
            continue
        raw = str(entity["value"]).strip().casefold()
        if not raw:
            continue
        users.add(raw)
        if "@" in raw:
            users.add(raw.split("@", 1)[0])
        if "\\" in raw:
            users.add(raw.rsplit("\\", 1)[-1])
    return hosts, users


def _mentions(text: str, value: str) -> bool:
    candidates = {value.casefold().strip()}
    if "." in value:
        candidates.add(value.split(".", 1)[0].casefold())
    if "@" in value:
        candidates.add(value.split("@", 1)[0].casefold())
    if "\\" in value:
        candidates.add(value.rsplit("\\", 1)[-1].casefold())
    return any(len(c) >= 2 and re.search(r"(?<![a-z0-9-])" + re.escape(c) + r"(?![a-z0-9-])", text) for c in candidates)


def _identity_matches(rows: list[Any], hosts: set[str], users: set[str]) -> tuple[list[str], list[str]]:
    text = "\n".join(_flatten_strings(rows)).casefold()
    return sorted(h for h in hosts if _mentions(text, h)), sorted(u for u in users if _mentions(text, u))


def _behavior_tokens(rows: list[Any]) -> set[str]:
    tokens: set[str] = set()

    def collect(value: Any) -> None:
        for text in _flatten_strings(value):
            norm = " ".join(text.split()).strip().casefold()
            if len(norm) >= 4:
                tokens.add(norm)

    def walk(value: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                if _SKIP_KEY.match(str(key)):
                    continue
                if _BEHAVIOR_KEY.search(str(key)):
                    collect(item)
                walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, depth + 1)

    for row in rows or []:
        walk(row)
    return tokens


def _behavior_matches(rows: list[Any], original_tokens: set[str]) -> str:
    if not original_tokens:
        return "not_compared"
    text = "\n".join(_flatten_strings(rows)).casefold()
    return "matched" if any(token in text for token in original_tokens) else "different"


def _recurrence_summary(*, verdict: str, results: list[dict[str, Any]], hosts: set[str], users: set[str],
                        recheck_time_range: str = "", original_case_period: str = "") -> dict[str, Any]:
    base = {
        "level": "unknown", "label": "Inconclusive", "reasons": [],
        "hosts_expected": sorted(hosts), "users_expected": sorted(users),
        "matched_hosts": [], "matched_users": [],
        "host_match": "not_applicable", "user_match": "not_applicable", "behavior_match": "not_compared",
        "recheck_period": recheck_time_range, "original_case_period": original_case_period,
        "supporting_queries": 0, "control_queries": 0,
        "unavailable": [], "incomplete": [],
    }
    ran = [r for r in results if r.get("status") == "ran"]
    supporting = [r for r in ran if not r.get("control")]
    controls = [r for r in ran if r.get("control")]
    positive = [r for r in supporting if r.get("has_data")]
    control_positive = [r for r in controls if r.get("has_data")]
    base["supporting_queries"] = len(supporting)
    base["control_queries"] = len(controls)
    base["matched_hosts"] = sorted({h for r in positive for h in r.get("matched_hosts") or []})
    base["matched_users"] = sorted({u for r in positive for u in r.get("matched_users") or []})
    base["unavailable"] = [r.get("title") or r.get("source") or "Unnamed query" for r in results if r.get("status") != "ran"]
    base["incomplete"] = [r.get("title") or r.get("source") or "Unnamed query" for r in ran if not r.get("complete")]
    entity_matched = [r for r in positive if r.get("entity_match") == "matched"]
    base["host_match"] = ("not_applicable" if not hosts else "matched" if base["matched_hosts"]
                          else "no_rows" if not positive else "not_matched")
    base["user_match"] = ("not_applicable" if not users else "matched" if base["matched_users"]
                          else "no_rows" if not positive else "not_matched")
    base["behavior_match"] = ("matched" if any(r.get("behavior_match") == "matched" for r in entity_matched)
                              else "different" if any(r.get("behavior_match") == "different" for r in entity_matched)
                              else "not_compared")
    if verdict == "not_observed":
        return {**base, "level": "none", "label": "No rows in this period (does not prove the behaviour stopped)"}
    if verdict == "inconclusive":
        return {**base, "level": "unknown", "label": "Inconclusive — the cited queries did not complete"}
    reasons: list[str] = []
    if not positive and control_positive:
        return {**base, "level": "weak", "label": "Only a benign control query returned rows",
                "reasons": ["A control returning rows does not reproduce the finding."]}
    if not positive:
        return {**base, "level": "weak", "label": "Query returned rows, but not from a supporting search",
                "reasons": ["Only supporting queries can reproduce a finding."]}
    if not hosts and not users:
        reasons.append("The finding has no original host or user entities to compare.")
    elif hosts and not any(r.get("entity_match") in ("matched", "unrelated_user") and r.get("matched_hosts") for r in positive):
        reasons.append("No returned rows matched the original host entity.")
    if users and not any(r.get("matched_users") for r in positive):
        reasons.append("No returned rows matched the original user entity.")
    if entity_matched and not any(r.get("behavior_match") == "matched" for r in entity_matched):
        if any(r.get("behavior_match") == "different" for r in entity_matched):
            reasons.append("Rows matched the original entity but not the original behaviour fields.")
        else:
            reasons.append("No original behaviour fields were available to compare.")
    if base["unavailable"] or base["incomplete"]:
        reasons.append("Another cited source was unavailable or incomplete, so coverage is partial.")
    if not reasons:
        return {**base, "level": "strong", "label": "Matches the original host/user and behaviour in a complete recheck"}
    return {**base, "level": "weak", "label": "Query returned rows; " + " ".join(reasons), "reasons": reasons}


def _original_source(store: Store, q: dict[str, Any]) -> tuple[dict[str, Any] | None, str, str]:
    """The connector that ran the first search. Another one knows other computers, so its silence would prove nothing."""
    name = f"'{q['source']}'" if q["source"] else "the original source"
    if q["connector_id"] in (None, ""):
        return None, "source_unknown", f"Volk did not record which connection answered this search ({name})."
    connector = store.get_connector(int(q["connector_id"]), include_secret=True)
    if not connector:
        return None, "source_missing", f"The connection {name} was removed."
    if q["kind"] and connector.get("kind") != q["kind"]:
        return None, "source_changed", f"The connection {name} now points to another product."
    if not connector.get("enabled"):
        return None, "source_disabled", f"The connection {name} is switched off."
    if not connector.get("read_only"):
        return None, "source_not_read_only", f"The connection {name} is not marked read-only."
    return connector, "", ""


def recheck_finding(store: Store, finding_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Re-run the queries cited by a finding over a new time range and record a verdict.

    Verdicts are query-level: ``still_reproducible`` (at least one cited query matched rows),
    ``not_observed`` (all cited queries ran completely and matched no rows; not proof of a fix) or ``inconclusive`` (nothing could be
    re-run, or a query failed/was blocked). It does not overwrite the AI or human conclusions.
    """
    finding = store.get_finding(finding_id)
    if not finding:
        raise ServiceError("Finding not found.", 404)
    case = store.get_case(finding["case_id"])
    if not case:
        raise ServiceError("Case not found.", 404)
    if case.get("status") == "closed":
        raise case_closed()
    data = copy.deepcopy(case.get("data") or {})
    time_range = _time_range(body.get("time_range"))
    if body.get("connector_id"):
        raise ServiceError("A recheck always asks the source of the original search. Remove 'connector_id'.")
    evs = {e["id"]: e for e in store.list_evidence(finding["case_id"], include_rows=False)}
    titles = {q.get("evidence_id"): q.get("title") for q in data.get("queries") or [] if isinstance(q, dict)}
    queries: dict[tuple[str, Any], dict[str, Any]] = {}
    for eid in dict.fromkeys(str(x) for x in finding.get("evidence_ids") or []):
        ev = evs.get(eid) or {}
        if ev.get("kind") == "query" and (text := str(ev.get("query_text") or "").strip()):
            meta = ev.get("metadata") or {}
            queries.setdefault((text, meta.get("connector_id"), meta.get("source_identity")), {"title": str(titles.get(eid) or ev.get("title") or "Cited query"), "query": text, "source_evidence_id": eid, "source": ev.get("source") or "",
                                                                                        "connector_id": meta.get("connector_id"), "kind": meta.get("connector_kind"), "source_identity": meta.get("source_identity")})
    hosts, users = _finding_identity(finding)
    results: list[dict[str, Any]] = []
    found: list[dict[str, Any]] = []
    limit = max(1, min(int(settings.max_query_rows), 500))
    for q in queries.values():
        out = {"title": q["title"], "query": q["query"], "source_evidence_id": q["source_evidence_id"], "source": q["source"], "connector_id": q["connector_id"], "row_count": 0, "rows_shown": 0, "evidence_id": None, "code": "",
               "control": bool(_CONTROL_TITLE.search(q["title"])), "matched_hosts": [], "matched_users": [], "entity_match": "no_rows", "behavior_match": "not_compared"}
        results.append(out)
        connector, code, problem = _original_source(store, q)
        if not connector:
            out.update(status="unavailable", code=code, error=problem)
            continue
        out["source"] = connector.get("name") or connector["kind"]
        decision = check_query(q["query"], language=connector.get("query_language") or connector.get("kind"), constraints=data.get("constraints") or [])
        if not decision["allowed"]:
            out.update(status="blocked", code="blocked", error="; ".join(v["message"] for v in decision["violations"]))
            continue
        expected_identity = q.get("source_identity")
        if not expected_identity:
            out.update(status="unavailable", code="source_identity_missing",
                       error="The original search has no recorded destination identity, so Volk cannot confirm that the connection still points to the same source. Run the search again.")
            continue
        if source_identity(connector) != expected_identity:
            out.update(status="unavailable", code="source_changed",
                       error=f"The connection '{out['source']}' now points to another tenant, repository, index or product than the original search. It was not called.")
            continue
        try:
            conn = build_connector(connector)
            res = conn.run_query(q["query"], time_range=time_range, limit=limit)
        except Exception as exc:  # noqa: BLE001
            out.update(status="failed", code="failed", error=str(exc)[:500])
            continue
        rows = (res.rows or [])[:limit]
        original_rows = (store.get_evidence(q["source_evidence_id"]) or {}).get("rows") or []
        matched_hosts, matched_users = _identity_matches(rows, hosts, users)
        if not rows:
            entity_match = "no_rows"
        elif not hosts and not users:
            entity_match = "unknown"
        elif (hosts and not matched_hosts) or (users and not matched_users):
            entity_match = "unrelated"
        else:
            entity_match = "matched"
        evidence = dict(
            executed_at=utcnow(), kind="query", title=f"Recheck · {q['title']}", source=out["source"], query_text=q["query"], query_language=conn.query_language,
            params={"time_range": time_range, "limit": limit, "recheck": True, "finding_id": finding_id, "recheck_of": q["source_evidence_id"]},
            summary=f"Recheck query returned {len(rows)} row(s) shown ({res.row_count} matched)." + result_note(res, q["query"]), rows=rows, row_count=res.row_count,
            metadata={**result_metadata(res), "recheck": True, "finding_id": finding_id, "recheck_of": q["source_evidence_id"], "connector_id": connector.get("id"), "connector_kind": connector.get("kind"), "source_identity": source_identity(connector), "truncated": res.truncated},
        )
        found.append({"evidence": evidence})
        out.update({
            "status": "ran", "row_count": int(res.row_count), "rows_shown": len(rows),
            "error": None if res.complete else "Incomplete: " + " ".join(res.limitations), "complete": res.complete,
            "has_data": has_data({**evidence, "id": ""}),
            "matched_hosts": matched_hosts, "matched_users": matched_users, "entity_match": entity_match,
            "behavior_match": _behavior_matches(rows, _behavior_tokens(original_rows)),
        })

    ran = [r for r in results if r["status"] == "ran"]
    total_rows = sum(int(r["row_count"]) for r in ran)
    if not ran:
        verdict = "inconclusive"
        note = "No cited query could be re-run (no cited query, its source is not available, or queries failed/were blocked)."
    elif any(r["has_data"] for r in ran):
        verdict = "still_reproducible"
        note = f"Re-ran {len(ran)} cited {'query' if len(ran) == 1 else 'queries'} over {time_range}; {total_rows} matching row(s) returned. Query-level reproduction; re-validate the finding manually."
    elif len(ran) < len(results) or not all(r.get("complete") for r in ran):
        verdict = "inconclusive"
        note = f"No rows matched over {time_range}, but not every cited query ran completely, so this says nothing about whether the behaviour stopped."
    else:
        verdict = "not_observed"
        note = f"Re-ran {len(ran)} cited {'query' if len(ran) == 1 else 'queries'} over {time_range}; no rows matched. The behaviour was not observed in the queried data and range. This does not prove that it is fixed: check that the data source is still reporting."
    recurrence = _recurrence_summary(verdict=verdict, results=results, hosts=hosts, users=users,
                                     recheck_time_range=time_range,
                                     original_case_period=str((case.get("data") or {}).get("time_range") or ""))
    if verdict == "still_reproducible":
        note += f" {recurrence['label']}."
    if gone := [r for r in results if r["status"] == "unavailable"]:
        note += " Not searched: " + " ".join(dict.fromkeys(r["error"] for r in gone))
    record: dict[str, Any] = {}
    evidence_ids: list[str] = []

    def also(stored: list[dict[str, Any]]) -> None:
        evidence_ids.extend(e["id"] for e in stored)
        for r, e in zip(ran, stored):
            r["evidence_id"] = e["id"]
        record.update(store.add_finding_recheck(
            finding_id, finding["case_id"], verdict=verdict, time_range=time_range, query_count=len(queries), evidence_ids=evidence_ids,
            results=results, actor=actor, note=note, recurrence=recurrence))
        # Mirror the latest recheck into the case finding for templates/exports; never touch statuses.
        for f in data.get("findings") or []:
            if isinstance(f, dict) and (f.get("finding_id") == finding_id or (not f.get("finding_id") and str(f.get("id") or "") == str(finding.get("local_id") or ""))):
                f["finding_id"] = finding_id
                f["last_recheck"] = {"id": record["id"], "ts": record["ts"], "verdict": verdict, "time_range": time_range,
                                     "evidence_ids": evidence_ids, "recurrence": {"level": recurrence["level"], "label": recurrence["label"]}}
        store.update_case(finding["case_id"], data=data, base=case["data"])
        store.audit(actor, "finding.rechecked", "finding", finding_id, {"case_id": finding["case_id"], "verdict": verdict, "time_range": time_range,
                                                                       "evidence_ids": evidence_ids, "query_count": len(queries), "recurrence": recurrence["level"]})

    new_evidence = _store_results(store, finding["case_id"], actor, found, also)
    return {
        "finding_id": finding_id, "verdict": verdict, "note": note, "time_range": time_range,
        "recheck": record, "evidence_ids": evidence_ids, "results": results, "recurrence": recurrence,
        "evidence": [{"id": e["id"], "title": e["title"], "row_count": e["row_count"], "result_hash": e["result_hash"]} for e in new_evidence],
    }


# ------------------------------------------------------------- case Q&A
def ask_case(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Answer a question using ONLY stored case state/evidence; no tools, queries or MCP calls."""
    from .prompts import SYSTEM_GUARDRAILS, build_ask_prompt
    from .workflow import AI_PAUSED, ai_paused, no_model

    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    question = cut(str(body.get("question") or "").strip(), 2000)
    if not question:
        raise ServiceError("Question is required.")
    if ai_paused(store):
        raise ServiceError(AI_PAUSED, 409)
    pid = body.get("provider_id")
    try:
        provider = store.get_provider(int(pid), include_secret=True) if pid not in (None, "", 0, "0") else store.get_provider(None, include_secret=True)
    except (TypeError, ValueError):
        provider = None
    if not provider:
        raise ServiceError(no_model(store))
    wf = Workflow(store)
    data = copy.deepcopy(case.get("data") or {})
    ev_full = store.list_evidence(case_id, include_rows=True)
    dropped: list[str] = []
    qa_item: dict[str, Any] = {
        "id": new_id("QA", 6), "at": utcnow(), "by": actor, "question": question,
        "answer": "", "citations": [], "uncertainty": "",
        "provider": provider.get("name") or provider.get("kind"), "model": provider.get("model") or "",
    }
    ev_payload = []
    # The newest records, and first of all those with signs of an attack: what the AI does not read, it cannot mention.
    signs = {a["id"] for a in alarms(ev_full)}
    first = sorted(range(len(ev_full)), key=lambda i: (ev_full[i]["id"] in signs, i), reverse=True)[:30]
    for e in (ev_full[i] for i in sorted(first)):
        rows = e.get("rows") or []
        if e["id"] in signs and len(rows) > 10:
            rows = sorted(rows, key=lambda r: not known_bad([r]))
        ev_payload.append({
            "evidence_id": e["id"], "kind": e.get("kind"), "title": e.get("title"), "source": e.get("source"),
            "query_language": e.get("query_language"), "executed_at": e.get("executed_at"),
            "row_count": e.get("row_count"), "summary": e.get("summary"), "rows_stored": len(rows), "rows_before_cap": max(0, len(rows) - 10), "rows": rows[:10],
        })
    not_read = f"The AI read {len(ev_payload)} of {len(ev_full)} evidence records for this answer: the newest ones and those with signs of an attack." if len(ev_payload) < len(ev_full) else ""
    prompt_stats: dict[str, Any] = {}
    user = build_ask_prompt(case, question=question, evidence=ev_payload, note=not_read, stats=prompt_stats)
    ev_ids = set(prompt_stats["visible_ids"])
    not_read = prompt_stats["note"]
    state: dict[str, Any] = {
        "token_totals": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}, "token_calls": [],
        "warnings": [], "steps": [], "query_errors": [], "usage": {}, "counters": {},
    }
    try:
        wf._check_token_budget(state)
        with agent_activity.working("case_questions", f"ask:{qa_item['id']}"):
            parsed, usage = wf._llm_json(provider, SYSTEM_GUARDRAILS, user, max_tokens=1200, state=state)
    except WorkflowError as exc:
        raise ServiceError(str(exc), 400) from exc
    raw_text = usage.pop("_response_text", "")
    wf._record_model_usage(case_id, None, provider, "ask", usage, state)
    wf._maybe_record_llm(case_id, None, provider, "ask", SYSTEM_GUARDRAILS, user, raw_text, usage)
    failover_warnings = list(state.get("warnings") or [])
    if usage.get("provider_name"):
        qa_item["provider"] = str(usage.get("provider_name"))
    if usage.get("failover_from"):
        qa_item["failover_from"] = str(usage.get("failover_from"))
    if usage.get("provider_id") not in (None, ""):
        qa_item["provider_id"] = usage.get("provider_id")
    qa_item["warnings"] = failover_warnings
    answer = str((parsed or {}).get("answer") or "").strip()[:4000]
    if not answer:
        raise ServiceError("The model returned an empty answer; nothing was saved.")
    cits: list[str] = []
    for c in (parsed or {}).get("citations") or []:
        if isinstance(c, str) and c in ev_ids:
            if c not in cits:
                cits.append(c)
        elif isinstance(c, str) and c:
            dropped.append(c)
    # Apply the same visibility rule to references embedded in prose.
    uncertainty = str((parsed or {}).get("uncertainty") or "").strip()[:500]
    answer, uncertainty = Workflow._scrub_text_evidence_refs([answer, uncertainty], ev_ids, dropped)
    dropped = list(dict.fromkeys(dropped))
    qa_item.update({
        "answer": answer, "citations": cits,
        "uncertainty": uncertainty,
        "model": str(usage.get("model") or provider.get("model") or ""),
    })
    # The same rules as for a run: no all-clear without proof, no claim without a source.
    current = (store.get_case(case_id) or case).get("data") or {}
    checks = {"cited": bool(qa_item["citations"]), "assurance": current.get("assurance") or {}, "findings": current.get("findings") or []}
    qa_item["answer"], qa_item["corrections"] = enforce_on_answer(qa_item["answer"], **checks)
    qa_item["uncertainty"], _ = enforce_on_answer(qa_item["uncertainty"] or "Limits:", **checks, note_limits=True)
    qa_item["not_read"] = not_read
    if not_read:
        qa_item["uncertainty"] = f"{not_read} {qa_item['uncertainty']}".strip()
    qa_item["grounded"] = checks["cited"]
    qa_item["citation_scope"] = "prompt"
    if dropped:
        qa_item["corrections"].append("Removed references outside the evidence supplied for this answer.")
    if failover_warnings:
        qa_item["uncertainty"] = f"{qa_item['uncertainty']} {' '.join(failover_warnings)}".strip()[:800]
    if not checks["cited"] and ev_full:
        qa_item["answer"] = "Not backed by stored evidence: this answer names no valid source, so do not rely on it. " + qa_item["answer"]
    # Written by code. The model's answer may sound safer than the case is.
    qa_item["all_clear"] = short_answer(store, store.get_case(case_id) or case)
    store.mutate_case(case_id, lambda now: {"data": {**now["data"], "qa": [*(now["data"].get("qa") or []), qa_item][-50:]}})
    store.audit(actor, "case.asked", "case", case_id, {
        "qa_id": qa_item["id"], "question": question[:200], "citations": qa_item["citations"], "dropped_citations": dropped[:10],
        "provider": qa_item.get("provider"), "model": qa_item.get("model"), "warnings": failover_warnings,
    })
    return {"qa": qa_item, "all_clear": qa_item["all_clear"], "dropped_citations": dropped}


# --------------------------------------------------------------- coverage rows
def _coverage_rows_for_case(store: Store, case: dict[str, Any]) -> list[dict[str, Any]]:
    data = case.get("data") or {}
    rows = data.get("coverage_rows")
    if isinstance(rows, list) and rows:
        return recheck([r for r in rows if isinstance(r, dict)], data.get("source_checks") or {}, data)
    # The queries were made for the question of the run, which may have changed since.
    return recheck(derive_coverage_rows(data.get("findings") or [], data.get("coverage_gaps") or [], hypotheses=data.get("hypotheses") or [],
                                evidence=store.list_evidence(case["id"], include_rows=True), checks=data.get("source_checks") or {},
                                        question=(data.get("assurance") or {}).get("question") or data), data.get("source_checks") or {}, data)


def case_coverage(store: Store, case_id: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    rows = _coverage_rows_for_case(store, case)
    return {"case_id": case_id, "rows": rows, "counts": coverage_counts(rows), "generated_at": utcnow()}


def set_case_coverage(store: Store, case_id: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise ServiceError("Case not found.", 404)
    if case["status"] == "closed":
        raise case_closed()
    raw_rows = body.get("rows")
    if not isinstance(raw_rows, list):
        raise ServiceError("rows must be a list.")
    if len(raw_rows) > 300:
        raise ServiceError("Too many coverage rows (maximum 300).")
    valid_ids = {e["id"] for e in store.list_evidence(case_id, include_rows=False)}
    now = utcnow()
    before = {(r["technique"], r["data_source"].lower()): r for r in _coverage_rows_for_case(store, case)}
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for i, raw in enumerate(raw_rows):
        if not isinstance(raw, dict):
            raise ServiceError(f"Row {i + 1} must be an object.")
        technique = current(raw.get("technique"))[:20]
        data_source = str(raw.get("data_source") or "").strip()[:120]
        if not technique and not data_source:
            raise ServiceError(f"Row {i + 1} needs a technique or data_source.")
        status = str(raw.get("status") or "").strip().lower()
        if status not in COVERAGE_STATUSES:
            raise ServiceError(f"Row {i + 1}: status must be one of: {', '.join(COVERAGE_STATUSES)}.")
        reason = str(raw.get("reason") or "").strip()[:500]
        if status in ("waived", "blind") and not reason:
            raise ServiceError(f"Row {i + 1}: a reason is required for status '{status}'.")
        ev_raw = raw.get("evidence_ids") or []
        if not isinstance(ev_raw, list):
            raise ServiceError(f"Row {i + 1}: evidence_ids must be a list.")
        ev_ids = [str(x) for x in ev_raw][:20]
        unknown = [x for x in ev_ids if x not in valid_ids]
        if unknown:
            raise ServiceError(f"Row {i + 1}: unknown evidence id(s): {', '.join(unknown[:5])}.")
        key = (technique, data_source.lower())
        if key in seen:
            raise ServiceError(f"Row {i + 1}: there is already a row for {technique or 'all techniques'} and {data_source or 'any source'}. An old technique number counts as its new one.")
        seen.add(key)
        old = before.get(key)
        if old and old["status"] == status and old["reason"] == reason and old["evidence_ids"] == ev_ids:
            # Saving the table does not turn untouched rows into a person's decision.
            rows.append(old)
            continue
        rows.append({
            "technique": technique, "data_source": data_source, "status": status, "reason": reason,
            "evidence_ids": ev_ids, "source": "manual", "updated_at": now, "updated_by": actor, "scope": scope_snapshot(case["data"]),
        })
    store.update_case(case_id, data_patch={"coverage_rows": rows})
    rows = recheck(rows, (case.get("data") or {}).get("source_checks") or {}, case.get("data") or {})  # as the page shows them; the note is worked out, not stored
    counts = coverage_counts(rows)
    store.audit(actor, "coverage.updated", "case", case_id, {"counts": counts})
    return {"case_id": case_id, "rows": rows, "counts": counts, "generated_at": utcnow()}


def workspace_coverage(store: Store) -> dict[str, Any]:
    cases = store.list_cases(limit=-1)
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    all_rows: list[dict[str, Any]] = []
    for case in cases:
        for r in _coverage_rows_for_case(store, case):
            status = r.get("status") if r.get("status") in COVERAGE_STATUSES else "partial"
            technique = current(r.get("technique"))
            data_source = str(r.get("data_source") or "")
            key = (technique, data_source.lower())
            g = groups.setdefault(key, {
                "technique": technique, "data_source": data_source,
                "statuses": {s: 0 for s in COVERAGE_STATUSES},
                "cases": [],
            })
            g["statuses"][status] += 1
            g["cases"].append({
                "case_id": case["id"], "title": case["title"], "kind": case["kind"],
                "status": status, "reason": r.get("reason") or "", "conflict": r.get("conflict") or "",
            })
            all_rows.append({"status": status, "conflict": r.get("conflict")})
    out_rows = []
    for g in groups.values():
        present = [s for s, n in g["statuses"].items() if n > 0]
        g["status"] = present[0] if len(present) == 1 else "mixed"
        out_rows.append(g)
    out_rows.sort(key=lambda r: (r["technique"] or "zzz", r["data_source"].lower()))
    return {"rows": out_rows, "counts": coverage_counts(all_rows), "covered_not_confirmed": sum(bool(r["conflict"]) for r in all_rows), "generated_at": utcnow()}


# --------------------------------------------------------------- templates
def validate_template_payload(body: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
    existing = existing or {}
    name = str(body.get("name", existing.get("name", "")) or "").strip()[:120]
    if not name:
        raise ServiceError("Template name is required.")
    kind = str(body.get("kind", existing.get("kind", "hunt")) or "hunt").strip().lower()
    if kind not in ("hunt", "incident"):
        raise ServiceError("Template kind must be 'hunt' or 'incident'.")
    description = str(body.get("description", existing.get("description", "")) or "").strip()[:1000]
    data = body.get("data", existing.get("data", {}))
    if not isinstance(data, dict):
        raise ServiceError("Template data must be an object.")
    if len(json.dumps(data, default=str)) > 20000:
        raise ServiceError("Template data is too large (maximum 20 KB).")
    if kind == "hunt":
        missing = [f for f in ("hypothesis", "disproving_condition", "asset_scope") if not str(data.get(f) or "").strip()]
        if missing:
            raise ServiceError("Hunt template needs data." + ", data.".join(missing) + ".")
        errors = hypothesis_standard_errors({k: data.get(k) for k in ("hypothesis", "disproving_condition", "asset_scope")})
        if errors:
            raise ServiceError(" ".join(errors))
    else:
        if not (str(data.get("alert_source") or "").strip() or str(data.get("description") or "").strip()):
            raise ServiceError("Incident template needs data.alert_source or data.description.")
    return {"name": name, "kind": kind, "description": description, "data": data}
