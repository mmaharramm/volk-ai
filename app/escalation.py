"""From a hunt to an incident: what an analyst needs to choose a severity, and a copy whose references all point to itself."""
from __future__ import annotations

import re
from typing import Any

from .assurance import DISMISSED, alarms, statement, unexplained

RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
UNKNOWN = "Volk doesn't know how important these computers are to you."
SHOWN = 20
# These fields say where a copy came from, so they keep the number of the original.
ORIGIN = {"copied_from", "source_case", "source_hunt_id", "decided_in"}
_ID = re.compile(r"\b(?:EV|FND)-[A-Za-z0-9][A-Za-z0-9\-]*")
# Numbers that a model invented and Volk removed. They are named so that people can read about it.
_REMOVED = {"removed_citations", "dropped_citations"}


def _status(f: dict[str, Any]) -> str:
    return str(f.get("status") or f.get("ai_status") or "")


def _ordered(names: set[str]) -> list[str]:
    spelled = {n.strip().lower(): n.strip() for n in sorted({str(n).strip() for n in names if str(n).strip()}, reverse=True)}  # FIN-02 and fin-02 are one computer; capitals win
    return [spelled[k] for k in sorted(spelled)]


def _some(names: set[str]) -> dict[str, Any]:
    ordered = _ordered(names)
    return {"names": ordered[:SHOWN], "total": len(ordered)}


def scope_entities(case: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """The complete computer and user scope from open findings and unexplained alarms, with provenance."""
    data = case.get("data") or {}
    findings = [f for f in data.get("findings") or [] if isinstance(f, dict) and _status(f) != "ruled_out" and f.get("human_disposition") not in DISMISSED]
    signs = [a for a in unexplained(data, alarms(evidence)) if a["kind"] == "attack"]
    bucket: dict[str, dict[str, Any]] = {"assets": {}, "identities": {}}
    confirmed: dict[str, set[str]] = {"assets": set(), "identities": set()}

    def add(field: str, value: Any, ref: dict[str, Any], is_confirmed: bool) -> None:
        name = str(value or "").strip()
        if not name:
            return
        key = name.lower()
        item = bucket[field].setdefault(key, {"names": [], "refs": []})
        item["names"].append(name)
        if ref not in item["refs"]:
            item["refs"].append(ref)
        if is_confirmed:
            confirmed[field].add(key)

    for f in findings:
        is_confirmed = _status(f) == "confirmed" or f.get("human_disposition") == "true_positive"
        ref = {"kind": "finding", "finding_id": str(f.get("finding_id") or f.get("id") or ""), "title": str(f.get("title") or ""),
               "severity": str(f.get("severity") or ""), "status": _status(f), "evidence_ids": [str(x) for x in f.get("evidence_ids") or []]}
        for e in f.get("entities") or []:
            if not isinstance(e, dict) or e.get("type") not in ("host", "user"):
                continue
            add("assets" if e.get("type") == "host" else "identities", e.get("value"), ref, is_confirmed)
    for a in signs:
        ref = {"kind": "unexplained_attack", "evidence_id": str(a.get("id") or ""), "match": str(a.get("match") or ""), "text": str(a.get("text") or "")[:500]}
        for h in a.get("hosts") or []:
            add("assets", h, ref, False)

    out: dict[str, Any] = {}
    for field in ("assets", "identities"):
        names = _ordered({n for item in bucket[field].values() for n in item["names"]})
        canonical = {n.lower(): n for n in names}
        provenance = {canonical[key]: item["refs"] for key, item in sorted(bucket[field].items()) if key in canonical}
        out[field] = names
        out["confirmed_" + field] = [canonical[k] for k in sorted(confirmed[field]) if k in canonical]
        out["candidate_" + field] = [n for n in names if n.lower() not in confirmed[field]]
        out["provenance_" + field] = provenance
    return out


def context(case: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """The facts for choosing a severity. The suggestion follows from findings and attack signs that nobody has explained."""
    data = case.get("data") or {}
    findings = [f for f in data.get("findings") or [] if isinstance(f, dict) and _status(f) != "ruled_out" and f.get("human_disposition") not in DISMISSED]
    alarm = alarms(evidence)
    signs = [a for a in unexplained(data, alarm) if a["kind"] == "attack"]
    counted = [f for f in findings if f.get("severity") in RANK and (_status(f) in ("confirmed", "suspected") or f.get("human_disposition") == "true_positive")]
    top = max(counted, key=lambda f: RANK[f["severity"]], default=None)
    suggested, why = (top["severity"], f"The most severe open finding is '{top.get('title')}' ({top['severity']}).") if top else (None, "No open finding is confirmed or suspected, so Volk suggests no severity.")
    if suggested == "info":  # an incident starts at low
        suggested = "low"
    if signs and RANK.get(suggested or "", -1) < RANK["high"]:
        suggested, why = "high", "The evidence contains signs of a known attack that nobody has explained."
    scope = scope_entities(case, evidence)
    not_seen = statement(case, evidence, alarm)["not_seen"]
    not_seen = [x for x in not_seen if x not in {a["text"] for a in signs}]
    ordered = sorted(findings, key=lambda f: -RANK.get(str(f.get("severity")), 0))
    return {
        "suggested": suggested, "why": why, "unknown": UNKNOWN,
        "findings": [{"title": f.get("title") or "", "severity": f.get("severity") or "", "status": _status(f)} for f in ordered[:SHOWN]], "findings_total": len(ordered),
        "attack_signs": [a["text"] for a in signs[:SHOWN]], "attack_signs_total": len(signs),
        "computers": _some(set(scope["assets"])), "users": _some(set(scope["identities"])),
        "confirmed": {"computers": _some(set(scope["confirmed_assets"])), "users": _some(set(scope["confirmed_identities"]))},
        "candidates": {"computers": _some(set(scope["candidate_assets"])), "users": _some(set(scope["candidate_identities"]))},
        "not_seen": not_seen[:SHOWN], "not_seen_total": len(not_seen),
    }


def renumber(value: Any, numbers: dict[str, str]) -> Any:
    """Replace old numbers with new ones everywhere: in lists, as names of fields and inside sentences."""
    if isinstance(value, dict):
        return {renumber(k, numbers): v if k in ORIGIN else renumber(v, numbers) for k, v in value.items()}
    if isinstance(value, list):
        return [renumber(v, numbers) for v in value]
    if isinstance(value, str):
        return numbers.get(value) or _ID.sub(lambda m: numbers.get(m.group(), m.group()), value)
    return value


def references(value: Any, field: str = "") -> set[str]:
    """Evidence numbers used as references. Sentences are left out, because a person may write about another case."""
    if isinstance(value, dict):
        found: set[str] = set()
        for k, v in value.items():
            if field == "source_checks":
                found.add(str(k))
            if k not in ORIGIN and k not in _REMOVED:
                found |= references(v, str(k))
        return found
    if isinstance(value, list):
        return set().union(*(references(v, field) for v in value)) if value else set()
    if isinstance(value, str) and value and (field.endswith(("evidence_id", "evidence_ids", "evidence_refs", "citations")) or field == "recheck_of"):
        return {value}
    return set()
