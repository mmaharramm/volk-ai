"""Closing and reopening a case. The analyst who investigated decides, and Volk shows what is still open.

Only requests of a person reach this module (see main.py). No tool, skill or model output can close, reopen or approve anything.
"""
from __future__ import annotations

from typing import Any

from .assurance import CLEAR_OUTCOMES, statement
from .coverage import recheck
from .methodology import OUTCOMES
from .users import ANONYMOUS

MOST = 5  # sentences before closing; the rest is counted


def _named(titles: list[str]) -> str:
    return "; ".join(titles[:3]) + (f" and {len(titles) - 3} more" if len(titles) > 3 else "")


def open_points(case: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """What is still open, for the person who is about to close. It informs and never blocks.

    The sentences are those of the assessment, so nobody reads one fact in two wordings.
    """
    data = case.get("data") or {}
    said = statement(case, evidence)
    undecided = [str(f.get("title") or "untitled") for f in data.get("findings") or [] if isinstance(f, dict) and not f.get("human_disposition") and not f.get("handed_to")
                 and (f.get("status") or f.get("ai_status")) != "ruled_out"]
    points = [(f"{len(undecided)} finding{' has' if len(undecided) == 1 else 's have'} no decision yet: {_named(undecided)}.", "findings")] if undecided else []
    if not evidence:
        points.append(("No evidence is stored in this case.", "evidence"))
    if case.get("kind") == "incident" and not case.get("severity"):
        points.append(("No severity is assigned.", "assessment"))
    searches = ("planned quer", "partly searched", "No telemetry query ran", "The last AI run", "row limit", "Not every matching row")
    hosts = ("hosts in scope", "list of affected assets", "names, so some may be missing")

    def rank(text: str) -> int:
        return 0 if any(x in text for x in searches) else 1 if any(x in text for x in hosts) else 2

    points += [(text, "evidence" if rank(text) == 0 else "assessment") for text in sorted((x["text"] for x in said["main_limitations"]), key=rank)]
    if said["verdict"] == "unchecked" and not said["main_limitations"]:
        points.append((said["headline"], "assessment"))
    rows = recheck([r for r in data.get("coverage_rows") or [] if isinstance(r, dict)], data.get("source_checks") or {}, data)
    if n := len({str(r.get("technique") or "") for r in rows if r.get("conflict") or r.get("status") != "covered"}):
        points.append((f"Coverage of {n} technique{'' if n == 1 else 's'} is not confirmed.", "coverage"))
    points = list(dict(points).items())  # each sentence once
    return {"points": [{"text": text, "target": target} for text, target in points[:MOST]], "more": max(0, len(points) - MOST)}


def outcome_label(case: dict[str, Any], missing: str = "Pending") -> str:
    """The outcome in words. "Benign" against Volk's checks never looks like a conclusion of Volk, in no list and no export."""
    outcome = case.get("outcome") or ""
    if by_person(case):
        return "Benign, recorded by a person"
    return (OUTCOMES.get(outcome) or {}).get("label") or outcome or missing


def by_person(case: dict[str, Any]) -> bool:
    """Somebody recorded "benign" although Volk's checks do not support it."""
    return case.get("outcome") in CLEAR_OUTCOMES and bool((case.get("data") or {}).get("outcome_override"))


def last_closure(data: dict[str, Any]) -> dict[str, Any] | None:
    """How the case was closed. Older versions stored it with the review that they asked for."""
    if isinstance(data.get("closure"), dict):
        return data["closure"]
    old = data.get("peer_review")
    if isinstance(old, dict) and old.get("decision") in ("approved", "approved_with_changes") and not data.get("earlier_closures"):
        return {"by": old.get("recorded_by") or old.get("reviewer") or "", "at": old.get("reviewed_at") or "", "reason": old.get("note") or ""}
    return None


def closure_notes(case: dict[str, Any]) -> list[str]:
    """Who closed and reopened the case, when and why, as sentences for reports."""
    data = case.get("data") or {}
    when = lambda at: str(at or "")[:16].replace("T", " ") + " UTC"  # noqa: E731
    who = lambda name: f" by {name}" if name and name != ANONYMOUS else ""  # noqa: E731  without accounts nobody is named
    why = lambda text: f" Reason: {str(text).strip()}" if str(text or "").strip() else ""  # noqa: E731
    out = [f"Reopened{who(c.get('reopened_by'))} on {when(c.get('reopened_at'))}.{why(c.get('reopen_reason'))}"
           for c in data.get("earlier_closures") or [] if isinstance(c, dict)]
    if case.get("status") == "closed" and (last := last_closure(data)):
        out.append(f"Closed{who(last.get('by'))} on {when(last.get('at'))}.{why(last.get('reason'))}")
    return out
