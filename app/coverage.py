"""ATT&CK / data-source coverage rows derived from analysis and editable by analysts."""
from __future__ import annotations

import re
from typing import Any

from .assurance import has_data, reads_telemetry, self_limit
from .source_checks import proven

from .attack import current

COVERAGE_STATUSES = ("covered", "partial", "blind", "waived")


def _key(technique: Any, data_source: Any) -> tuple[str, str]:
    return (current(technique), str(data_source or "").strip())


# What an open check means. The labels in source_checks are written for a check that passed.
_OPEN = {"source": "Volk could not check the log source", "case": "upper and lower case may hide events", "query": "Volk does not understand the whole query",
         "receiving": "the source may not have received events the whole time", "fields": "a filtered field may hold no data",
         "scope": "not every host in scope was found in the source", "complete": "the search was not complete"}


_NEEDS_TEST = "no recorded known-event test shows this query can find the behaviour"


def _tests_passed(entry: Any) -> bool:
    tests = entry.get("tests") if isinstance(entry, dict) else None
    return any(isinstance(t, dict) and t.get("found") is True for t in tests or [])


def _unproven(entry: Any) -> str:
    """Why the log source of a query may not show the technique. Returned rows alone prove nothing: they can come from one host or miss a field."""
    checks = [c for c in entry["checks"] if isinstance(c, dict)] if isinstance(entry, dict) and isinstance(entry.get("checks"), list) else []
    if not checks:
        return "its log source was not checked"
    failed = [c for c in checks if c.get("status") != "pass"]
    # The assessment looks at these two elsewhere. Rows from the first versions of Volk were stored without that.
    if proven({"checks": checks}) and not any(c.get("name") in ("source", "complete") for c in failed):
        if not _tests_passed(entry):
            return _NEEDS_TEST
        return ""
    return ", ".join(dict.fromkeys(_OPEN.get(str(c.get("name")), "a check of its log source did not pass") for c in failed)) or "not every check of its log source ran"


_SCOPE = {"asset_scope": "hosts", "affected_assets": "hosts", "affected_identities": "identities", "time_range": "period",
          "scope_notes": "scope notes", "hypothesis": "hypothesis", "technique_ids": "techniques"}


def _scope_value(question: dict[str, Any], key: str) -> Any:
    raw = question.get(key)
    if key in ("affected_assets", "affected_identities", "technique_ids"):
        if isinstance(raw, list):
            return sorted({str(x).strip() for x in raw if str(x).strip()})
        if isinstance(raw, str) and raw.strip():
            return sorted({x.strip() for x in re.split(r"[,;\n]", raw) if x.strip()})
        return []
    return str(raw or "").strip()


def _scope_of(question: dict[str, Any]) -> dict[str, Any]:
    return {k: _scope_value(question, k) for k in _SCOPE}


def scope_snapshot(question: dict[str, Any]) -> dict[str, Any]:
    """The scope a row of coverage belongs to, including the identity population and search purpose."""
    return _scope_of(question)


def _outdated(row: dict[str, Any], question: dict[str, Any] | None) -> str:
    """Coverage of one computer in 7 days says nothing about ten computers in 30 days."""
    if question is None or not isinstance(row.get("scope"), dict):
        return ""
    scope = row["scope"]
    changed = list(dict.fromkeys(label for k, label in _SCOPE.items() if k in scope and scope[k] != _scope_value(question, k)))
    missing = [label for k, label in _SCOPE.items() if k not in scope]
    parts = []
    if changed:
        parts.append(f"the {' and '.join(changed)} changed since")
    if missing:
        parts.append(f"the {' and '.join(missing)} {'was' if len(missing) == 1 else 'were'} not recorded for it")
    return "it was checked for the earlier scope, and " + "; ".join(parts) if parts else ""


def recheck(rows: list[dict[str, Any]], checks: Any, question: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Rows stored by an older version may say "covered" although the log source was never proven.

    A person's decision stays, but whoever reads it also sees that Volk's checks do not confirm it.
    """
    out, checks = [], checks if isinstance(checks, dict) else {}
    for r in rows:
        if r.get("status") == "covered" and r.get("source") == "analysis":
            why = sorted({w for eid in r.get("evidence_ids") or [""] if (w := _unproven(checks.get(eid)))}) + ([old] if (old := _outdated(r, question)) else [])
            if why:
                r = {**r, "status": "partial", "reason": f"The queries returned data, but {'; '.join(why)}."}
        elif r.get("status") == "covered":
            why = sorted({w for eid in r.get("evidence_ids") or [] if (w := _unproven(checks.get(eid)))}) if r.get("evidence_ids") else ["no evidence was named"]
            why += [old] if (old := _outdated(r, question)) else []
            r = {**r, "conflict": f"Covered (set by {r.get('updated_by') or 'a person'}). Volk's checks do not confirm this: {'; '.join(why)}." if why else ""}
        out.append(r)
    return out


def _query_status(ev: dict[str, Any], checks: dict[str, Any]) -> tuple[str, str]:
    """What one stored query proves about its data source."""
    if not reads_telemetry(ev.get("query_text")):
        return "partial", "the query read no telemetry"
    if (ev.get("metadata") or {}).get("complete") is False:
        return "partial", "the search was incomplete"
    if not has_data(ev):
        return "partial", "it returned no data, so the source may not be working"
    if self_limit(ev.get("query_text"), max(int(ev.get("row_count") or 0), len(ev.get("rows") or []))) is not None:
        return "partial", "it stopped at its own row limit"
    entry = checks.get(ev.get("id") or "")
    if why := _unproven(entry):
        return "partial", why
    return "covered", "it completed, returned data, passed the checks of its log source and found the recorded known-event test"


def derive_coverage_rows(findings: list[dict[str, Any]] | None, gaps: list[dict[str, Any]] | None,
                         existing: list[dict[str, Any]] | None = None, *, now: str = "",
                         evidence: list[dict[str, Any]] | None = None, hypotheses: list[dict[str, Any]] | None = None,
                         checks: dict[str, Any] | None = None, question: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Coverage per technique and data source, worked out from the queries that ran.

    A finding that names a technique proves nothing about coverage. Only a complete query
    that returned data from a source, whose log source passed Volk's checks, and that found a recorded
    known-event test counts as "covered". Rows an analyst set by hand win; all others are worked out again on every run.
    """
    if not now:
        from .security import utcnow
        now = utcnow()
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for r in existing or []:
        if not isinstance(r, dict) or str(r.get("source") or "manual") != "manual":
            continue
        key = _key(r.get("technique"), r.get("data_source"))
        if not key[0] and not key[1]:
            continue
        if key in rows and (r.get("status") == "covered" or rows[key]["status"] != "covered"):
            continue  # an old and a new number for the same technique: "covered" never wins
        rows[key] = {
            "technique": key[0], "data_source": key[1],
            "status": r.get("status") if r.get("status") in COVERAGE_STATUSES else "partial",
            "reason": str(r.get("reason") or "")[:500],
            "evidence_ids": [str(x) for x in (r.get("evidence_ids") or [])][:20],
            "source": "manual", "updated_at": r.get("updated_at") or now, "updated_by": r.get("updated_by") or "", **({"scope": r["scope"]} if isinstance(r.get("scope"), dict) else {}),
        }

    def seed(technique: str, data_source: str, status: str, reason: str, evidence_ids: list[str]) -> None:
        key = _key(technique, data_source)
        if key in rows or not any(key):
            return
        rows[key] = {
            "technique": key[0], "data_source": key[1], "status": status,
            "reason": reason[:500], "evidence_ids": [str(x) for x in evidence_ids][:20],
            "source": "analysis", "updated_at": now, "updated_by": "workflow", **({"scope": scope_snapshot(question)} if question is not None else {}),
        }

    queries = {e["id"]: e for e in evidence or [] if e.get("kind") == "query"}
    tested: dict[str, set[str]] = {}
    planned: dict[str, set[str]] = {}  # techniques of the hypothesis that planned each query
    attributed: dict[str, set[str]] = {}  # techniques of findings citing each query

    def names(raw: Any) -> set[str]:
        return {str(t).strip().upper() for t in raw or [] if str(t).strip()}

    for h in hypotheses or []:
        if isinstance(h, dict):
            techniques = names(h.get("technique_ids"))
            ids = {eid for eid, e in queries.items() if h.get("id") and (e.get("params") or {}).get("hypothesis_id") == h["id"]}
            for eid in ids:
                planned.setdefault(eid, set()).update(techniques)
            for t in techniques:
                tested.setdefault(t, set()).update(ids)
    for f in findings or []:
        if isinstance(f, dict):
            techniques = names(f.get("technique_ids"))
            ids = {str(x) for x in f.get("evidence_ids") or [] if str(x) in queries}
            for eid in ids:
                attributed.setdefault(eid, set()).update(techniques)
            for t in techniques:
                tested.setdefault(t, set()).update(ids)
    # A search planned for one technique family is dedicated to it. A finding label never narrows a
    # shared search; it can only name a technique alone when no hypothesis planned a different one.
    alone: set[tuple[str, str]] = set()
    for eid, techniques in planned.items():
        if len({x.split(".")[0] for x in techniques}) == 1:
            alone.update((t, eid) for t in techniques)
    for eid, techniques in attributed.items():
        if eid in planned:
            continue
        if len({x.split(".")[0] for x in techniques}) == 1:
            alone.update((t, eid) for t in techniques)
    for tech, ids in tested.items():
        by_source: dict[str, list[str]] = {}
        for eid in sorted(ids):
            by_source.setdefault(str(queries[eid].get("source") or "Unknown data source"), []).append(eid)
        if not by_source:
            seed(tech, "Any data source", "blind", "No query in this case tested this technique.", [])
        for source, eids in by_source.items():
            results = [_query_status(queries[eid], checks or {}) for eid in eids]
            weak = sorted({why for status, why in results if status != "covered"} | {"it was made for several techniques, and Volk cannot tell which of them it tested" for eid in eids if (tech, eid) not in alone})
            reason = f"{len(eids)} quer{'y' if len(eids) == 1 else 'ies'} tested this: " + ("; ".join(weak) if weak else "every one completed, returned data, passed the checks of its log source and found the recorded known-event test") + "."
            seed(tech, source, "partial" if weak else "covered", reason, eids)
    for g in gaps or []:
        if not isinstance(g, dict):
            continue
        ds = str(g.get("data_source") or "Unknown data source").strip()[:120]
        gap = str(g.get("gap") or "").strip()
        impact = str(g.get("impact") or "").strip()
        seed("", ds, "blind", (gap + (" Impact: " + impact if impact else ""))[:500], [])
    return sorted(rows.values(), key=lambda r: (r["technique"] or "zzz", r["data_source"].lower()))


def coverage_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = {s: 0 for s in COVERAGE_STATUSES}
    for r in rows or []:
        st = r.get("status")
        if st in counts:
            counts[st] += 1
    counts["total"] = len(rows or [])
    return counts
