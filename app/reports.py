"""Audience-specific report building and Markdown export.

Reports are deterministic projections of the case graph. The narrative fields
(executive_summary, technical_summary, customer_notice) may come from a model,
but findings, evidence references, detections and gaps are rendered by code so
that audience filtering and citation checks cannot be prompt-escalated away.
"""
from __future__ import annotations

import json
import re
from typing import Any

from . import assurance
from .coverage import recheck
from .hiding import hide
from .iocs import defang, defang_text, is_ipv6
from .methodology import (
    AUDIENCE_HIDES_QUERY_SYNTAX,
    AUDIENCE_HIDES_TECHNIQUE_IDS,
    AUDIENCES,
    DETECTION_OUTPUT_TYPES,
    FINDING_STATUSES,
    OUTCOMES,
    SEVERITIES,
    phase_info,
)
from .security import utcnow
from .words import word_count
from .closing import closure_notes, outcome_label


RUN_OUTCOME_NOTES = {
    "complete": "All planned stages produced usable output and evidence was collected.",
    "partial": "Some queries failed, were blocked, returned nothing or were only partly searched, or the harness corrected a conclusion the evidence could not support. Treat completeness as limited.",
    "no_data": "No data came back (no evidence, or only queries that returned no rows); analysis and report generation were skipped. This is not a 'no findings' result.",
    "invalid_model_output": "A model stage returned empty or unusable output. Missing analysis or report content was not replaced with a default.",
    "budget_reached": "A token budget was reached before the run finished; results are incomplete.",
    "cancelled": "The run was cancelled by the operator; collected evidence is kept.",
    "interrupted": "The server restarted while the run was in progress; results may be incomplete.",
    "running": "A run is in progress, or it was interrupted. Results may be incomplete.",
    "error": "The run failed before completion; results may be incomplete.",
}


def _defang_value(value: str) -> str:
    s = str(value)
    if "://" in s or any(c.isdigit() for c in s[:3]) or is_ipv6(s):
        return defang(s)
    return s


def sanitize_citations(obj: Any, valid_ids: set[str]) -> tuple[Any, list[str]]:
    """Recursively remove evidence IDs that do not exist; return (clean, removed)."""
    removed: list[str] = []

    def walk(value: Any, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {k: walk(v, k) for k, v in value.items()}
        if isinstance(value, list):
            if key in ("evidence_ids", "evidence_refs"):
                out = []
                for item in value:
                    if isinstance(item, str) and item in valid_ids:
                        out.append(item)
                    else:
                        removed.append(str(item))
                return out
            return [walk(v, None) for v in value]
        return value

    return walk(obj), removed


def build_report_payload(case: dict[str, Any], evidence: list[dict[str, Any]], detections: list[dict[str, Any]], audience: str) -> dict[str, Any]:
    audience = audience if audience in AUDIENCES else "analyst"
    data = case.get("data") or {}
    report = data.get("report") or {}
    hide_queries = audience in AUDIENCE_HIDES_QUERY_SYNTAX
    hide_tecnique_ids = audience in AUDIENCE_HIDES_TECHNIQUE_IDS
    findings_all = data.get("findings") or []
    findings = []
    for f in findings_all:
        findings.append({
            "id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"), "confidence": f.get("confidence"),
            "status": f.get("status"), "open": bool(assurance.open_findings([f])), "decided": bool(f.get("human_disposition")), "recorded_by": f.get("recorded_by") or "",
            "summary": f.get("summary") if audience != "executive" else "",
            "technique_ids": [] if hide_tecnique_ids else (f.get("technique_ids") or []),
            "evidence_ids": [] if audience == "executive" else (f.get("evidence_ids") or []),
            "counter_evidence_ids": [] if audience == "executive" else (f.get("counter_evidence_ids") or []),
            "confidence_rationale": "" if audience == "executive" else (f.get("confidence_rationale") or ""),
            "alternative_explanations": [] if audience == "executive" else (f.get("alternative_explanations") or []),
            "evidence_quotes": [] if audience == "executive" else (f.get("evidence_quotes") or []),
            "iocs": [] if hide_queries else [defang(i.get("value", "")) for i in (f.get("iocs") or [])],
        })
    timeline = [] if audience == "executive" else [
        {**t, "evidence_ids": [] if audience == "manager" else (t.get("evidence_ids") or [])}
        for t in (data.get("timeline") or [])
    ]
    # Remove raw evidence/query details for manager/executive.
    ev_summary = []
    if audience in ("analyst", "lead"):
        for e in evidence:
            ev_summary.append({
                "id": e["id"], "title": e.get("title"), "kind": e.get("kind"), "source": e.get("source"),
                "row_count": e.get("row_count"), "result_hash": e.get("result_hash"), "executed_at": e.get("executed_at"),
                "evidence_ids": [e["id"]],
            })
    out_detections = []
    for d in detections:
        out_detections.append({
            "id": d["id"], "title": d.get("title"), "type": d.get("type"),
            "type_label": (DETECTION_OUTPUT_TYPES.get(d.get("type"), {}) or {}).get("label", d.get("type")),
            "target_platform": d.get("target_platform"), "status": d.get("status"),
            "summary": d.get("summary"),
            "rule_text": "" if hide_queries else d.get("rule_text"),
        })
    clear = assessment(case, evidence, audience)
    by_code = report.get("generated_by") == "code"
    summary = _summary(case, evidence, clear) + (f" {_counts(findings_all, evidence)}" if by_code else "")
    severity, from_findings = case.get("severity") or "", ""
    if not severity and case.get("status") == "open" and (rated := [f["severity"] for f in assurance.open_findings(findings_all) if f.get("severity") in _RANK]):
        severity, from_findings = min(rated, key=_RANK.get), " (from findings)"
    stale = _decided_since(report, findings_all)
    affected = list(dict.fromkeys(h for f in assurance.open_findings(findings_all) for h in _affected(f)))
    out = {
        "audience": audience,
        "audience_label": AUDIENCES[audience]["label"],
        "generated_at": utcnow(),
        "case_id": case["id"],
        "kind": case["kind"],
        "title": case["title"],
        "phase": case.get("phase"),
        "phase_label": (phase_info(case["kind"], case.get("phase") or "") or {}).get("label", case.get("phase")),
        "status": case.get("status"),
        "severity": case.get("severity"),
        "severity_label": SEVERITIES.get(severity, severity or "Unassigned") + from_findings,
        "outcome": case.get("outcome") or (data.get("outcome_recommendation")),
        "outcome_label": outcome_label(case, "Pending human decision"),
        "executive_summary": summary, "ai_description": "" if by_code else report.get("executive_summary") or "", "affected": affected,
        "ai_description_source": _described_by(clear, stale=stale), "ai_text_outdated": stale, "response_actions": _actions(data, clear),
        "technical_summary": report.get("technical_summary") or _fallback_technical(case, data),
        "customer_notice": report.get("customer_notice") or "",
        "root_cause": "" if audience == "executive" else data.get("root_cause", ""),
        "impact": data.get("impact", ""),
        "findings": findings,
        "timeline": timeline,
        "evidence": ev_summary,
        "detections": out_detections,
        "coverage_gaps": data.get("coverage_gaps") or [],
        "coverage_conflicts": [f"{r.get('technique') or 'All techniques'}, {r.get('data_source') or 'any source'}: {r['conflict']}"
                               for r in recheck([r for r in data.get("coverage_rows") or [] if isinstance(r, dict)], data.get("source_checks") or {}, data) if r.get("conflict")],
        "new_hypotheses": data.get("new_hypotheses") or [],
        "recommendations": report.get("recommendations") or [],
        "next_steps": report.get("next_steps") or (data.get("new_hypotheses") or [])[:3],
        "response_plan": data.get("response_plan") if audience in ("analyst", "lead", "manager") else None,
        "queries": [
            {"title": q.get("title"), "language": q.get("language"), "query": q.get("query"), "rationale": q.get("rationale"),
             "row_count": q.get("row_count"), "evidence_id": q.get("evidence_id")}
            for q in (data.get("queries") or [])
        ] if audience == "analyst" else [],
        "can_see_query_syntax": not hide_queries,
        "can_see_technique_ids": not hide_tecnique_ids,
        "closure_notes": closure_notes(case),
        "outcome_override": data.get("outcome_override") or None,
        "all_clear": clear,
        "report_generated_at": report.get("generated_at"),
        "run_outcome": data.get("last_run_outcome") or "",
        "run_outcome_note": RUN_OUTCOME_NOTES.get(data.get("last_run_outcome") or "", ""),
    }
    if (gone := data.get("outcome_withdrawn")) and not case.get("outcome"):
        # The stored text was written for an outcome that no longer stands.
        notice = f"The earlier outcome of this case was withdrawn on {str(gone.get('at'))[:16].replace('T', ' ')} UTC and no new one is recorded. Do not rely on earlier statements that no threat was found."
        out.update(outcome=None, outcome_withdrawn=gone, executive_summary=f"{notice} Reason: {gone.get('reason')}", ai_description="", impact="", response_actions=[], technical_summary=notice,
                   customer_notice="The investigation is open again. There is no conclusion yet." if out["customer_notice"] else "", recommendations=[], next_steps=["Resolve the reason for the withdrawal and record a new outcome."])
    out = hide(out)  # reports leave Volk; the stored evidence keeps the value
    out["management"] = management_report(out)
    return out


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _counts(findings: list[dict[str, Any]], evidence: list[dict[str, Any]]) -> str:
    """For a report without AI text. Counted when it is read, because work on the case goes on after it was written."""
    count = lambda n, one, many: f"{n} {one if n == 1 else many}"  # noqa: E731
    searches = [e for e in evidence if e.get("kind") == "query"]
    return (f"{count(len(searches), 'search', 'searches')} and {count(len(evidence) - len(searches), 'other evidence record', 'other evidence records')} are stored in this case. "
            f"{count(len(findings), 'finding is recorded', 'findings are recorded')}, {len(assurance.open_findings(findings))} of them open.")


def _decided_since(report: dict[str, Any], findings: list[dict[str, Any]]) -> bool:
    written = str(report.get("generated_at") or "")
    return bool(written) and any(str(f.get(k) or "") > written for f in findings for k in ("recorded_at", "triaged_at"))


def _actions(data: dict[str, Any], clear: dict[str, Any]) -> list[dict[str, str]]:
    """Recommended response actions. Those of the AI count only while the case points to a threat."""
    out = []
    for a in (data.get("response_plan") or {}).get("actions") or []:
        by = "analyst" if isinstance(a, dict) and a.get("source") == "analyst" else "AI"
        if isinstance(a, dict) and a.get("action") and (by == "analyst" or clear["verdict"] == "threat"):
            name = str(a["action"]).replace("_", " ")
            out.append({"text": f"{name[:1].upper()}{name[1:]}" + (f": {a['target']}" if a.get("target") else ""), "by": by})
    return out


def assessment(case: dict[str, Any], evidence: list[dict[str, Any]], audience: str) -> dict[str, Any]:
    """The same answer for every reader. Only the technical detail behind it differs."""
    s = assurance.statement(case, evidence)
    technical = audience in ("analyst", "lead")
    return {**{k: s[k] for k in ("verdict", "label", "headline", "confirmed", "escalated_to", "assessed_through", "not_seen", "main_limitations")}, "points": len(s["not_seen"]),
            "searched": s["searched"] if technical else [], "not_run": s["not_run"] if technical else [],
            "next_steps": s["next_steps"] if technical else [], "missing_queries": s["missing_queries"] if audience == "analyst" else []}


def _named(f: dict[str, Any]) -> list[str]:
    return list(dict.fromkeys(str(e["value"]) for e in f.get("entities") or [] if isinstance(e, dict) and e.get("type") == "host" and e.get("value")))


def _affected(f: dict[str, Any]) -> list[str]:
    """The computers a finding is about. An AI finding also names computers it only compared with, so several names say nothing."""
    names = _named(f)
    return names if len(names) == 1 or f.get("source") == "analyst" else []


def _summary(case: dict[str, Any], evidence: list[dict[str, Any]], clear: dict[str, Any]) -> str:
    """Written from stored facts. What a model says about the case stands apart from this and is labelled as such."""
    data = case.get("data") or {}
    still_open = assurance.open_findings([f for f in data.get("findings") or [] if isinstance(f, dict)])
    out = []
    if clear["verdict"] == "threat" and still_open:
        first = min(still_open, key=lambda f: (f.get("human_disposition") != "true_positive", _RANK.get(f.get("severity") or "", 4)))
        some = lambda names: f"{', '.join(names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''}"  # noqa: E731
        hosts, named = _affected(first), _named(first)
        where = f" on {some(hosts)}" if hosts else ""
        out.append(f"{first.get('recorded_by') or 'The AI analysis'} reports a possible threat{where}: {str(first.get('title') or 'untitled').rstrip('.')}.")
        if named and not hosts:
            out.append(f"The finding names {some(named)}. Which of them are affected is not established.")
        if first.get("human_disposition") == "true_positive":
            out.append(f"Confirmed by {first.get('triaged_by') or 'a person'} on {str(first.get('triaged_at') or '')[:10] or 'an unknown date'}.")
        else:
            out.append("Decision pending." if first.get("recorded_by") else "No analyst has confirmed this.")
        if len(still_open) > 1:
            out.append(f"{len(still_open) - 1} more finding{' is' if len(still_open) == 2 else 's are'} open.")
        return " ".join([*out, *_dismissals(data)])
    if searches := [e for e in evidence if e.get("kind") == "query"]:
        sources = list(dict.fromkeys(str(e.get("source")) for e in searches if e.get("source")))
        out.append(f"{len(searches)} search{'' if len(searches) == 1 else 'es'} ran{' in ' + ', '.join(sources[:4]) if sources else ''}.")
    return " ".join([*out, clear["headline"], *(["No analyst has confirmed this."] if clear["verdict"] == "threat" and not clear["confirmed"] else []), *_dismissals(data)])


def _dismissals(data: dict[str, Any]) -> list[str]:
    gone = [f for f in data.get("findings") or [] if isinstance(f, dict) and f.get("human_disposition") in assurance.DISMISSED]
    if not gone:
        return []
    who = ", ".join(dict.fromkeys(str(f["triaged_by"]) for f in gone if f.get("triaged_by"))) or "a person"
    last = max(str(f.get("triaged_at") or "")[:10] for f in gone)
    return [f"{len(gone)} finding{' was' if len(gone) == 1 else 's were'} dismissed by {who}" + (f"{' on' if len(gone) == 1 else ', last on'} {last}" if last else "") + "."]


def _described_by(clear: dict[str, Any], stale: bool = False) -> str:
    source = "AI description. An analyst confirmed the finding, not every detail in this text." if clear["confirmed"] else "AI description, not confirmed by an analyst."
    return source + (" Written before the latest finding or decision." if stale else "")


def _fallback_technical(case: dict[str, Any], data: dict[str, Any]) -> str:
    return data.get("hypothesis") or data.get("alert_source") or "No technical summary recorded yet."


_PARAGRAPHS = {"executive_summary", "ai_description", "technical_summary", "customer_notice", "root_cause", "impact"}
_CODE = {"query", "rule_text"}


def _plain(text: str) -> str:
    """One line of text that a Markdown viewer shows as written: no headings, links, bold text or HTML."""
    text = " ".join(text.split())
    text = re.sub(r"\\(?=[!-/:-@\[-`{-~])", r"\\\\", text).replace("<", "&lt;")
    text = re.sub(r"[`*|]|(?<![^\W_])_|_(?![^\W_])|\](?=[(\[])|~(?=~)", r"\\\g<0>", text)
    return re.sub(r"^(?=[#>+=:~-])", r"\\", text)


def _safe(value: Any, key: str = "") -> Any:
    """Models and log data wrote most of the payload. None of it may form its own headings or statements in the report."""
    if isinstance(value, dict):
        return {k: _safe(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_safe(v, key) for v in value]
    if not isinstance(value, str) or key in _CODE:
        return value
    value = defang_text(value)
    return "\n".join(_plain(line) for line in value.splitlines()) if key in _PARAGRAPHS else _plain(value)


def _fenced(code: str) -> list[str]:
    """A code block whose fence is longer than any run of backticks inside."""
    fence = "`" * max(3, *(len(m) + 1 for m in re.findall(r"`+", code or "")), 3)
    return [fence, code or "", fence]


_ADDRESS = re.compile(r"\b\d{1,3}(?:(?:\.|\[\.\])\d{1,3}){3}\b|\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b")
_TECHNICAL = [
    (re.compile(r"\b[a-fA-F0-9]{32,128}\b"), "a file hash"),
    (_ADDRESS, "an IP address"),
    (re.compile(r"\s*[\[(]?\b(?:T\d{4}(?:\.\d{3})?|EV-[\w-]+)\b[\])]?"), ""),
]


def _brief(text: Any, sentences: int = 2, words: int = 60, addresses: bool = False) -> str:
    """The first whole sentences without hashes, addresses and technique numbers. A cut sentence could lose its "not"."""
    text = " ".join(str(text or "").split())
    for rule, instead in _TECHNICAL:
        if addresses and instead:  # a person who approves a block has to know what is blocked
            text = rule.sub(lambda m: m.group(0) if len(m.group(0)) < 32 or ":" in m.group(0) else f"{m.group(0)[:12]}…", text)
        else:
            text = rule.sub(instead, text)
    text = defang_text(text)
    kept: list[str] = []
    for sentence in re.split(r"(?<=[.!?؟])\s+|(?<=[。！？।])\s*(?=\S)", text)[:sentences]:
        so_far = " ".join([*kept, sentence])
        if max(len(so_far.split()), word_count(so_far)) > words:
            break
        kept.append(sentence)
    return " ".join(kept) or ("Too long for this page, see the technical report." if text else "")


def plain_title(title: Any) -> str:
    return _brief(title, 3, 60)


def management_report(p: dict[str, Any]) -> dict[str, Any]:
    """One page for people who decide but do not investigate, as finished texts. Page, print and download show these."""
    clear, affected = p["all_clear"], p["affected"]
    told = clear["verdict"] not in ("no", "unchecked")  # without a result, a model's text about the result only misleads
    described = lambda text, n, words: {"source": p["ai_description_source"], "text": _brief(text, n, words)} if told and text else None  # noqa: E731
    waiting = [f for f in p["findings"] if f["open"] and not f["decided"]]
    ov, note = p.get("outcome_override"), ""
    if ov:
        note = f"{ov.get('by')} recorded the case as benign on {str(ov.get('at'))[:10]}. Volk's checks do not support this. Reason given: {_brief(ov.get('note'), 2, 30)}"
    limits = clear["main_limitations"] or [{"text": x, "count": 1} for x in (ov or {}).get("reasons") or []]
    more = sum(x["count"] for x in limits[3:])
    return {
        "title": plain_title(p["title"]),
        "facts": [{"label": k, "value": v} for k, v in (
            ("Assessment", f"{clear['label']}. {clear['headline']}"), ("Severity", p["severity_label"]),
            ("Affected", ", ".join(affected[:3]) + (f" and {len(affected) - 3} more" if len(affected) > 3 else "")),
            ("Status", str(p["status"] or "").capitalize() + (f", assessed through {clear['assessed_through']}" if clear["assessed_through"] else ""))) if v],
        "summary": _brief(p["executive_summary"], 8, 120), "decision_note": note, "closure_note": (p.get("closure_notes") or [""])[-1],
        "impact": None if p["ai_text_outdated"] else described(p.get("impact"), 2, 45),
        "impact_note": "The business impact has not been reassessed since the latest decision." if p["ai_text_outdated"] and p.get("impact") else "",
        "decision_needed": f"Confirm or dismiss: {plain_title(waiting[0]['title']).rstrip('.')}" + (f" and {len(waiting) - 1} more" if len(waiting) > 1 else "") + "." if waiting else "",
        "actions": [{"text": _brief(a["text"], 1, 25, addresses=True), "by": a["by"]} for a in p["response_actions"][:5]], "more_actions": max(0, len(p["response_actions"]) - 5),
        "actions_note": "Volk has carried out none of these actions." if p["response_actions"] else "",
        "next_steps_heading": "Next steps" if p.get("outcome_withdrawn") else "Next steps suggested by the AI", "next_steps": list(dict.fromkeys(_brief(x, 1, 25) for x in [*p["recommendations"], *p["next_steps"]] if x))[:3],
        "limitations": [*(_brief(x["text"], 2, 45) for x in limits[:3]), *([f"{more} more in the technical report."] if more else []),
                        *([f"Coverage of {n} technique{'s' if n != 1 else ''} was confirmed by a person, not by Volk's checks."] if (n := len(p.get("coverage_conflicts") or [])) else [])],
    }


def _render_management(p: dict[str, Any]) -> str:
    m = management_report(p)
    lines = [f"# {m['title']}", "", *(f"**{x['label']}:** {x['value']}  " for x in m["facts"]), "", "## Summary", m["summary"]]
    if m["closure_note"]:
        lines += ["", m["closure_note"]]
    if m["decision_note"]:
        lines += ["", m["decision_note"]]
    if m["impact"]:
        lines += ["", "## Business impact", f"**{m['impact']['source']}** {m['impact']['text']}"]
    if m["impact_note"]:
        lines += ["", "## Business impact", m["impact_note"]]
    if m["decision_needed"]:
        lines += ["", "## Decision needed", m["decision_needed"]]
    if m["actions"]:
        lines += ["", "## Recommended response actions", *(f"- {a['text']} ({'suggested by the AI' if a['by'] == 'AI' else 'planned by an analyst'})" for a in m["actions"])]
        lines += [*([f"- {m['more_actions']} more in the technical report."] if m["more_actions"] else []), "", m["actions_note"]]
    for heading, key in ((m["next_steps_heading"], "next_steps"), ("Limitations", "limitations")):
        if m[key]:
            lines += ["", f"## {heading}", *(f"- {x}" for x in m[key])]
    return "\n".join([*lines, "", f"Case {p['case_id']}, {p['generated_at'][:16].replace('T', ' ')} UTC. Details are in the technical report."])


def render_markdown(payload: dict[str, Any]) -> str:
    payload = _safe(payload)
    if payload["audience"] in ("manager", "executive"):
        return _render_management(payload)
    lines: list[str] = []
    a = payload["audience"]
    lines.append(f"# {payload['title']}")
    lines.append("")
    lines.append(f"**Case:** {payload['case_id']} · **Type:** {payload['kind'].title()} · **Audience:** {payload['audience_label']}  ")
    lines.append(f"**Phase:** {payload['phase_label']} · **Status:** {payload['status'].title()} · **Severity:** {payload['severity_label']}  ")
    lines.append(f"**Outcome:** {payload['outcome_label']} · **Generated:** {payload['generated_at']}")
    lines += [x for note in payload.get("closure_notes") or [] for x in ("", note)]
    if payload.get("run_outcome") and payload["run_outcome"] != "complete":
        lines.append("")
        lines.append(f"> **Run outcome: {payload['run_outcome']}** — {payload.get('run_outcome_note') or ''}")
    if ov := payload.get("outcome_override"):
        lines.append("")
        lines.append(f"> **This outcome is a person's decision that Volk's checks do not support.** {ov.get('by')} recorded it on {str(ov.get('at'))[:16].replace('T', ' ')} UTC. Reason given: {ov.get('note')}")
        lines.append(">")
        lines.append("> What Volk could not confirm: " + " ".join(ov.get("reasons") or []))
    if clear := payload.get("all_clear"):
        lines += ["", "## Assessment", f"**{clear['label']}.** {clear['headline']}" + (f" Assessed through {clear['assessed_through']}." if clear["assessed_through"] else "")]
        if clear["not_seen"]:
            lines += ["", "**Limitations:**", *(f"- {x}" for x in clear["not_seen"])]
        if clear["searched"]:
            lines += ["", "**What was searched:**"]
            for q in clear["searched"]:
                state = ", ".join(f"{c['label'].lower()}: {c['status']}" for c in q["checks"]) or "log source not checked"
                lines.append(f"- {q['title']} ({q['source']}, {q['window'] or 'no time range'}): {q['rows']} row(s){'' if q['complete'] else ', only partly searched'}; {state} [{q['evidence_id']}]")
        lines += [f"- {q['title']}: did not run ({q['status']})" for q in clear["not_run"]]
        if clear["next_steps"]:
            lines += ["", "**To close the gaps:**", *(f"- {x}" for x in clear["next_steps"])]
        for q in clear["missing_queries"]:
            lines += ["", f"**Suggested query, not run: {q.get('title') or 'untitled'}** {q.get('why') or ''}", *_fenced(q.get("query") or "")]
    lines.append("")
    lines.append("## Executive summary")
    lines.append(payload["executive_summary"] or "")
    if payload.get("ai_description"):
        lines += ["", f"**{payload['ai_description_source']}** {payload['ai_description']}"]
    if payload.get("technical_summary") and a != "executive":
        lines.append("")
        lines.append("## Technical summary")
        lines.append(payload["technical_summary"])
    if payload.get("root_cause"):
        lines.append("")
        lines.append("## Root cause")
        lines.append(payload["root_cause"])
    if payload.get("impact"):
        lines.append("")
        lines += ["## Impact", f"**{payload['ai_description_source']}**"]
        lines.append(payload["impact"])
    if payload["findings"]:
        lines.append("")
        lines.append("## Findings")
        for f in payload["findings"]:
            if a == "executive":
                lines.append(f"- **{f['title']}**")
                continue
            lines.append(f"### {f['id']} · {f['title']}")
            meta = [f"Severity: {SEVERITIES.get(f['severity'], f['severity'])}", f"Confidence: {f['confidence']}", f"Recorded by {f['recorded_by']}" if f.get("recorded_by") else f"AI assessment: {FINDING_STATUSES.get(f['status'], f['status'])}"]
            if f.get("technique_ids"):
                meta.append("ATT&CK: " + ", ".join(f["technique_ids"]))
            if f.get("evidence_ids"):
                meta.append("Evidence: " + ", ".join(f["evidence_ids"]))
            lines.append(" · ".join(meta))
            lines.append("")
            lines.append(f.get("summary") or "")
            if f.get("confidence_rationale"):
                lines.append("")
                lines.append(f"**Confidence rationale:** {f['confidence_rationale']}")
            if f.get("alternative_explanations"):
                lines.append("")
                lines.append("**Alternative explanations considered:**")
                for alt in f["alternative_explanations"]:
                    lines.append(f"- {alt}")
            if f.get("counter_evidence_ids"):
                lines.append("")
                lines.append("**Counter-evidence:** " + ", ".join(f["counter_evidence_ids"]))
            if f.get("evidence_quotes"):
                lines.append("")
                lines.append("**Evidence quotes:**")
                for q in f["evidence_quotes"]:
                    where = f"{q.get('evidence_id')} row {q.get('row_index')}" + (f" · {q.get('field')}" if q.get("field") else "") + (f" · another computer: {q['other_host']}" if q.get("other_host") else "") + (f" · another user: {q['other_user']}" if q.get("other_user") else "") + (f" · user could not be compared: {q['user_not_compared']}" if q.get("user_not_compared") else "")
                    lines.append(f"- [{where}] “{q.get('quote')}”")
            if f.get("iocs"):
                lines.append("")
                lines.append("Indicators (defanged): " + ", ".join(f["iocs"]))
            lines.append("")
    if payload.get("timeline"):
        lines.append("")
        lines.append("## Timeline (UTC)")
        lines.append("| Time (UTC) | Host / actor | Event | Evidence |")
        lines.append("|---|---|---|---|")
        for t in payload["timeline"]:
            who = " / ".join(x for x in (t.get("host"), t.get("actor")) if x) or "—"
            evs = ", ".join(t.get("evidence_ids") or []) or "—"
            lines.append(f"| {t.get('timestamp', '')} | {who} | {str(t.get('description', '')).replace('|', '/')} | {evs} |")
    if payload.get("queries") and a == "analyst":
        lines.append("")
        lines.append("## Queries")
        for q in payload["queries"]:
            lines.append(f"### {q.get('title')} ({q.get('language')})")
            lines += _fenced(q.get("query") or "")
            if q.get("row_count") is not None:
                lines.append(f"Rows: {q['row_count']}" + (f" · Evidence: {q['evidence_id']}" if q.get("evidence_id") else ""))
            lines.append("")
    if payload.get("response_plan") and (payload["response_plan"].get("actions") or []):
        lines.append("")
        lines.append("## Response recommendations (read-only — not executed)")
        for act in payload["response_plan"]["actions"]:
            lines.append(f"- **{act.get('action')}** → {act.get('target')} — {act.get('rationale', '')} (blast radius: {act.get('blast_radius', 'n/a')}; rollback: {act.get('rollback', 'n/a')}; executed: no; requires human authorisation: yes)")
    if payload.get("detections") and a != "executive":
        lines.append("")
        lines.append("## Detection outputs")
        for d in payload["detections"]:
            lines.append(f"### {d['title']} ({d['type_label']})")
            lines.append(f"Target: {d.get('target_platform') or 'n/a'} · Status: {d.get('status')}")
            if d.get("summary"):
                lines.append(d["summary"])
            if d.get("rule_text"):
                lines += _fenced(d["rule_text"])
            lines.append("")
    if payload.get("coverage_conflicts") and a != "executive":
        lines += ["", "## Coverage that Volk could not confirm", *(f"- {x}" for x in payload["coverage_conflicts"])]
    if payload.get("coverage_gaps") and a != "executive":
        lines.append("")
        lines.append("## Visibility gaps & coverage")
        for g in payload["coverage_gaps"]:
            lines.append(f"- **{g.get('data_source')}** — {g.get('gap')} Impact: {g.get('impact')} Recommendation: {g.get('recommendation')}")
    if payload.get("recommendations"):
        lines.append("")
        lines.append("## Recommendations")
        for r in payload["recommendations"]:
            lines.append(f"- {r}")
    if payload.get("next_steps"):
        lines.append("")
        lines.append("## New hypotheses / next steps")
        for h in payload["next_steps"]:
            lines.append(f"- {h}")
    if payload.get("customer_notice"):
        lines.append("")
        lines.append("## Customer / stakeholder update")
        lines.append(payload["customer_notice"])
    lines.append("")
    lines.append("---")
    lines.append("Generated by Volk. Read-only harness: no containment action was executed. A person decides about findings and recommendations.")
    if payload.get("audit_head"):
        lines.append("")
        lines.append(f"Latest audit log hash when this report was made: `{payload['audit_head']}`. Keep it outside Volk. Checking it later (`/api/audit/verify?head=…`) shows whether the record was altered since.")
    return "\n".join(lines)
