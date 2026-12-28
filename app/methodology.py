"""Generic threat-hunting and incident-response work model for Volk.

This module is the product's opinionated core: explicit lifecycle names, gates,
prioritisation, outcomes, detection outputs, escalation rules and audience
rules. The UI, workflow engine and reports all read from here so that the
methodology is enforced consistently rather than hidden in prompts.

It is intentionally organisation-agnostic. The threat-hunting stages follow
CrowdStrike SEARCH (Sense, Enrich, Analyze, Reconstruct, Communicate, Hone);
the incident-response stages align with NIST SP 800-61. No organisation-
specific roles, titles or programme structures are defined here.
"""
from __future__ import annotations

from typing import Any

from .words import word_count

# ---------------------------------------------------------------------------
# Threat hunting lifecycle (CrowdStrike SEARCH)
# ---------------------------------------------------------------------------

HUNT_PHASES: list[dict[str, Any]] = [
    {
        "id": "intake",
        "number": 1,
        "name": "Intake",
        "label": "Intake",
        "method": "SEARCH: Sense",
        "purpose": "Select or submit a prioritised hunt trigger and state the context.",
        "activities": [
            "Choose the trigger source (intelligence, detection gap, baseline, situational, analyst proposal).",
            "Write a specific, testable, falsifiable and time-bound hypothesis.",
            "Score asset impact, threat relevance, data availability and detection gap (1–3 each).",
            "Record the asset group or business process at risk.",
        ],
        "gate": "Hypothesis and disproving condition are present; priority score is computed.",
    },
    {
        "id": "prepare",
        "number": 2,
        "name": "Preparation",
        "label": "Preparation",
        "method": "SEARCH: Enrich",
        "purpose": "Turn the hypothesis into an executable, time-boxed plan.",
        "activities": [
            "Validate the hypothesis against the four-part standard.",
            "Identify data sources, fields and known coverage or retention limits.",
            "List planned queries, anticipated pivots, assumptions and escalation contact.",
            "Estimate the time allocation and analysis window.",
        ],
        "gate": "Hypothesis is validated and a plan (manual or AI-drafted) exists.",
    },
    {
        "id": "execute",
        "number": 3,
        "name": "Execution",
        "label": "Execution",
        "method": "SEARCH: Analyze",
        "purpose": "Run read-only queries, collect tamper-evident evidence and test confirming and disconfirming evidence.",
        "activities": [
            "Execute read-only queries within the approved scope and time range.",
            "Perform frequency analysis, pivoting and contextualisation separately; record each.",
            "Keep raw evidence with query text, time range, row count and hash.",
            "Test disconfirming evidence before concluding; record visibility gaps.",
        ],
        "gate": "At least one evidence record exists (a query, MCP read, or intel lookup).",
    },
    {
        "id": "act",
        "number": 4,
        "name": "Action",
        "label": "Action",
        "method": "SEARCH: Reconstruct",
        "purpose": "Decide the outcome: escalate, record probable/suspicious, explain as benign, or record a visibility gap.",
        "activities": [
            "Assign one outcome from the controlled vocabulary.",
            "If confirmed or probable malicious, escalate to Incident Response.",
            "If benign, create a tuning/exclusion request or behavioural baseline.",
            "If telemetry is missing, record a visibility gap rather than closing as 'no findings'.",
        ],
        "gate": "Outcome set. Escalation creates a linked incident in the Incident Response workflow.",
    },
    {
        "id": "report",
        "number": 5,
        "name": "Reporting & Improvement",
        "label": "Reporting & Improvement",
        "method": "SEARCH: Communicate, Hone",
        "purpose": "Produce audience-appropriate reporting, detection outputs, lessons and new hypotheses; close the case.",
        "activities": [
            "Complete the report for the selected audience.",
            "Create detection content: scheduled search, custom IOA, correlation rule, custom IOC, baseline, tuning or intelligence note.",
            "Record lessons learned and submit new hypotheses to the backlog.",
            "Check what is still open and close the case with a reason.",
        ],
        "gate": "A report exists. Whoever closes the case gives a reason.",
    },
]

# ---------------------------------------------------------------------------
# Incident response lifecycle (NIST SP 800-61 aligned, read-only response plan)
# ---------------------------------------------------------------------------

INCIDENT_PHASES: list[dict[str, Any]] = [
    {
        "id": "triage",
        "number": 1,
        "name": "Triage & Validation",
        "label": "Triage & Validation",
        "method": "NIST: Detection & Reporting",
        "purpose": "Validate the alert or escalation, establish initial severity and immediate risk.",
        "activities": [
            "Restate the alert, source and affected entities.",
            "Confirm whether the activity is real, benign, or still unknown.",
            "Assign initial severity and identify the incident owner.",
            "Identify urgent evidence-preservation needs (read-only).",
        ],
        "gate": "Title, severity and initial scope exist.",
    },
    {
        "id": "scope",
        "number": 2,
        "name": "Scoping & Evidence Collection",
        "label": "Scoping & Evidence",
        "method": "NIST: Analysis (scoping)",
        "purpose": "Determine blast radius and preserve read-only evidence across endpoints, identity and network.",
        "activities": [
            "Identify affected and adjacent hosts, users, identities and cloud resources.",
            "Collect tamper-evident evidence with queries, timestamps and hashes.",
            "Record what is confirmed, suspected and unknown.",
            "Document telemetry gaps.",
        ],
        "gate": "At least one evidence record exists (query, MCP read, or intel lookup).",
    },
    {
        "id": "analyze",
        "number": 3,
        "name": "Root Cause & Timeline",
        "label": "Root Cause & Timeline",
        "method": "NIST: Analysis (reconstruction)",
        "purpose": "Reconstruct the attack chain, establish root cause, map evidence-backed ATT&CK techniques and assess impact.",
        "activities": [
            "Build a UTC timeline linking every event to evidence IDs.",
            "Reconstruct initial access, execution, persistence, privilege escalation, lateral movement, exfiltration and impact.",
            "Separate confirmed facts from hypotheses and analytical assumptions.",
            "Map only evidence-backed techniques to MITRE ATT&CK.",
        ],
        "gate": "At least one finding (confirmed, suspected or explicitly ruled out) exists.",
    },
    {
        "id": "respond",
        "number": 4,
        "name": "Response Planning (Read-Only)",
        "label": "Response Planning",
        "method": "NIST: Containment, Eradication & Recovery (planning)",
        "purpose": "Recommend scoped containment, eradication and recovery actions for human authorisation — never execute them.",
        "activities": [
            "List recommended containment actions with target, rationale, blast radius and rollback.",
            "Mark every action as requiring human authorisation.",
            "Identify evidence to preserve before any action.",
            "Do not execute containment, isolation, blocking or credential changes from Volk.",
        ],
        "gate": "A response plan exists (actions or an explicit 'no containment recommended').",
    },
    {
        "id": "report",
        "number": 5,
        "name": "Report & Lessons Learned",
        "label": "Report & Lessons",
        "method": "NIST: Post-Incident Activity",
        "purpose": "Produce incident reporting for each audience, capture detection and visibility improvements, and close the incident.",
        "activities": [
            "Complete executive, management and technical reporting.",
            "Create detection proposals and gap remediation requests.",
            "Record lessons learned and follow-up actions.",
            "Check what is still open and close the incident with a reason.",
        ],
        "gate": "A report exists. Whoever closes the case gives a reason.",
    },
]

PHASE_SETS = {"hunt": HUNT_PHASES, "incident": INCIDENT_PHASES}


def phases_for(kind: str) -> list[dict[str, Any]]:
    return PHASE_SETS.get(kind, HUNT_PHASES)


def phase_ids(kind: str) -> list[str]:
    return [p["id"] for p in phases_for(kind)]


def phase_info(kind: str, phase_id: str) -> dict[str, Any] | None:
    for p in phases_for(kind):
        if p["id"] == phase_id:
            return p
    return None


def next_phase(kind: str, phase_id: str) -> str | None:
    ids = phase_ids(kind)
    if phase_id not in ids:
        return None
    idx = ids.index(phase_id)
    return ids[idx + 1] if idx + 1 < len(ids) else None


# ---------------------------------------------------------------------------
# Prioritisation model
# ---------------------------------------------------------------------------

PRIORITY_FACTORS: dict[str, dict[str, Any]] = {
    "asset_impact": {
        "label": "Asset impact",
        "description": "Value of the asset group or business process at risk.",
        "levels": {
            1: "General endpoints",
            2: "Business-important systems",
            3: "Critical business systems",
        },
    },
    "threat_relevance": {
        "label": "Threat relevance",
        "description": "How closely the behaviour matches current adversary activity.",
        "levels": {
            1: "Generic technique",
            2: "Observed in the sector",
            3: "Actively targeting the sector or organisation",
        },
    },
    "data_availability": {
        "label": "Data availability",
        "description": "Whether the required telemetry is present and complete.",
        "levels": {
            1: "Limited",
            2: "Partial",
            3: "Complete within available telemetry",
        },
    },
    "detection_gap": {
        "label": "Detection gap",
        "description": "How well existing detections cover the behaviour.",
        "levels": {
            1: "Well covered",
            2: "Partially covered",
            3: "No existing detection",
        },
    },
}


def compute_priority(factors: dict[str, Any] | None) -> tuple[int, dict[str, int], list[str]]:
    """Return (score, normalised factors, errors)."""
    errors: list[str] = []
    clean: dict[str, int] = {}
    for key in PRIORITY_FACTORS:
        try:
            val = int((factors or {}).get(key, 2))
        except (TypeError, ValueError):
            errors.append(f"{key} must be 1, 2 or 3")
            val = 2
        if val not in (1, 2, 3):
            errors.append(f"{key} must be 1, 2 or 3")
            val = 2
        clean[key] = val
    return sum(clean.values()), clean, errors


def priority_band(score: int) -> dict[str, str]:
    if score >= 10:
        return {"id": "next_cycle", "label": "Schedule next", "hint": "Score 10–12: schedule in the next analysis cycle."}
    if score >= 7:
        return {"id": "this_quarter", "label": "Current quarter", "hint": "Score 7–9: schedule within the current quarter."}
    return {"id": "backlog", "label": "Backlog / development", "hint": "Score below 7: keep in backlog or use for analyst development."}


# ---------------------------------------------------------------------------
# Vocabularies
# ---------------------------------------------------------------------------

HUNT_TYPES: dict[str, dict[str, str]] = {
    "intelligence_driven": {
        "label": "Intelligence-driven",
        "description": "Triggered by adversary reporting or threat intelligence.",
    },
    "hypothesis_driven": {
        "label": "Hypothesis-driven",
        "description": "A testable statement of adversary behaviour on an asset group.",
    },
    "baseline": {
        "label": "Baseline / frequency analysis",
        "description": "A data set without a specific threat; find rare values across the estate.",
    },
    "situational": {
        "label": "Situational",
        "description": "Urgent, time-bound hunt from an advisory, new exploitation or emerging notification.",
    },
}

TRIGGER_SOURCES: list[str] = [
    "Detection or incident alert",
    "Automated lead or monitoring notification",
    "Threat intelligence report",
    "Government or vendor advisory",
    "User-reported email / phishing mailbox",
    "Identity or access risk signal",
    "Detection gap / ATT&CK review",
    "Analyst hypothesis",
    "Other",
]

OUTCOMES: dict[str, dict[str, str]] = {
    "escalated": {
        "label": "Escalated to Incident Response",
        "description": "Confirmed malicious and active, or confirmed compromise requiring IR ownership.",
        "action": "Open a linked incident immediately. Target: within 1 hour of confirmation.",
        "severity": "critical",
    },
    "probable_malicious": {
        "label": "Probable malicious (not active)",
        "description": "Strong evidence of malicious activity that does not appear active.",
        "action": "Open a linked incident today and inform whoever has to know in your organisation.",
        "severity": "high",
    },
    "suspicious": {
        "label": "Suspicious — requires context",
        "description": "The activity needs more context before it can be judged.",
        "action": "Clarify the open question, with the system owner if there is one.",
        "severity": "medium",
    },
    "benign_explained": {
        "label": "Benign (explained)",
        "description": "Activity is legitimate and the explanation is documented.",
        "action": "Record the explanation. Tune the rule or add an exclusion if it makes noise.",
        "severity": "low",
    },
    "inconclusive": {
        "label": "Inconclusive",
        "description": "Evidence is insufficient to confirm or exclude malicious activity.",
        "action": "Document what is missing; record follow-up hypotheses or visibility gaps.",
        "severity": "medium",
    },
    "visibility_gap": {
        "label": "Visibility gap",
        "description": "Relevant telemetry was missing or incomplete; 'no findings' cannot be claimed.",
        "action": "Record the gap and what is needed to close it.",
        "severity": "low",
    },
}

FINDING_STATUSES: dict[str, str] = {
    "confirmed": "Likely threat",
    "suspected": "Possible threat",
    "ruled_out": "Ruled out",
    "inconclusive": "Inconclusive",
}

CONFIDENCE_LEVELS: dict[str, str] = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

SEVERITIES: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

DETECTION_OUTPUT_TYPES: dict[str, dict[str, str]] = {
    "scheduled_search": {
        "label": "Scheduled search",
        "description": "Recurring search with a notification.",
    },
    "custom_ioa": {
        "label": "Custom IOA rule",
        "description": "Precise endpoint behaviour for real-time detection; deploy in detect mode after pattern testing.",
    },
    "correlation_rule": {
        "label": "Correlation rule",
        "description": "Detection logic spanning multiple data sources in the SIEM.",
    },
    "custom_ioc": {
        "label": "Custom IOC",
        "description": "Hash, domain or IP indicator. IOCs are not retroactive; domain/IP detect only.",
    },
    "behavioral_baseline": {
        "label": "Behavioural baseline",
        "description": "Documented normal behaviour for a host group, account type or application.",
    },
    "tuning_request": {
        "label": "Tuning / exclusion request",
        "description": "Validated benign activity; narrowest feasible scope; reviewed quarterly.",
    },
    "intelligence_note": {
        "label": "Intelligence note",
        "description": "Adversary technique or indicator observed in the environment.",
    },
    "automation_workflow": {
        "label": "Automation workflow",
        "description": "Repeatable enrichment or notification (e.g. Fusion SOAR) once logic is stable.",
    },
}

DETECTION_STATUSES: dict[str, str] = {
    "draft": "Draft — AI/human generated, not reviewed",
    "in_review": "In review",
    "approved_for_deployment": "Approved for manual deployment (outside Volk)",
    "rejected": "Rejected",
    "tuning": "Needs tuning / more validation",
}

# ---------------------------------------------------------------------------
# Rules of engagement (read-only) and escalation matrix
# ---------------------------------------------------------------------------

RULES_OF_ENGAGEMENT: list[str] = [
    "Hunting and investigation are read-only: queries, searches, timeline analysis and intelligence lookups only.",
    "Volk does not contain, isolate hosts, terminate processes, block indicators, create exclusions or initiate real-time response sessions.",
    "Containment, blocking, remediation and eradication are reserved for Incident Response under its own authorisation process.",
    "Do not contact users associated with suspicious activity without Incident Response approval; this can alert an insider or active adversary.",
    "No action may be taken on regulatory-validated or OT systems without system-owner approval and change control. Read-only analysis is permitted.",
    "Indicators recorded in documentation are defanged (for example hxxp:// and example[.]com).",
    "A hunt may be closed as 'no findings' only after confirming relevant data was present and complete for the scope and time range. Missing or incomplete telemetry is recorded as a visibility gap.",
    "Every escalation states what was observed, the affected asset and user, time in UTC, basis for suspicion, and the query required to reproduce the finding.",
]

ESCALATION_MATRIX: list[dict[str, str]] = [
    {
        "finding": "Confirmed malicious, active (C2, credential dumping, ransomware staging)",
        "action": "Open a linked incident now and start the response.",
        "timeframe": "Within 1 hour of confirmation",
        "severity": "critical",
    },
    {
        "finding": "Probable malicious, not active",
        "action": "Open a linked incident and inform whoever has to know in your organisation.",
        "timeframe": "Today",
        "severity": "high",
    },
    {
        "finding": "Suspicious, requires context",
        "action": "Clarify the open question, with the system owner if there is one.",
        "timeframe": "Within 2 days",
        "severity": "medium",
    },
    {
        "finding": "Benign, generating noise",
        "action": "Record the explanation. Tune the rule or add an exclusion.",
        "timeframe": "At closure",
        "severity": "low",
    },
    {
        "finding": "Visibility gap",
        "action": "Record the gap and what is needed to close it.",
        "timeframe": "At closure",
        "severity": "low",
    },
]

# Incident response dispositions. Chosen by a person at closure, with a reason, so
# no incident ends without a recorded response decision.
INCIDENT_DISPOSITIONS: dict[str, str] = {
    "contained": "Contained — containment is in place; recovery continues",
    "recovered": "Recovered — systems are restored and verified",
    "no_action": "No action needed — investigated, no response required",
    "accepted_risk": "Accepted risk — no response for now, accepted by the owner",
    "handed_over": "Handed over — another team or process owns the response",
    "inconclusive": "Inconclusive — not enough evidence or visibility to decide",
    "visibility_gap": "Visibility gap — telemetry was missing",
}


# Deprecated organisation-maturity model. Removed from the generic product so
# that teams can map Volk to their own operating model. Kept as an empty
# export only so older imports/templates do not break.
HMM_LEVELS: list[dict[str, str]] = []

# ---------------------------------------------------------------------------
# Audience views
# ---------------------------------------------------------------------------

AUDIENCES: dict[str, dict[str, str]] = {
    # Keys are stable URL/view identifiers, not job titles. Organisations can
    # map these lenses onto whatever roles they use internally.
    "analyst": {
        "label": "Analyst view",
        "description": "Technical work view: hypotheses, queries, evidence, process lineage and ATT&CK.",
    },
    "lead": {
        "label": "Technical view",
        "description": "Findings, evidence references, detection outputs and gaps.",
    },
    "manager": {
        "label": "Management view",
        "description": "Outcome lens: detection content, visibility gaps and backlog health. No raw query syntax.",
    },
    "executive": {
        "label": "Executive view",
        "description": "Business-level risk, exposure, improvements and decisions. No query syntax or ATT&CK identifiers.",
    },
}

# Fields hidden from manager/executive report views.
AUDIENCE_HIDES_QUERY_SYNTAX = {"manager", "executive"}
AUDIENCE_HIDES_TECHNIQUE_IDS = {"executive"}


def hypothesis_standard_errors(data: dict[str, Any]) -> list[str]:
    """Check the four-part hypothesis standard at intake/preparation."""
    errors: list[str] = []
    statement = (data.get("hypothesis") or "").strip()
    disproof = (data.get("disproving_condition") or "").strip()
    scope = (data.get("asset_scope") or "").strip()
    if not statement:
        errors.append("Hypothesis statement is required.")
    elif word_count(statement) < 6:
        errors.append("Hypothesis is too vague: state the behaviour and the asset group.")
    if not disproof:
        errors.append("Disproving condition is required: state what evidence would prove the hypothesis wrong.")
    if not scope:
        errors.append("Asset scope is required (host groups, users or business unit).")
    return errors


def gate_checks(case: dict[str, Any], evidence_count: int) -> list[dict[str, Any]]:
    """Return readable readiness checks for the case's current next step."""
    data = case.get("data") or {}
    kind = case["kind"]
    phase = case["phase"]
    checks: list[dict[str, Any]] = []

    def add(label: str, ok: bool, hint: str = "") -> None:
        checks.append({"label": label, "ok": bool(ok), "hint": hint})

    if kind == "hunt":
        if phase == "intake":
            errors = hypothesis_standard_errors(data)
            add("Hypothesis statement recorded", not any("Hypothesis" in e for e in errors))
            add("Disproving condition recorded", not any("Disproving" in e for e in errors))
            add("Asset scope recorded", not any("Asset scope" in e for e in errors))
            add("Priority score computed", bool(data.get("priority_score")))
        elif phase == "prepare":
            add("Hypothesis standard satisfied", not hypothesis_standard_errors(data),
                "Complete hypothesis, disproving condition and asset scope.")
            add("Plan exists (manual or AI-drafted)", bool(data.get("plan") or data.get("manual_plan")),
                "Run the AI workflow, or write the plan yourself.")
        elif phase == "execute":
            add("At least one evidence record", evidence_count > 0,
                "Run an AI hunt, execute a manual query, or call a read-only MCP tool.")
            add("Findings recorded", bool(data.get("findings")),
                "Run AI analysis or record findings manually before deciding the outcome.")
        elif phase == "act":
            add("Outcome selected", bool(data.get("outcome")),
                "Choose an outcome in the Action step.")
            if data.get("outcome") == "escalated":
                add("Linked incident created", bool(data.get("escalated_to")),
                    "Use 'Escalate to Incident Response' to create the linked incident.")
        elif phase == "report":
            add("Report generated", bool(data.get("report")))
    else:
        if phase == "triage":
            add("Severity assigned", bool(case.get("severity")))
            add("Initial summary or alert context present", bool(case.get("title")))
        elif phase == "scope":
            add("At least one evidence record", evidence_count > 0,
                "Run an AI investigation, execute a query, or call a read-only MCP tool.")
        elif phase == "analyze":
            add("At least one finding recorded", bool(data.get("findings")),
                "Run AI analysis or record a finding manually.")
        elif phase == "respond":
            add("Response plan exists", bool((data.get("response_plan") or {}).get("actions") or data.get("manual_plan")),
                "Add at least one action, or write down why none is needed.")
        elif phase == "report":
            add("Report generated", bool(data.get("report")))
    return checks


def can_advance(case: dict[str, Any], evidence_count: int) -> tuple[bool, str, str | None]:
    """Phase advance is allowed when all blocking checks for the current phase pass."""
    nxt = next_phase(case["kind"], case["phase"])
    if nxt is None:
        return False, "Case is already in the final phase.", None
    checks = gate_checks(case, evidence_count)
    failed = [c for c in checks if not c["ok"]]
    if failed:
        return False, "Complete the open stage-gate checks first: " + "; ".join(c["label"] for c in failed), nxt
    return True, "Ready to advance.", nxt
