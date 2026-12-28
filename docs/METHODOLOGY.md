# Volk methodology

Volk encodes a generic operating model for threat hunting and incident response. The canonical implementation is `app/methodology.py`; the in-app **Methodology** page renders the same content for every audience. The model is intentionally organisation-agnostic: teams map their own titles, team structures and programme practices onto these stages and lenses.

## 1. Threat hunting lifecycle

The hunting track follows CrowdStrike SEARCH (Sense, Enrich, Analyze, Reconstruct, Communicate, Hone).

| # | Stage | Method mapping | Purpose | Gate to leave |
|---|---|---|---|---|
| 1 | **Intake** | SEARCH: Sense | Select or submit a prioritised trigger and state the business context. | Hypothesis statement, disproving condition and asset scope recorded; priority computed. |
| 2 | **Preparation** | SEARCH: Enrich | Turn the hypothesis into a time-boxed plan with data sources, queries, assumptions and escalation contact. | Hypothesis standard satisfied and a plan exists. |
| 3 | **Execution** | SEARCH: Analyze | Run read-only queries, collect tamper-evident evidence, test confirming and disconfirming evidence, record gaps. | At least one evidence record and at least one finding. |
| 4 | **Action** | SEARCH: Reconstruct | Choose a controlled outcome; escalate confirmed/probable malicious activity; record benign explanations and visibility gaps. | Outcome selected; `escalated` requires a linked incident. |
| 5 | **Reporting & Improvement** | SEARCH: Communicate, Hone | Produce audience-appropriate reporting, detection outputs, lessons and new hypotheses; close the case. | Report generated. Whoever closes gives a reason. |

### Hypothesis standard

1. **Specific** — names the behaviour, the asset group and, where known, the adversary or MITRE ATT&CK technique.
2. **Testable** — names the event source, table or log source that can confirm or refute it.
3. **Falsifiable** — states the evidence that would disprove it.
4. **Time-bound** — achievable within the agreed analysis window.

Format: *“[Adversary or technique] is performing [behaviour] on [asset group], observable in [data source]. The hypothesis is disproved if [evidence].”*

### Prioritisation (1–3 × 4 factors)

| Factor | 1 | 2 | 3 |
|---|---|---|---|
| Asset impact | General endpoints | Business-important systems | Critical business systems |
| Threat relevance | Generic technique | Observed in the sector | Actively targeting the sector or organisation |
| Data availability | Limited | Partial | Complete within available telemetry |
| Detection gap | Well covered | Partially covered | No existing detection |

Score 10–12 → schedule next; 7–9 → current quarter; below 7 → backlog / development.

### Hunt types

Intelligence-driven, hypothesis-driven, baseline (frequency analysis), situational (advisory, new exploitation or emerging notification).

### Controlled outcomes

| Outcome | Meaning | Required action |
|---|---|---|
| `escalated` | Confirmed malicious and active, or confirmed compromise | Notify Incident Response; open a linked incident within 1 hour of confirmation |
| `probable_malicious` | Strong evidence, not active | Open a security incident; notify Incident Response and security management the same business day |
| `suspicious` | Requires context | Senior analyst review or system-owner consultation within 2 business days |
| `benign_explained` | Legitimate, documented explanation | Tuning/exclusion request if noisy |
| `inconclusive` | Insufficient evidence | Record what is missing; follow-up hypotheses |
| `visibility_gap` | Telemetry missing/incomplete | Record as a finding and report to security management; never close as “no findings” |

## 2. Incident response lifecycle

Aligned to NIST SP 800-61. Volk covers detection, analysis, response planning and post-incident activity. Containment execution is outside the harness by design.

| # | Stage | Purpose | Gate |
|---|---|---|---|
| 1 | **Triage & Validation** | Validate the alert or escalation, set initial severity, owner, affected entities and urgent preservation needs. | Severity, title and alert context present. |
| 2 | **Scoping & Evidence Collection** | Determine blast radius and affected or adjacent hosts, users, identities and cloud resources; preserve tamper-evident evidence. | At least one evidence record. |
| 3 | **Root Cause & Timeline** | Reconstruct the attack chain, establish root cause, map evidence-backed ATT&CK techniques and assess impact. | At least one finding. |
| 4 | **Response Planning (Read-Only)** | Recommend scoped containment, eradication and recovery, each with target, rationale, blast radius, rollback and human authorisation. | Response plan exists. |
| 5 | **Report & Lessons Learned** | Produce audience reports, detection and visibility improvements, lessons and follow-up actions; close the incident. | Report exists. Whoever closes gives a reason. |

## 3. Escalation is a hand-off

A hunt with confirmed or probable malicious activity is escalated via **Escalate to Incident Response**, not by reusing the hunt record. Volk creates a linked incident, copies all evidence, remaps citations so the incident is self-contained, and records the hand-off in both audit trails.

## 4. Outputs (detection engineering by-product)

A hunt or incident is complete only when its outcome is operationalised. Detection proposals are drafts for human review:

- **Scheduled search** — recurring hunt logic in the SIEM.
- **Custom IOA rule** — precise endpoint behaviour for real-time detection; deploy in detect mode after testing.
- **Correlation rule** — cross-source SIEM logic.
- **Custom IOC** — hash, domain or IP indicator; not retroactive; domain/IP detect only.
- **Behavioural baseline** — documented normal behaviour.
- **Tuning/exclusion request** — validated benign activity, narrow scope, periodically reviewed.
- **Intelligence note** — adversary technique or indicator observed in the environment.
- **Automation workflow** — repeatable enrichment or notification once logic is stable.

Approval for manual deployment requires a validation note and is recorded for the person who approves. Volk never deploys.

## 5. Rules of engagement

1. Hunting and investigation are read-only: queries, searches, timeline analysis and intelligence lookups.
2. Volk has no containment, isolation, process termination, blocking, exclusion or real-time response capability.
3. Containment and remediation belong to Incident Response under its own authorisation process.
4. Do not contact users associated with suspicious activity without Incident Response approval.
5. No action on regulatory-validated or OT systems without system-owner approval and change control; read-only analysis is permitted.
6. Defang indicators in documentation (`hxxp://`, `example[.]com`). Reports do this automatically.
7. No “no findings” without confirming data presence and completeness; missing data is a visibility gap.
8. Every escalation states what was observed, the affected asset and user, UTC time, basis for suspicion and the reproducing query.

## 6. Performance metrics

| Metric | Definition |
|---|---|
| Hunts completed | Closed hunt records. |
| Detection content created | Outputs originating from hunts (scheduled searches, custom IOA, correlation rules, etc.). |
| ATT&CK coverage | Techniques used by priority adversaries with an associated hunt or detection. |
| Escalated findings | Hunts resulting in a security incident (tracked; no target). |
| Visibility gaps | Gaps identified and remediated. |
| Time to escalate | Confirmation to Incident Response notification; target < 1 hour. |
| Analyst development | Analysts signed off as independent hunters. |
| Backlog health | Open items, age, proportion scoring 10+ older than 30 days. |

Query counts and hours logged are not used as performance measures.

## 7. Report versions

Every account sees the full case workspace; there is no view switch. The report has a technical and a management version. The management version leaves out query syntax and ATT&CK identifiers; exporting it does not change what the account can see or do.

## 8. Attribution

The threat-hunting stages follow CrowdStrike SEARCH; incident response stages follow NIST SP 800-61. `docs/METHODOLOGY.md` and `app/methodology.py` are the authoritative implementation for this repository.
