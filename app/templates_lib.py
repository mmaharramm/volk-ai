"""Built-in hunt templates shipped with Volk (offline, organisation-agnostic starting points).

Each template's ``data`` maps directly onto fields accepted by ``POST /api/cases`` and
the New hunt form. They are seeds for a hypothesis, not detections or guarantees.
"""
from __future__ import annotations

from typing import Any

BUILTIN_TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "tpl-encoded-powershell",
        "name": "Office-spawned encoded PowerShell",
        "kind": "hunt",
        "description": "Detect Office applications spawning PowerShell with encoded commands and outbound downloads on finance workstations.",
        "data": {
            "title": "Office-spawned encoded PowerShell on finance workstations",
            "hunt_type": "hypothesis_driven",
            "trigger_source": "Detection gap / ATT&CK review",
            "hypothesis": "An adversary is using Microsoft Office applications to spawn encoded PowerShell on finance workstations to download and execute a payload.",
            "disproving_condition": "The hypothesis is disproved if every encoded PowerShell process on finance workstations has a documented IT or signed-script parent and no external network connection.",
            "asset_scope": "Finance workstations",
            "time_range": "7d",
            "technique_ids": "T1059.001 T1204.002 T1105",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 3, "detection_gap": 3},
            "escalation_contact": "",
            "scope_notes": "Confirm EDR process telemetry covers finance workstations for the full time range.",
        },
    },
    {
        "id": "tpl-lsass-dump",
        "name": "LSASS credential dumping",
        "kind": "hunt",
        "description": "Look for suspicious access to LSASS memory or dump files outside approved backup and EDR agents.",
        "data": {
            "title": "LSASS credential dumping on finance and admin hosts",
            "hunt_type": "intelligence_driven",
            "trigger_source": "Threat intelligence report",
            "hypothesis": "An adversary is accessing LSASS memory on finance or administrative hosts with credential-dumping tooling to obtain reusable credentials.",
            "disproving_condition": "The hypothesis is disproved if every LSASS access is attributable to the approved backup agent or EDR sensor with documented policy and no memory dump file is created.",
            "asset_scope": "Finance workstations and administrative servers",
            "time_range": "7d",
            "technique_ids": "T1003.001",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 2},
            "escalation_contact": "",
            "scope_notes": "Note approved backup windows and EDR sensor process names before triage.",
        },
    },
    {
        "id": "tpl-web-shell",
        "name": "Internet-facing web shell",
        "kind": "hunt",
        "description": "Hunt for web-server workers spawning unexpected shells or interpreters after suspicious uploads.",
        "data": {
            "title": "Web shell activity on internet-facing servers",
            "hunt_type": "situational",
            "trigger_source": "Government or vendor advisory",
            "hypothesis": "An adversary has uploaded a web shell to an internet-facing web server and is using it to execute shell commands or download second-stage tooling.",
            "disproving_condition": "The hypothesis is disproved if every web-worker child process maps to an approved deployment job with signed artifacts and no outbound callback.",
            "asset_scope": "Internet-facing web servers",
            "time_range": "7d",
            "technique_ids": "T1505.003 T1059.004 T1105",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 3},
            "escalation_contact": "",
            "scope_notes": "Check web access logs and filesystem change telemetry for upload paths.",
        },
    },
    {
        "id": "tpl-impossible-travel-inbox",
        "name": "Impossible travel and malicious inbox rule",
        "kind": "hunt",
        "description": "Correlate anomalous identity sign-ins with hidden or forwarding inbox rules.",
        "data": {
            "title": "Impossible travel followed by suspicious inbox rule",
            "hunt_type": "hypothesis_driven",
            "trigger_source": "Identity or access risk signal",
            "hypothesis": "An adversary has stolen a finance user's credentials, signed in from an unusual location and created a hidden inbox rule to persist access to email.",
            "disproving_condition": "The hypothesis is disproved if the sign-ins originate from approved corporate egress or VPN ranges and the inbox rule was created by the user through the approved mail client.",
            "asset_scope": "Finance identities in the identity provider",
            "time_range": "7d",
            "technique_ids": "T1078.004 T1621 T1114.003",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 2, "data_availability": 3, "detection_gap": 3},
            "escalation_contact": "",
            "scope_notes": "Confirm corporate VPN egress ranges with the network team.",
        },
    },
    {
        "id": "tpl-dll-sideload-c2",
        "name": "DLL sideloading and periodic C2 beacon",
        "kind": "hunt",
        "description": "Find unsigned DLLs loaded from user-writable paths and regular outbound connections from the same process.",
        "data": {
            "title": "DLL sideloading and periodic C2 beacon",
            "hunt_type": "hypothesis_driven",
            "trigger_source": "Analyst hypothesis",
            "hypothesis": "An adversary is sideloading an unsigned DLL from a user-writable directory so a trusted executable makes periodic outbound connections to command-and-control infrastructure.",
            "disproving_condition": "The hypothesis is disproved if every unsigned library load maps to an approved internal application and its network connections resolve to sanctioned services.",
            "asset_scope": "Workstations in the operations and engineering business units",
            "time_range": "7d",
            "technique_ids": "T1574.001 T1071.001",
            "priority_factors": {"asset_impact": 2, "threat_relevance": 3, "data_availability": 2, "detection_gap": 3},
            "escalation_contact": "",
            "scope_notes": "Collect image-load and network-connection telemetry for the same hosts.",
        },
    },
    {
        "id": "tpl-mfa-fatigue-token-theft",
        "name": "MFA fatigue and token theft",
        "kind": "hunt",
        "description": "Hunt for repeated failed MFA prompts followed by a successful sign-in from an unusual device or location.",
        "data": {
            "title": "MFA fatigue followed by token replay",
            "hunt_type": "intelligence_driven",
            "trigger_source": "Identity or access risk signal",
            "hypothesis": "An adversary is sending repeated MFA prompts to a privileged user and replaying a stolen session token from an unmanaged device after approval.",
            "disproving_condition": "The hypothesis is disproved if every successful sign-in follows a single user-initiated MFA prompt from a managed compliant device.",
            "asset_scope": "Privileged identities and finance users",
            "time_range": "7d",
            "technique_ids": "T1621 T1078.004",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 2},
            "escalation_contact": "",
            "scope_notes": "Review identity risk detections and device compliance state together.",
        },
    },
    {
        "id": "tpl-shadow-copy-deletion",
        "name": "Ransomware precursor: recovery inhibition",
        "kind": "hunt",
        "description": "Look for deletion of volume shadow copies, backup catalog tampering or disabling of recovery services.",
        "data": {
            "title": "Shadow copy deletion and recovery inhibition",
            "hunt_type": "intelligence_driven",
            "trigger_source": "Threat intelligence report",
            "hypothesis": "An adversary with access to a host is deleting volume shadow copies or disabling recovery services as a precursor to ransomware deployment.",
            "disproving_condition": "The hypothesis is disproved if every shadow-copy deletion maps to an approved backup maintenance Change record and no other recovery services were altered.",
            "asset_scope": "Servers and workstations covered by endpoint telemetry",
            "time_range": "7d",
            "technique_ids": "T1490",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 2, "detection_gap": 2},
            "escalation_contact": "",
            "scope_notes": "Confirm scheduled backup and maintenance windows with infrastructure owners.",
        },
    },
    {
        "id": "tpl-linux-cron-persistence",
        "name": "Linux persistence via cron and systemd",
        "kind": "hunt",
        "description": "Hunt for newly created cron entries, systemd units or init scripts executing from suspicious paths.",
        "data": {
            "title": "Suspicious cron and systemd persistence on Linux servers",
            "hunt_type": "baseline",
            "trigger_source": "Detection gap / ATT&CK review",
            "hypothesis": "An adversary has established persistence on Linux servers by creating cron entries or systemd units that execute binaries from temporary or user-writable directories.",
            "disproving_condition": "The hypothesis is disproved if every new cron entry and systemd unit is attributable to an approved configuration management change and references a signed package path.",
            "asset_scope": "Linux servers in production",
            "time_range": "7d",
            "technique_ids": "T1053.003 T1543.002",
            "priority_factors": {"asset_impact": 3, "threat_relevance": 2, "data_availability": 2, "detection_gap": 3},
            "escalation_contact": "",
            "scope_notes": "Check file-integrity monitoring coverage for /etc/cron* and systemd unit directories.",
        },
    },
]


def ensure_builtin_templates(store: Any) -> None:
    """Insert missing built-in templates without overwriting existing rows."""
    for tpl in BUILTIN_TEMPLATES:
        if store.get_template(tpl["id"]) is None:
            store.add_template(tpl, template_id=tpl["id"], builtin=True)
