"""A workspace filled with stand-ins, for tests only."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from app.db import Store
from app.mcp_client import discover_tools
from app.security import utcnow
from app.seed import ensure_defaults
from app.workflow import Workflow

MOCK_MCP_PATH = Path(__file__).with_name("mock_ticketing_mcp.py")


def add_stand_ins(store: Store) -> None:
    ensure_defaults(store)
    if not store.list_providers():
        store.add_provider({
            "name": "Demo provider (offline)", "kind": "demo", "model": "demo-methodology-v1",
            "is_default": True, "config": {"description": "Deterministic offline provider for demo and tests."},
        })
    if not store.list_connectors():
        store.add_connector({
            "name": "Demo telemetry (synthetic)", "kind": "mock", "enabled": True,
            "config": {"description": "Built-in synthetic ATT&CK-style telemetry; replace with CrowdStrike, Defender or Elastic for real work."},
        })
    if not store.list_ti_providers():
        store.add_ti_provider({
            "name": "Demo intelligence (synthetic)", "kind": "demo", "enabled": True,
            "config": {"description": "Synthetic demo records; add VirusTotal or Google Threat Intelligence for live enrichment."},
        })
    if not store.list_mcp_servers() and MOCK_MCP_PATH.exists():
        try:
            sid = store.add_mcp_server({
                "name": "Demo Ticketing (example MCP)", "transport": "stdio", "command": sys.executable,
                "args": [str(MOCK_MCP_PATH)], "enabled": True,
                "env": {"VOLK_DEMO_MCP": "1"},
            })
            cfg = store.get_mcp_server(sid, include_secret=True)
            assert cfg
            tools = discover_tools(cfg)
            store.replace_mcp_tools(sid, tools)
            for t in tools:
                # Explicit allow-list for the bundled demo server only. Other servers start denied.
                if t.get("name") in {"search_tickets", "get_ticket", "get_asset_owner"}:
                    store.set_mcp_tool_policy(sid, t["name"], allowed=True)
            store.set_mcp_status(sid, "connected")
        except Exception as exc:  # noqa: BLE001
            store.audit("seed", "mcp.demo.seed_failed", "mcp_server", "", {"error": str(exc)[:300]})


def _demo_mcp(store: Store, name: str) -> int | None:
    for s in store.list_mcp_servers():
        if s.get("name") == name:
            return int(s["id"])
    return None


def seed_demo_cases(store: Store, wf: Workflow, *, force: bool = False) -> list[str]:
    """Create two demo cases (one hunt, one incident) and run the offline workflow."""
    if not force and store.list_cases(limit=1):
        return []
    if store.get_setting("demo_seed_version") == 1 and not force:
        return []
    connector = next((c for c in store.list_connectors() if c["kind"] == "mock"), None)
    mock_mcp = _demo_mcp(store, "Demo Ticketing (example MCP)")
    created: list[str] = []
    now = utcnow()
    # Hunt 1: fully worked demo (workflow executes; human still owns outcome/phase gates).
    hunt_data: dict[str, Any] = {
        "demo": True,
        "scenario": "encoded_powershell",
        "hunt_type": "intelligence_driven",
        "trigger_source": "Detection gap / ATT&CK review",
        "hypothesis": "An adversary is using encoded PowerShell spawned by Microsoft Office on finance workstations, observable in endpoint process telemetry, to download and execute a payload.",
        "disproving_condition": "The hypothesis is disproved if every encoded PowerShell process on finance workstations has a documented IT/signed-script parent and no external network connection.",
        "technique_ids": ["T1059.001", "T1204.002", "T1105"],
        "asset_scope": "Finance workstations (FIN-WS-*)",
        "time_range": "7d",
        "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 3, "detection_gap": 3},
        "escalation_contact": "Incident Response on-call",
        "connector_id": connector["id"] if connector else None,
        "demo_mcp_server_id": mock_mcp,
        "notes": "Demo case. Built-in synthetic telemetry modelled on public ATT&CK technique T1059.001; not based on any real incident.",
    }
    hunt = store.create_case("hunt", "[Demo] Office-spawned encoded PowerShell on finance workstations", hunt_data, phase="intake", priority_score=12, owner="A. Analyst", tags=["demo", "T1059.001"])
    created.append(hunt["id"])
    # Hunt 2: backlog item for the user to work (not run automatically).
    backlog_data: dict[str, Any] = {
        "demo": True,
        "scenario": "impossible_travel",
        "hunt_type": "situational",
        "trigger_source": "Entra ID / identity risk signal",
        "hypothesis": "An adversary has stolen a finance user's credentials and is signing in from an unusual location, then creating a hidden inbox rule to persist access to email.",
        "disproving_condition": "The hypothesis is disproved if the sign-ins are from approved corporate egress/VPN ranges and the inbox rule was created by the user through the approved mail client.",
        "technique_ids": ["T1078.004", "T1621", "T1114.003"],
        "asset_scope": "Finance identities in Entra ID",
        "time_range": "7d",
        "priority_factors": {"asset_impact": 3, "threat_relevance": 2, "data_availability": 3, "detection_gap": 3},
        "escalation_contact": "Incident Response on-call",
        "connector_id": connector["id"] if connector else None,
        "notes": "Demo backlog item. Run the AI workflow to work it end-to-end.",
    }
    backlog = store.create_case("hunt", "[Demo] Impossible travel followed by suspicious inbox rule", backlog_data, phase="intake", priority_score=11, owner="A. Analyst", tags=["demo", "T1078.004"])
    created.append(backlog["id"])
    # Incident 1: fully worked demo; workflow runs triage -> scope -> analyse.
    inc_data: dict[str, Any] = {
        "demo": True,
        "scenario": "web_shell",
        "alert_source": "Linux EDR alert: php-fpm spawned /bin/sh -c curl | bash on WEB-PROD-03.",
        "description": "Customer reports profile upload failures after a suspicious POST to /uploads/avatar.php.",
        "affected_assets": ["WEB-PROD-03"],
        "technique_ids": ["T1505.003", "T1059.004", "T1105"],
        "time_range": "7d",
        "connector_id": connector["id"] if connector else None,
        "notes": "Demo incident. Built-in synthetic telemetry modelled on public ATT&CK technique T1505.003; not based on any real incident.",
        "priority_factors": {"asset_impact": 3, "threat_relevance": 3, "data_availability": 3, "detection_gap": 3},
    }
    incident = store.create_case("incident", "[Demo] Web server shell activity on WEB-PROD-03", inc_data, phase="triage", severity="critical", owner="A. Analyst", tags=["demo", "T1505.003"])
    created.append(incident["id"])
    store.set_setting("demo_seed_version", 1)

    for cid in (hunt["id"], incident["id"]):
        try:
            wf.run_case(cid, provider_id=None, actor="demo-seed")
        except Exception as exc:  # noqa: BLE001
            store.audit("seed", "demo.run_failed", "case", cid, {"error": str(exc)[:500]})
    store.audit("seed", "demo.workspace.seeded", "workspace", "", {"cases": created, "at": now})
    return created
