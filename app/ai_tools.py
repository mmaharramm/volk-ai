"""What the AI in Volk is and what it can use, for the pages "Agents" and "Tools".

Everything here is read from the code and the stored records, so a page cannot claim something that the workflow does not do.
Prompts are the real ones, built for an empty example case.
"""
from __future__ import annotations

import re
from typing import Any

from . import prompts
from .db import Store
from .policy import check_tool_name

_CASE = {"id": "(case ID)", "title": "(case title)", "kind": "hunt", "phase": "execute", "data": {}}


def _steps() -> list[dict[str, Any]]:
    nothing = {"evidence": []}
    return [
        {"id": "planner", "name": "Planner", "stages": ("plan", "follow_up"), "task": "Turns the question of a case into read-only searches and decides whether more are needed.",
         "sees": "The case, the plan and the search results.", "tools": ("connector", "mcp", "threat_intelligence"),
         "without": "Without a usable plan the run stops.",
         "prompts": [("Plan", prompts.build_plan_prompt(_CASE, kind="hunt", connector=None, allowed_mcp_tools=[])),
                     ("Follow-up", prompts.build_followup_prompt(_CASE, queries=[], errors=[], connector=None, queries_left=0, **nothing))]},
        {"id": "analyst", "name": "Analyst", "stages": ("analyse",), "task": "Reads the collected evidence and writes findings that cite it.",
         "sees": "The case, the plan and the evidence.", "tools": (), "without": "Without a usable analysis the run ends without findings.",
         "prompts": [("Analysis", prompts.build_analysis_prompt(_CASE, kind="hunt", plan={}, intel=[], mcp_results=[], connector=None, **nothing))]},
        {"id": "challenger", "name": "Challenger", "stages": ("challenge",), "task": "Looks for reasons why an all-clear could be wrong. It can only add doubts.",
         "sees": "The question and the evidence, but not the first analysis.", "tools": (), "without": "If it does not run, the assessment lists that as a limitation.",
         "prompts": [("Challenge", prompts.build_challenge_prompt(_CASE, queries=[], errors=[], **nothing))]},
        {"id": "report_writer", "name": "Report writer", "stages": ("report",), "task": "Describes the findings in words. Volk's code writes the assessment itself.",
         "sees": "The analysis, not the raw evidence.", "tools": (), "without": "Without it the case keeps its findings, and a report can be created without AI.",
         "prompts": [("Report", prompts.build_report_prompt(_CASE, kind="hunt", analysis={}))]},
        {"id": "case_questions", "name": "Case questions", "stages": ("ask",), "task": "Answers questions about one case from what is stored in it.",
         "sees": "The stored case and its evidence.", "tools": (), "without": "Everything else keeps working.",
         "prompts": [("Question", prompts.build_ask_prompt(_CASE, question="(your question)", evidence=[]))]},
    ]


def agents(store: Store) -> dict[str, Any]:
    provider = store.get_provider(None)
    used = store.last_model_calls()
    out = []
    for step in _steps():
        calls = [used[s] for s in step["stages"] if s in used]
        last = max(calls, key=lambda c: c["at"], default=None)
        out.append({**{k: step[k] for k in ("id", "name", "task", "sees", "without")}, "stages": list(step["stages"]), "tools": list(step["tools"]),
                    # The marker around untrusted text is random in every request.
                    "prompts": [{"name": n, "text": re.sub(r'untrusted_data id="[0-9a-f]+"', 'untrusted_data id="(random)"', text)} for n, text in step["prompts"]],
                    "calls": sum(c["calls"] for c in calls), "last_used": {k: last[k] for k in ("at", "model", "provider_name", "case_id", "case_title", "case_kind", "run_id", "run_outcome")} if last else None})
    return {"agents": out, "rules": prompts.SYSTEM_GUARDRAILS, "prompt_version": prompts.PROMPT_VERSION,
            "model": {"provider_id": provider["id"], "provider_name": provider["name"], "model": provider.get("model") or ""} if provider else None}


def tools(store: Store) -> dict[str, Any]:
    """Every tool the AI could use. ``allowed`` says whether the next run may use it, ``reason`` says why not."""
    seen, out = store.tool_use(), []

    def add(source: str, key: str, item: dict[str, Any], **more: Any) -> None:
        use = seen.get((source, key)) or {}
        out.append({"source": source, "id": item["id"], "name": item["name"], "status": item.get("status") or "unverified", "last_checked_at": item.get("last_checked_at"), "last_error": item.get("last_error"),
                    "used_by": "planner", "calls_by_ai": use.get("calls_by_ai", 0), "calls_by_people": use.get("calls_by_people", 0), "cases": use.get("cases", 0), "last_used": use.get("last_used"), **more})

    connectors = store.list_connectors()
    default = store.get_connector(None)
    for c in connectors:
        add("connector", str(c["id"]), c, kind=c["kind"], server="", description="Runs read-only searches in this source.", allowed=bool(c["enabled"]), reason="" if c["enabled"] else "Switched off.", default=bool(default and default["id"] == c["id"]))
    for t in store.list_ti_providers():
        add("threat_intelligence", t["name"], t, kind=t["kind"], server="", description="Looks up file hashes and public addresses.", allowed=bool(t["enabled"]), reason="" if t["enabled"] else "Switched off.")
    names: dict[str, int] = {}
    rows = [(s, m) for s in store.list_mcp_servers() for m in store.list_mcp_tools(server_id=s["id"])]
    offered = lambda s, m: bool(s["enabled"] and m["allowed"] and m["read_only"])  # noqa: E731
    for s, m in rows:
        names[m["name"]] = names.get(m["name"], 0) + offered(s, m)
    for s, m in rows:
        reason = ("The server is switched off." if not s["enabled"] else "The server does not mark this tool as read-only." if not m["read_only"] else "The name of this tool suggests that it changes something." if not check_tool_name(m["name"])["allowed"]
                  else "Nobody has allowed it yet." if not m["allowed"] else "Allowed on more than one server, so Volk cannot tell which one is meant." if names[m["name"]] > 1 else "")
        add("mcp", f"{s['id']}:{m['name']}", {**m, "status": s.get("status"), "last_checked_at": s.get("last_checked_at"), "last_error": s.get("last_error")}, kind="mcp", server=s["name"], server_id=s["id"], description=m.get("description") or "", allowed=not reason, reason=reason)
    return {"tools": out, "counts": {"allowed": sum(t["allowed"] for t in out), "total": len(out)}}
