"""Stand-ins for a model, a log platform, threat intelligence and an MCP server. Tests only; the app never loads them."""
from __future__ import annotations

import json
import re
import threading
from typing import Any

from app import connectors, ti
from app.config import settings
from app.connectors import BaseConnector, QueryResult, _columns
from app.iocs import defang
from app.workflow import Workflow

from . import engine
from .data import DEMO_TI, demo_dataset, scenario_for_text

_now = threading.local()
_ROWS_FOR: dict[str, str] = {}  # query text -> which made-up rows it gets


class MockConnector(BaseConnector):
    kind = "mock"
    query_language = "crowdstrike_cql"
    no_checks = "This is made-up test data, so there is no real log source to check."

    def test(self) -> dict[str, Any]:
        return {"ok": True, "message": "Made-up test data."}

    def run_query(self, query: str, *, time_range: str = "7d", limit: int | None = None, metadata: dict[str, Any] | None = None) -> QueryResult:
        self._check_read_only()
        dataset = _ROWS_FOR.get(query) or scenario_for_text(query)
        rows = demo_dataset(dataset)
        if self.config.get("inject_text"):  # hostile text inside telemetry
            rows.append({**(rows[-1] if rows else {}), "CommandLine": str(self.config["inject_text"])})
        cap, total = int(limit or settings.max_query_rows), len(rows)
        return QueryResult(rows=rows[:cap], columns=_columns(rows[:cap]), row_count=total, truncated=total > cap, metadata={"note": "Made-up test data."})


def _answer(store: Any, case_id: str, prompt: str, provider: dict[str, Any]) -> dict[str, Any]:
    shown = list(dict.fromkeys(re.findall(r"EV-[A-F0-9]{6,12}", prompt)))
    records = [e for e in (store.get_evidence(x) for x in shown) if e]
    case = store.get_case(case_id or (records[0]["case_id"] if records else ""))
    if prompt.startswith("TASK: Build"):
        connector = store.get_connector((case["data"] or {}).get("connector_id")) or store.get_connector(None)
        plan = (engine.plan_hunt if case["kind"] == "hunt" else engine.plan_ir)(case, connector, store.list_mcp_tools(allowed_only=True))
        for q in plan["plan"]["planned_queries"]:
            _ROWS_FOR[q["query"]] = plan["scenario"]
        return plan
    if prompt.startswith("TASK: Follow"):
        return {"done": True, "queries": []}
    if prompt.startswith("TASK: Challenge"):
        quotes = []
        for e in records:
            for i, row in enumerate(e.get("rows") or []):
                if field := next((k for k, v in row.items() if isinstance(v, str) and len(v) > 2), None):
                    quotes.append({"evidence_id": e["id"], "row_index": i, "field": field, "quote": row[field][:200]})
                    break
        return {"objections": [], "reviewed_evidence_ids": shown, "reviewed_rows": quotes}
    if prompt.startswith("TASK: Analyse"):
        return engine.analyze(case, records, [])
    if prompt.startswith("TASK: Answer"):
        return {"answer": f"The case holds {len(shown)} evidence record(s).", "citations": shown[:5], "uncertainty": "Prewritten answer."}
    return engine.make_report(case, {**case["data"], "scenario": engine._scenario(case)})


def install() -> None:
    """Teach the app the test-only kinds ``mock`` and ``demo``."""
    connectors.CONNECTORS["mock"] = MockConnector
    real_model, real_run = Workflow._llm_json, Workflow.run_case

    def run_case(self: Workflow, case_id: str, *args: Any, **kw: Any) -> Any:
        _now.case = case_id
        try:
            return real_run(self, case_id, *args, **kw)
        finally:
            _now.case = ""

    def model(self: Workflow, provider: dict[str, Any], system: str, user: str, **kw: Any) -> Any:
        if provider["kind"] != "demo":
            return real_model(self, provider, system, user, **kw)
        out = _answer(self.store, getattr(_now, "case", ""), user, provider)
        return out, {"input_tokens": 0, "output_tokens": 0, "duration_ms": 0, "model": "demo-methodology-v1", "_response_text": json.dumps(out, default=str)}

    Workflow.run_case, Workflow._llm_json = run_case, model  # type: ignore[method-assign]
    real_lookup, real_test = ti.TIProvider.lookup, ti.TIProvider.test

    def lookup(self: Any, indicator: str, indicator_type: str | None = None) -> dict[str, Any]:
        if self.kind != "demo":
            return real_lookup(self, indicator, indicator_type)
        ind, itype = ti.prepare_indicator(indicator, indicator_type, owned_domains=self.owned_domains, mode=self.mode, allow_auto_domains=True)
        if rec := DEMO_TI.get(ind) or DEMO_TI.get(ind.lower()):
            return dict(rec, provider=self.name)
        return {"provider": self.name, "indicator": defang(ind), "indicator_type": itype or "unknown", "verdict": "unknown", "score": None, "tags": [], "summary": "No record.", "references": [], "details": {}}

    ti.TIProvider.lookup = lookup  # type: ignore[method-assign]
    ti.TIProvider.test = lambda self: {"ok": True, "message": "Made-up test data."} if self.kind == "demo" else real_test(self)  # type: ignore[method-assign]
