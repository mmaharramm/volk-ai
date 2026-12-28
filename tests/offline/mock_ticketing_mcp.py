#!/usr/bin/env python3
"""Example read-only MCP server for Volk.

A tiny stdio MCP server that exposes a fictional ticketing and asset-ownership
lookup. It is useful for testing MCP discovery, tool allow-listing and read-only
tool calls without connecting a real ITSM system.

Run manually:  python examples/mock_ticketing_mcp.py
Protocol:      MCP stdio (newline-delimited JSON-RPC 2.0)
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

DATA_PATH = Path(__file__).with_name("mock_mcp_data.json")


def load_data() -> dict:
    try:
        return json.loads(DATA_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {"tickets": [], "assets": []}


TOOLS = [
    {
        "name": "search_tickets",
        "description": "Search read-only service tickets by keyword. Returns ticket id, summary, status, assignee and asset.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Keyword to match in ticket summary or id."}},
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_ticket",
        "description": "Read one service ticket and its comments by ticket id. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {"ticket_id": {"type": "string"}},
            "required": ["ticket_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_asset_owner",
        "description": "Look up the business owner and criticality of an asset by hostname. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {"hostname": {"type": "string"}},
            "required": ["hostname"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
]


def call_tool(name: str, args: dict) -> tuple[str, bool]:
    data = load_data()
    if name == "search_tickets":
        q = str(args.get("query") or "").strip().lower()
        matches = [t for t in data.get("tickets", []) if q in json.dumps(t).lower()]
        return json.dumps({"count": len(matches), "tickets": matches[:20]}, indent=2), False
    if name == "get_ticket":
        tid = str(args.get("ticket_id") or "")
        for t in data.get("tickets", []):
            if str(t.get("id")) == tid:
                return json.dumps(t, indent=2), False
        return json.dumps({"error": f"Ticket {tid} not found"}), True
    if name == "get_asset_owner":
        host = str(args.get("hostname") or "").strip().lower()
        for a in data.get("assets", []):
            if str(a.get("hostname", "")).lower() == host:
                return json.dumps(a, indent=2), False
        return json.dumps({"error": f"No asset record for {host}"}), True
    return json.dumps({"error": f"Unknown tool: {name}"}), True


def send(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle(msg: dict) -> None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    # Notifications have no id; never reply to them.
    if req_id is None:
        return
    if method == "initialize":
        send({
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "volk-mock-ticketing", "version": "1.0.0"},
            },
        })
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        text, is_error = call_tool(str(name), args if isinstance(args, dict) else {})
        send({
            "jsonrpc": "2.0", "id": req_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
        })
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    else:
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict):
            handle(msg)


if __name__ == "__main__":
    main()
