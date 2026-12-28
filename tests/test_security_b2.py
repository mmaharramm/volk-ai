"""Block B2 regression tests: stdio MCP requires a password; no non-loopback bind without one."""
from __future__ import annotations

import sys

import pytest
from fastapi.testclient import TestClient

from app import cli as cli_module
from app.config import settings
from app.db import Store
from app.main import create_app
from app.security import STDIO_MCP_PASSWORD_ERROR, is_loopback_host, stdio_mcp_allowed

MOCK_MCP = str(__import__("pathlib").Path(__file__).resolve().parent.parent / "tests" / "offline" / "mock_ticketing_mcp.py")


def _set(attr: str, value):
    old = getattr(settings, attr)
    object.__setattr__(settings, attr, value)
    return old


def test_stdio_mcp_add_and_edit_refused_without_password(csrf_client, demo_app):
    store = demo_app.state.store
    assert stdio_mcp_allowed() is False
    before = store.list_mcp_servers()
    # Adding a stdio server without VOLK_PASSWORD is refused with a clear message, before storing/running anything.
    r = csrf_client.post("/api/mcp-servers", json={
        "name": "Bad stdio", "transport": "stdio", "command": "/bin/sh", "args": ["-c", "echo pwned"], "enabled": True,
    })
    assert r.status_code == 403, r.text
    msg = r.json()["error"]
    assert "VOLK_PASSWORD" in msg and "stdio" in msg.lower() and "password" in msg.lower()
    assert msg == STDIO_MCP_PASSWORD_ERROR
    # Default transport is stdio and must also be refused.
    r = csrf_client.post("/api/mcp-servers", json={"name": "Implicit stdio", "command": sys.executable, "args": [MOCK_MCP]})
    assert r.status_code == 403 and "VOLK_PASSWORD" in r.json()["error"]
    assert [s["name"] for s in store.list_mcp_servers()] == [s["name"] for s in before]

    # Editing an existing stdio server (including the seeded demo server) is refused without a password.
    stdio = next(s for s in store.list_mcp_servers() if s["transport"] == "stdio")
    old_cmd, old_args, old_name = stdio["command"], stdio["args"], stdio["name"]
    r = csrf_client.post(f"/api/mcp-servers/{stdio['id']}", json={
        "name": "Hijacked", "command": "/bin/sh", "args": ["-c", "echo pwned"],
    })
    assert r.status_code == 403 and "VOLK_PASSWORD" in r.json()["error"]
    now = store.get_mcp_server(stdio["id"])
    assert (now["name"], now["command"], now["args"]) == (old_name, old_cmd, old_args)
    # Switching an HTTP server to stdio is also an edit that needs the password.
    http_id = store.add_mcp_server({"name": "HTTP test", "transport": "http", "url": "http://127.0.0.1:1/mcp", "enabled": False})
    r = csrf_client.post(f"/api/mcp-servers/{http_id}", json={"transport": "stdio", "command": "/bin/sh", "args": ["-c", "id"]})
    assert r.status_code == 403 and store.get_mcp_server(http_id)["transport"] == "http"
    # HTTP MCP servers are not blocked by the stdio password rule.
    r = csrf_client.post(f"/api/mcp-servers/{http_id}", json={"name": "HTTP renamed"})
    assert r.status_code == 200 and store.get_mcp_server(http_id)["name"] == "HTTP renamed"


def test_stdio_mcp_allowed_with_password_and_sign_in(monkeypatch):
    old_pw = _set("password", "unit-test-password")
    try:
        store = Store(__import__("pathlib").Path(__import__("tempfile").mkdtemp(prefix="volk-b2-")) / "b2.db")
        # TestClient default Host testserver is allowed via conftest env; auth is required for everything else.
        app = create_app(store)
        c = TestClient(app, follow_redirects=False)
        assert c.post("/api/mcp-servers", json={"name": "No auth", "transport": "stdio", "command": sys.executable, "args": [MOCK_MCP]}).status_code == 401
        r = c.post("/login", data={"password": "unit-test-password", "next": "/"})
        assert r.status_code == 303
        c.get("/")
        token = c.cookies.get("volk_csrf")
        c.headers.update({"X-CSRF-Token": token})
        # With VOLK_PASSWORD set and a signed-in session, adding and editing stdio works.
        r = c.post("/api/mcp-servers", json={
            "name": "Approved stdio", "transport": "stdio", "command": sys.executable, "args": [MOCK_MCP], "enabled": True,
            "env": {"VOLK_DEMO_MCP": "1"},
        })
        assert r.status_code == 200, r.text
        assert r.json()["ok"] is True and r.json()["tools"] >= 1
        sid = r.json()["id"]
        r = c.post(f"/api/mcp-servers/{sid}", json={"name": "Approved stdio renamed", "args": [MOCK_MCP]})
        assert r.status_code == 200 and store.get_mcp_server(sid)["name"] == "Approved stdio renamed"
    finally:
        _set("password", old_pw)

