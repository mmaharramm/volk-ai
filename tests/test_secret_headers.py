"""Extra HTTP headers for custom integrations are encrypted secrets, never plaintext config."""
from __future__ import annotations

import json
import sqlite3

import httpx
import pytest
import respx

from app.connectors import CONNECTORS
from app.db import Store
from app.ti import TIProvider


@respx.mock
def test_custom_connector_headers_are_encrypted_and_hidden(csrf_client, demo_app):
    store = demo_app.state.store
    secret_headers = json.dumps({"Authorization": "Bearer extra-secret-123", "X-Tenant": "house"})
    r = csrf_client.post("/api/connectors", json={
        "name": "House Headers API", "kind": "custom_http", "enabled": True,
        "config": {"base_url": "https://siem.internal", "search_path": "/query", "headers_json": secret_headers},
    })
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    page = csrf_client.get("/connectors").text
    assert "extra-secret-123" not in page and "House Headers API" in page
    public = store.get_connector(cid)
    assert "headers_json" not in public["config"] and "secret" not in public
    stored = store.get_connector(cid, include_secret=True)
    assert json.loads(stored["secret"]["headers_json"]) == {"Authorization": "Bearer extra-secret-123", "X-Tenant": "house"}
    with store.connect() as conn:
        row = conn.execute("SELECT config_json, secret_enc FROM connectors WHERE id = ?", (cid,)).fetchone()
    assert "extra-secret-123" not in row["config_json"] and "extra-secret-123" not in row["secret_enc"]

    # Editing another field preserves the encrypted headers; supplying new headers replaces them.
    r = csrf_client.post(f"/api/connectors/{cid}", json={"name": "House Headers API renamed", "config": {"base_url": "https://siem.internal", "search_path": "/v2/query"}})
    assert r.status_code == 200, r.text
    stored = store.get_connector(cid, include_secret=True)
    assert stored["config"]["search_path"] == "/v2/query"
    assert json.loads(stored["secret"]["headers_json"])["X-Tenant"] == "house"
    r = csrf_client.post(f"/api/connectors/{cid}", json={"secret": {"headers_json": json.dumps({"X-New": "new-value"})}})
    assert r.status_code == 200, r.text
    stored = store.get_connector(cid, include_secret=True)
    assert json.loads(stored["secret"]["headers_json"]) == {"X-New": "new-value"}
    # Invalid header injection is refused and does not replace the stored value.
    r = csrf_client.post(f"/api/connectors/{cid}", json={"secret": {"headers_json": json.dumps({"X-Bad": "ok\r\nInjected: 1"})}})
    assert r.status_code == 400 and "invalid header" in r.json()["error"].lower()
    assert json.loads(store.get_connector(cid, include_secret=True)["secret"]["headers_json"]) == {"X-New": "new-value"}

    route = respx.get("https://siem.internal/v2/query").mock(return_value=httpx.Response(200, json={"rows": [], "complete": True}))
    conn = CONNECTORS["custom_http"](store.get_connector(cid, include_secret=True))
    conn.run_query("*", time_range="7d", limit=1)
    req = route.calls[0].request
    assert req.headers["x-new"] == "new-value" and "authorization" not in req.headers


@respx.mock
def test_custom_ti_basic_auth_is_encrypted_and_hidden(csrf_client, demo_app):
    store = demo_app.state.store
    r = csrf_client.post("/api/ti-providers", json={
        "name": "House Basic TI", "kind": "custom_http", "enabled": True,
        "username": "svc-basic", "password": "basic-secret-789",
        "config": {"base_url": "https://ti.internal", "lookup_path": "/lookup"},
    })
    assert r.status_code == 200, r.text
    tid = r.json()["id"]
    public = store.get_ti_provider(tid)
    assert public["has_basic_auth"] is True and "svc-basic" not in json.dumps(public) and "basic-secret-789" not in json.dumps(public)
    page = csrf_client.get("/intel").text
    assert "svc-basic" not in page and "basic-secret-789" not in page and "Stored encrypted" in page
    stored = store.get_ti_provider(tid, include_secret=True)
    assert stored["username"] == "svc-basic" and stored["password"] == "basic-secret-789"
    with store.connect() as conn:
        row = conn.execute("SELECT api_key_enc, username_enc, password_enc, headers_enc, config_json FROM ti_providers WHERE id = ?", (tid,)).fetchone()
    assert "basic-secret-789" not in json.dumps(dict(row)) and "svc-basic" not in json.dumps(dict(row))
    route = respx.get("https://ti.internal/lookup").mock(return_value=httpx.Response(200, json={"verdict": "malicious"}))
    out = TIProvider(stored).lookup("8.8.8.8")
    assert out["verdict"] == "malicious" and route.calls[0].request.headers["authorization"].startswith("Basic ")
    # Editing without credential fields keeps them; supplying a new password replaces them; clearing removes them.
    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"name": "House Basic TI renamed", "config": stored["config"]})
    assert r.status_code == 200 and store.get_ti_provider(tid, include_secret=True)["password"] == "basic-secret-789"
    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"username": "svc-new", "password": "new-secret-000"})
    assert r.status_code == 200
    stored = store.get_ti_provider(tid, include_secret=True)
    assert stored["username"] == "svc-new" and stored["password"] == "new-secret-000"
    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"clear_basic_auth": True})
    assert r.status_code == 200 and store.get_ti_provider(tid)["has_basic_auth"] is False


@respx.mock
def test_custom_ti_headers_are_encrypted_and_hidden(csrf_client, demo_app):
    store = demo_app.state.store
    r = csrf_client.post("/api/ti-providers", json={
        "name": "House TI Headers", "kind": "custom_http", "enabled": True,
        "api_key": "house-ti-key",
        "headers_json": json.dumps({"X-Tenant": "ti-secret-456"}),
        "config": {"base_url": "https://ti.internal", "lookup_path": "/lookup"},
    })
    assert r.status_code == 200, r.text
    tid = r.json()["id"]
    page = csrf_client.get("/intel").text
    assert "ti-secret-456" not in page and "house-ti-key" not in page
    public = store.get_ti_provider(tid)
    assert "headers_json" not in public["config"] and "headers" not in public and public["has_headers"] is True
    stored = store.get_ti_provider(tid, include_secret=True)
    assert stored["headers"] == {"X-Tenant": "ti-secret-456"}
    with store.connect() as conn:
        row = conn.execute("SELECT config_json, headers_enc FROM ti_providers WHERE id = ?", (tid,)).fetchone()
    assert "ti-secret-456" not in row["config_json"] and "ti-secret-456" not in row["headers_enc"]
    route = respx.get("https://ti.internal/lookup").mock(return_value=httpx.Response(200, json={"verdict": "malicious"}))
    out = TIProvider(stored).lookup("8.8.8.8")
    assert out["verdict"] == "malicious" and route.calls[0].request.headers["x-tenant"] == "ti-secret-456"
    # Editing preserves headers; explicit new headers replace them; invalid header is refused.
    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"name": "House TI Headers renamed", "config": {"base_url": "https://ti.internal", "lookup_path": "/v2/lookup"}})
    assert r.status_code == 200, r.text
    assert store.get_ti_provider(tid, include_secret=True)["headers"] == {"X-Tenant": "ti-secret-456"}
    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"headers_json": json.dumps({"X-Other": "changed"})})
    assert r.status_code == 200 and store.get_ti_provider(tid, include_secret=True)["headers"] == {"X-Other": "changed"}
    r = csrf_client.post(f"/api/ti-providers/{tid}", json={"headers_json": json.dumps({"X-Bad": "x\ny"})})
    assert r.status_code == 400 and store.get_ti_provider(tid, include_secret=True)["headers"] == {"X-Other": "changed"}


def test_legacy_plaintext_headers_are_migrated_to_encrypted_storage(tmp_path):
    db = tmp_path / "volk.db"
    store = Store(db)
    with store.connect() as conn:
        conn.execute("INSERT INTO connectors(name, kind, config_json, secret_enc, enabled, read_only, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                     ("Legacy", "custom_http", json.dumps({"base_url": "https://siem.internal", "headers_json": json.dumps({"Authorization": "Bearer legacy-secret"})}),
                      None, 1, 1, "unverified", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
        conn.execute("INSERT INTO ti_providers(name, kind, api_key_enc, config_json, enabled, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                     ("Legacy TI", "custom_http", None, json.dumps({"base_url": "https://ti.internal", "headers_json": json.dumps({"X-Key": "legacy-ti-secret"})}),
                      1, "unverified", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
    migrated = Store(db)  # startup migration moves legacy plaintext header JSON into encrypted storage
    with migrated.connect() as conn:
        c = conn.execute("SELECT config_json, secret_enc FROM connectors").fetchone()
        t = conn.execute("SELECT config_json, headers_enc FROM ti_providers").fetchone()
    assert "legacy-secret" not in c["config_json"] and "legacy-secret" not in c["secret_enc"]
    assert "legacy-ti-secret" not in t["config_json"] and "legacy-ti-secret" not in t["headers_enc"]
    conn = migrated.list_connectors(include_secret=True)[0]
    ti = migrated.list_ti_providers(include_secret=True)[0]
    assert json.loads(conn["secret"]["headers_json"]) == {"Authorization": "Bearer legacy-secret"}
    assert ti["headers"] == {"X-Key": "legacy-ti-secret"}
    raw = sqlite3.connect(db)
    assert b"legacy-secret" not in bytes(raw.execute("SELECT config_json || COALESCE(secret_enc,'') FROM connectors").fetchone()[0], "utf8")
    raw.close()


def test_existing_secret_key_file_permissions_are_tightened(tmp_path):
    from app.security import SecretBox
    key_path = tmp_path / "secret.key"
    key_path.write_bytes(b"x" * 44)
    key_path.chmod(0o644)
    box = SecretBox(key_path=key_path, env_key="")
    with pytest.raises(Exception):
        # An invalid key is fine here: loading it must still restrict the file mode first.
        _ = box.fernet
    assert oct(key_path.stat().st_mode & 0o777) == "0o600"


def test_webhook_urls_are_encrypted_at_rest_but_visible_only_to_admins(csrf_client, demo_app, store):
    from app.db import Store
    r = csrf_client.post("/api/notify/channels", json={
        "name": "Hooks", "url": "https://hooks.example/T0/secret-part", "events": ["case.closed"], "enabled": True,
    })
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    with store.connect() as conn:
        row = conn.execute("SELECT url, url_enc FROM notify_channels WHERE id = ?", (cid,)).fetchone()
    assert row["url"] == "" and "secret-part" not in row["url_enc"]
    assert "secret-part" in csrf_client.get("/api/notify/channels").text
    assert "secret-part" in store.get_notify_channel(cid)["url"]
    # Legacy plaintext URLs migrate on startup.
    with store.connect() as conn:
        conn.execute("UPDATE notify_channels SET url=?, url_enc=NULL WHERE id=?", ("https://hooks.example/legacy-secret", cid))
    migrated = Store(store.path, box=store.box)
    assert "legacy-secret" in migrated.get_notify_channel(cid)["url"]
    with migrated.connect() as conn:
        row = conn.execute("SELECT url, url_enc FROM notify_channels WHERE id = ?", (cid,)).fetchone()
    assert row["url"] == "" and "legacy-secret" not in row["url_enc"]
