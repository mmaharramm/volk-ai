"""Per-integration internal CA certificates (.cer/.crt/.pem)."""
from __future__ import annotations

import base64
import json
import ssl
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import provider_plugins, tls
from app.connectors import CONNECTORS, build_connector
from app.db import Store
from app.mcp_client import HttpMCPClient
from app.providers import LLMProvider
from app.ti import TIProvider


def _cert(cn: str = "Corp Internal Root") -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER), cert.public_bytes(serialization.Encoding.PEM).decode()


DER, PEM = _cert()
DER2, PEM2 = _cert("Second Internal Issuing CA")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_ca_normalisation_accepts_der_pem_base64_and_rejects_bad_input():
    assert tls.normalise_ca_cert(_b64(DER)) == PEM
    assert tls.normalise_ca_cert("data:application/x-x509-ca-cert;base64," + _b64(DER)) == PEM
    assert tls.normalise_ca_cert(PEM2) == PEM2
    bundle = tls.normalise_ca_cert(PEM + PEM2)
    assert bundle.count("BEGIN CERTIFICATE") == 2 and bundle.endswith("\n")
    for bad in ("not a certificate", _b64(b"not a certificate"), "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"):
        with pytest.raises(tls.CACertError):
            tls.normalise_ca_cert(bad)
    with pytest.raises(tls.CACertError):
        tls.normalise_ca_cert("A" * 600_000)


def test_verify_for_builds_an_ssl_context_with_public_and_internal_roots():
    assert tls.verify_for("") is True
    assert tls.verify_for(PEM, verify_tls=False) is False
    ctx = tls.verify_for(PEM)
    assert isinstance(ctx, ssl.SSLContext)
    certs = ctx.get_ca_certs()
    assert any("Corp Internal Root" in str(c.get("subject")) for c in certs)
    assert len(certs) > 1  # public roots are still trusted


def _client(app):
    from fastapi.testclient import TestClient
    c = TestClient(app)
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies.get("volk_csrf") or ""})
    return c


def test_provider_ca_is_encrypted_hidden_replaced_and_cleared(csrf_client, demo_app):
    store = demo_app.state.store
    page = csrf_client.get("/providers").text
    assert 'name="ca_cert_file"' in page and "Internal CA" in page
    r = csrf_client.post("/api/providers", json={
        "name": "Corp Claude gateway", "kind": "anthropic", "model": "claude-test", "api_key": "sk-key",
        "base_url": "https://claude.internal.example", "config": {}, "ca_cert": _b64(DER),
    })
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    row = next(p for p in csrf_client.get("/api/providers").json()["providers"] if p["id"] == pid)
    assert row["has_ca_cert"] is True and "ca_cert" not in row
    assert "BEGIN CERTIFICATE" not in json.dumps(row) and _b64(DER) not in json.dumps(row)
    stored = store.get_provider(pid, include_secret=True)
    assert stored["ca_cert"] == PEM
    with store.connect() as conn:
        raw = conn.execute("SELECT ca_cert_enc FROM providers WHERE id = ?", (pid,)).fetchone()["ca_cert_enc"]
    assert raw and "BEGIN CERTIFICATE" not in raw and _b64(DER) not in raw
    assert any(a["action"] == "provider.added" and a["detail"].get("ca_cert") is True for a in store.list_audit(limit=80))
    assert PEM not in json.dumps(store.list_audit(limit=80))

    # Replacing keeps the old one when the new value is invalid.
    bad = csrf_client.post(f"/api/providers/{pid}", json={"ca_cert": "not-a-cert"})
    assert bad.status_code == 400 and "certificate" in bad.json()["error"].lower()
    assert store.get_provider(pid, include_secret=True)["ca_cert"] == PEM
    replaced = csrf_client.post(f"/api/providers/{pid}", json={"ca_cert": PEM2})
    assert replaced.status_code == 200 and store.get_provider(pid, include_secret=True)["ca_cert"] == PEM2
    cleared = csrf_client.post(f"/api/providers/{pid}", json={"clear_ca_cert": True})
    assert cleared.status_code == 200 and store.get_provider(pid)["has_ca_cert"] is False
    assert store.get_provider(pid, include_secret=True)["ca_cert"] == ""
    # CLI probes receive the stored CA internally, never in the response.
    r = csrf_client.post("/api/providers", json={"name": "Sub", "kind": "claude_code", "model": "sonnet", "config": {}, "ca_cert": PEM})
    assert r.status_code == 200
    sub_id = r.json()["id"]
    captured = {}

    def probe(kind, config=None, base_url=""):
        captured.update({"kind": kind, "config": config or {}})
        return {"kind": kind, "available": True, "ready": True, "version": "", "models": [], "message": "ok"}

    import app.main as main_mod
    original = main_mod.probe_plugin
    main_mod.probe_plugin = probe
    try:
        probe_resp = csrf_client.get(f"/api/providers/plugins?kind=claude_code&provider_id={sub_id}")
    finally:
        main_mod.probe_plugin = original
    assert probe_resp.status_code == 200
    assert captured["config"].get("_ca_cert") == PEM
    assert "BEGIN CERTIFICATE" not in probe_resp.text and "_ca_cert" not in probe_resp.text


def test_connector_ca_is_encrypted_used_for_http_and_can_disable_verification(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    page = csrf_client.get("/connectors").text
    assert 'name="ca_cert_file"' in page
    r = csrf_client.post("/api/connectors", json={
        "name": "Internal SIEM", "kind": "custom_http", "enabled": True, "ca_cert": _b64(DER),
        "config": {"base_url": "https://siem.internal", "search_path": "/query", "query_param": "q", "response_rows_path": "rows"},
    })
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    row = store.get_connector(cid)
    assert row["has_ca_cert"] is True and "ca_cert" not in row and "BEGIN CERTIFICATE" not in json.dumps(row)
    stored = store.get_connector(cid, include_secret=True)
    assert stored["ca_cert"] == PEM
    with store.connect() as conn:
        raw = conn.execute("SELECT ca_cert_enc FROM connectors WHERE id = ?", (cid,)).fetchone()["ca_cert_enc"]
    assert raw and "BEGIN CERTIFICATE" not in raw
    conn = build_connector(stored)
    assert isinstance(conn._verify(), ssl.SSLContext)
    captured = {}

    class FakeResp:
        status_code = 200

        def json(self):
            return {"rows": [], "complete": True}

    def fake_request(method, url, **kw):
        captured.update(kw)
        return FakeResp()

    monkeypatch.setattr("app.connectors.httpx.request", fake_request)
    conn.run_query("*", time_range="7d", limit=1)
    assert isinstance(captured["verify"], ssl.SSLContext)

    # verify_tls=false still disables verification; an invalid CA is refused without replacing the stored one.
    csrf_client.post(f"/api/connectors/{cid}", json={"config": {**stored["config"], "verify_tls": "false"}})
    assert build_connector(store.get_connector(cid, include_secret=True))._verify() is False
    bad = csrf_client.post(f"/api/connectors/{cid}", json={"ca_cert": "bad-cert"})
    assert bad.status_code == 400 and store.get_connector(cid, include_secret=True)["ca_cert"] == PEM
    assert csrf_client.post(f"/api/connectors/{cid}", json={"clear_ca_cert": True}).status_code == 200
    assert store.get_connector(cid)["has_ca_cert"] is False


def test_provider_http_calls_use_the_per_provider_ca(monkeypatch):
    seen = {}

    class Resp:
        status_code = 200
        headers = {}

    def fake_post(url, **kw):
        seen.update(kw)
        return Resp()

    monkeypatch.setattr("app.providers.httpx.post", fake_post)
    cfg = {"name": "Claude gateway", "kind": "anthropic", "model": "claude-test", "api_key": "k", "base_url": "https://claude.internal", "config": {}, "ca_cert": PEM}
    LLMProvider(cfg)._post("Test", "https://claude.internal/v1/messages", {})
    assert isinstance(seen["verify"], ssl.SSLContext)
    LLMProvider({**cfg, "ca_cert": ""})._post("Test", "https://claude.internal/v1/messages", {})
    assert seen["verify"] is True


def test_crowdstrike_and_ti_and_mcp_use_the_per_integration_ca(monkeypatch):
    captured = {}

    class Resp:
        status_code = 200

        def json(self):
            return {"access_token": "token"}

    def fake_cs(method, url, **kw):
        captured.update(kw)
        return Resp()

    cs_cfg = {"name": "CS", "kind": "crowdstrike_ngsiem", "config": {"base_url": "https://api.crowdstrike.internal"}, "secret": {"client_id": "a", "client_secret": "b"}, "ca_cert": PEM, "read_only": True}
    monkeypatch.setattr("app.connectors.httpx.request", fake_cs)
    CONNECTORS["crowdstrike_ngsiem"](cs_cfg)._token()
    assert isinstance(captured["verify"], ssl.SSLContext)

    ti_cfg = {"name": "TI", "kind": "custom_http", "config": {"base_url": "https://ti.internal", "verify_tls": "true"}, "api_key": "k", "ca_cert": PEM}
    ti = TIProvider(ti_cfg)
    assert isinstance(ti._verify(), ssl.SSLContext)
    assert TIProvider({**ti_cfg, "ca_cert": ""})._verify() is True
    assert TIProvider({**ti_cfg, "config": {"verify_tls": "false"}})._verify() is False

    client_seen = {}
    real_client = __import__("httpx").Client

    def fake_client(*args, **kwargs):
        client_seen.update(kwargs)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.mcp_client.httpx.Client", fake_client)
    client = HttpMCPClient({"transport": "http", "url": "https://mcp.internal.example/mcp", "ca_cert": PEM})
    assert isinstance(client_seen["verify"], ssl.SSLContext)
    client.close()


def test_ti_and_mcp_ca_fields_round_trip_without_exposing_the_certificate(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    assert 'name="ca_cert_file"' in csrf_client.get("/intel").text
    assert 'name="ca_cert_file"' in csrf_client.get("/mcp").text
    r = csrf_client.post("/api/ti-providers", json={"name": "TI internal", "kind": "custom_http", "api_key": "k", "config": {"base_url": "https://ti.internal"}, "ca_cert": PEM})
    assert r.status_code == 200, r.text
    tid = r.json()["id"]
    row = store.get_ti_provider(tid)
    assert row["has_ca_cert"] is True and "ca_cert" not in row and "BEGIN CERTIFICATE" not in json.dumps(row)
    assert store.get_ti_provider(tid, include_secret=True)["ca_cert"] == PEM

    import app.main as main_mod
    monkeypatch.setattr(main_mod, "discover_tools", lambda cfg: [])
    r = csrf_client.post("/api/mcp-servers", json={"name": "MCP internal", "transport": "http", "url": "https://mcp.internal.example/mcp", "ca_cert": _b64(DER)})
    assert r.status_code == 200, r.text
    mid = r.json()["id"]
    row = store.get_mcp_server(mid)
    assert row["has_ca_cert"] is True and "ca_cert" not in row and "BEGIN CERTIFICATE" not in json.dumps(row)
    assert store.get_mcp_server(mid, include_secret=True)["ca_cert"] == PEM
    assert csrf_client.post(f"/api/mcp-servers/{mid}", json={"clear_ca_cert": True}).status_code == 200
    assert store.get_mcp_server(mid)["has_ca_cert"] is False


def test_plugin_subprocess_gets_ca_files_and_proxy_but_still_no_volk_secrets(tmp_path, monkeypatch):
    marker = tmp_path / "seen.json"
    script = tmp_path / "fake_cli.py"
    script.write_text(
        "import json, os, sys\n"
        "paths = {k: os.environ.get(k) for k in ('SSL_CERT_FILE','NODE_EXTRA_CA_CERTS')}\n"
        "data = {'env': {k: os.environ.get(k) for k in ('HTTPS_PROXY','NO_PROXY','SSL_CERT_FILE','NODE_EXTRA_CA_CERTS','ANTHROPIC_API_KEY')}, "
        "'files': {k: open(v).read() for k, v in paths.items() if v}}\n"
        "json.dump(data, open(sys.argv[1], 'w'))\n",
        encoding="utf-8",
    )
    inherited = tmp_path / "inherited-root.pem"
    inherited.write_text(PEM2, encoding="ascii")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-must-not-leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:8080")
    monkeypatch.setenv("NO_PROXY", ".corp.example")
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(inherited))
    cfg = {"kind": "claude_code", "ca_cert": PEM, "config": {"timeout_seconds": 10}}
    provider_plugins._run("claude_code", [sys.executable, str(script), str(marker)], config=cfg, timeout=10, cwd=str(tmp_path))
    seen = json.loads(marker.read_text())
    assert seen["env"]["HTTPS_PROXY"] == "http://proxy.corp.example:8080"
    assert seen["env"]["NO_PROXY"] == ".corp.example"
    assert seen["env"]["ANTHROPIC_API_KEY"] is None
    assert seen["env"]["SSL_CERT_FILE"] and seen["env"]["NODE_EXTRA_CA_CERTS"]
    node_certs = x509.load_pem_x509_certificates(seen["files"]["NODE_EXTRA_CA_CERTS"].encode())
    assert {c.subject.rfc4514_string() for c in node_certs} == {"CN=Corp Internal Root", "CN=Second Internal Issuing CA"}
    assert PEM.strip() in seen["files"]["SSL_CERT_FILE"] and PEM2.strip() in seen["files"]["SSL_CERT_FILE"]
    assert seen["files"]["SSL_CERT_FILE"].count("BEGIN CERTIFICATE") > 2  # public roots remain for other destinations
    assert not Path(seen["env"]["SSL_CERT_FILE"]).exists() and not Path(seen["env"]["NODE_EXTRA_CA_CERTS"]).exists()

    env = provider_plugins._env("claude_code")
    assert env["NODE_EXTRA_CA_CERTS"] == str(inherited) and env["HTTPS_PROXY"] == "http://proxy.corp.example:8080"
    assert "ANTHROPIC_API_KEY" not in env
