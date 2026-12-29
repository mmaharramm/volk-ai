"""Review fixes for Claude Code TLS/proxy errors, model IDs and CA handling."""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import provider_plugins, tls
from app.providers import LLMProvider
from app.providers import test_provider as run_provider_test
from app.workflow import Workflow, WorkflowError

MARKERS = (
    "SYNTHETIC_BEARER_MARKER_7731",
    "sk-ant-SYNTHETIC_JSON_MARKER_8842",
    "PROXY_SECRET_MARKER_9953",
    "PEM_MARKER_1164",
)


def _cert(cn="Corp Root", *, ca=True, not_before_days=-1, not_after_days=365, key=None):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=not_before_days))
        .not_valid_after(now + timedelta(days=not_after_days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER), cert.public_bytes(serialization.Encoding.PEM).decode()


PEM_ROOT = _cert("Corp Root")[1]
PEM_ROOT2 = _cert("Corp Root Two")[1]


def _script(tmp_path: Path, name: str, *, completion_stdout: str = "", completion_stderr: str = "",
            completion_exit: int = 1, auth_stdout: str = "", auth_stderr: str = "", auth_exit: int = 1,
            capture: Path | None = None, success: bool = False) -> str:
    if success:
        completion_stdout = json.dumps({
            "type": "result", "subtype": "success", "is_error": False,
            "result": json.dumps({"ok": True}), "stop_reason": "end_turn",
            "modelUsage": {"claude-test": {"inputTokens": 1}}, "usage": {"input_tokens": 1, "output_tokens": 1},
        })
        completion_exit = 0
    body = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    print('2.1.358 (Claude Code)')\n"
        "    sys.exit(0)\n"
        f"capture = {str(capture) if capture else None!r}\n"
        "if capture:\n"
        "    data = {'args': args, 'env': {k: os.environ.get(k) for k in ('NODE_EXTRA_CA_CERTS','SSL_CERT_FILE','HTTPS_PROXY')}}\n"
        "    for k in ('NODE_EXTRA_CA_CERTS','SSL_CERT_FILE'):\n"
        "        p = os.environ.get(k)\n"
        "        data.setdefault('files', {})[k] = open(p).read() if p and os.path.isfile(p) else ''\n"
        "    json.dump(data, open(capture, 'w'))\n"
        "if args == ['auth', 'status']:\n"
        f"    sys.stdout.write({auth_stdout!r})\n"
        f"    sys.stderr.write({auth_stderr!r})\n"
        f"    sys.exit({auth_exit})\n"
        f"sys.stdout.write({completion_stdout!r})\n"
        f"sys.stderr.write({completion_stderr!r})\n"
        f"sys.exit({completion_exit})\n"
    )
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def _add_provider(csrf_client, script: str, *, model: str = "sonnet", name: str = "Claude CLI"):
    r = csrf_client.post("/api/providers", json={
        "name": name, "kind": "claude_code", "model": model, "config": {"cli_path": script},
    })
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _audit_text(store) -> str:
    return json.dumps(store.list_audit(limit=500), default=str)


def test_cli_markers_are_never_saved_to_health_api_audit_or_workflow(store, csrf_client, demo_app, tmp_path):
    script = _script(
        tmp_path, "leaky-claude",
        completion_stderr=f"Authorization: Bearer {MARKERS[0]}\nhttp://user:{MARKERS[2]}@proxy.corp:3128 failed\n",
        completion_stdout=json.dumps({"type": "result", "is_error": True, "api_error_status": 500,
                                      "result": f"{MARKERS[1]} -----BEGIN CERTIFICATE----- {MARKERS[3]}"}),
    )
    pid = _add_provider(csrf_client, script)
    tested = csrf_client.post(f"/api/providers/{pid}/test")
    assert tested.status_code == 200 and tested.json()["ok"] is False
    body = tested.json()
    assert body["error_code"] and body["stage"]
    assert body["http_status"] == 500 and body["exit_code"] == 1
    assert all(m not in tested.text for m in MARKERS)
    listed = csrf_client.get("/api/providers").text
    assert all(m not in listed for m in MARKERS)
    row = store.get_provider(pid)
    assert row["health"] == "error" and all(m not in str(row) for m in MARKERS)
    audit = _audit_text(store)
    assert all(m not in audit for m in MARKERS)
    tested_audit = next(a for a in store.list_audit(limit=500) if a["action"] == "provider.tested")
    assert tested_audit["detail"]["provider_id"] == pid and tested_audit["detail"]["outcome"] == "failed"
    assert tested_audit["detail"]["error_code"] == body["error_code"] and tested_audit["detail"]["stage"] == body["stage"]
    assert tested_audit["detail"]["http_status"] == 500 and tested_audit["detail"]["exit_code"] == 1

    case = store.create_case("hunt", "Provider failure", {
        "hypothesis": "An adversary is testing whether a failing gateway leaks credentials.",
        "disproving_condition": "No credential marker appears in any stored record.",
        "asset_scope": "Finance workstations",
    }, phase="intake", priority_score=5, owner="ana")
    with pytest.raises(WorkflowError) as exc:
        Workflow(store).run_case(case["id"], provider_id=pid)
    assert all(m not in str(exc.value) for m in MARKERS)
    run = store.list_runs(case["id"], limit=1)[0]
    assert run["status"] == "failed" and run["data"]["error_code"] and run["data"]["error_stage"] == "completion"
    assert run["data"]["provider_id"] == pid
    assert run["data"]["http_status"] == 500 and run["data"]["exit_code"] == 1
    assert all(m not in json.dumps(run, default=str) for m in MARKERS)
    events = json.dumps(store.list_run_events(run["id"]), default=str)
    assert all(m not in events for m in MARKERS)
    assert all(m not in json.dumps(store.get_case(case["id"]), default=str) for m in MARKERS)
    failed_audit = next(a for a in store.list_audit(limit=500) if a["action"] == "workflow.run.failed")
    assert failed_audit["detail"]["error_code"] == run["data"]["error_code"]
    assert failed_audit["detail"]["error_stage"] == "completion" and failed_audit["detail"]["provider_id"] == pid
    assert failed_audit["detail"]["outcome"] == "failed"
    assert failed_audit["detail"]["http_status"] == 500 and failed_audit["detail"]["exit_code"] == 1
    assert all(m not in _audit_text(store) for m in MARKERS)


@pytest.mark.parametrize("mode,code,word,forbidden", [
    ("tls", "tls_certificate", "certificate", "not signed in"),
    ("proxy", "proxy_auth", "407", "not signed in"),
    ("401", "not_authenticated", "sign-in", "certificate"),
    ("403", "forbidden", "403", "not signed in"),
    ("404", "model_or_route", "model", "not signed in"),
    ("429", "rate_limit", "limit", "not signed in"),
    ("exit1", "cli_failed", "exit 1", "not signed in"),
    ("invalid_probe", "invalid_probe_output", "unexpected response", "not signed in"),
])
def test_probe_and_test_report_the_right_remediation(tmp_path, mode, code, word, forbidden):
    if mode == "tls":
        script = _script(tmp_path, "p-tls", completion_stderr="unable to get local issuer certificate", auth_stderr="unable to get local issuer certificate")
    elif mode == "proxy":
        script = _script(tmp_path, "p-proxy", completion_stderr="proxy authentication required (407)", auth_stderr="proxy authentication required (407)")
    elif mode in ("401", "403", "404", "429"):
        status = int(mode)
        reason = {"401": "unauthorized", "403": "organization model policy denied access",
                  "404": "unknown model or route", "429": "rate limit exceeded"}[mode]
        payload = json.dumps({"type": "result", "is_error": True, "api_error_status": status, "result": reason})
        script = _script(tmp_path, f"p-{mode}", completion_stdout=payload, auth_stdout=payload)
    elif mode == "exit1":
        script = _script(tmp_path, "p-exit", completion_stderr="something went wrong", auth_stderr="something went wrong")
    else:
        script = _script(tmp_path, "p-invalid", auth_stdout="not json", auth_exit=0)
    probe = provider_plugins.probe_claude_code({"cli_path": script})
    assert probe["ready"] is False and probe["code"] == code
    assert word in probe["message"].lower()
    if mode != "invalid_probe":
        assert forbidden not in probe["message"].lower()
    if mode != "401":
        assert "claude auth login" not in probe["message"].lower()
    if mode != "invalid_probe":
        result = run_provider_test({"name": "CLI", "kind": "claude_code", "model": "sonnet", "config": {"cli_path": script}})
        assert result["ok"] is False and result["error_code"] == code and result["stage"] == "completion"
        assert word in result["message"].lower() and forbidden not in result["message"].lower()
        if mode in ("401", "403", "404", "429"):
            assert result["http_status"] == int(mode) and result["exit_code"] == 1
        if mode == "exit1":
            assert result["http_status"] is None and result["exit_code"] == 1


def test_generic_probe_json_does_not_hide_tls_error_on_stderr(tmp_path):
    script = _script(tmp_path, "p-generic", auth_stdout=json.dumps({"loggedIn": False, "note": "generic"}),
                     auth_stderr="Error: self-signed certificate in certificate chain", auth_exit=0)
    probe = provider_plugins.probe_claude_code({"cli_path": script})
    assert probe["code"] == "tls_certificate" and probe["ready"] is False
    assert "certificate" in probe["message"].lower() and "not signed in" not in probe["message"].lower()


def test_logged_out_probe_keeps_login_remediation(tmp_path):
    script = _script(tmp_path, "p-out", auth_stdout=json.dumps({"loggedIn": False}), auth_exit=0)
    probe = provider_plugins.probe_claude_code({"cli_path": script})
    assert probe["code"] == "not_authenticated" and "claude auth login" in probe["message"].lower()


def test_model_ids_round_trip_without_truncation_and_bad_edits_keep_prior_record(csrf_client, demo_app):
    store = demo_app.state.store
    count = len(store.list_providers())
    model_example = "db-cld-opus-4-6"
    model_punct = "db+cld@v2"
    model_160 = "a" * 159 + "Z"
    model_161 = model_160 + "Q"
    r = csrf_client.post("/api/providers", json={"name": "Exact IDs", "kind": "claude_code", "model": model_example, "config": {}})
    assert r.status_code == 200
    pid = r.json()["id"]
    assert store.get_provider(pid)["model"] == model_example
    r = csrf_client.post("/api/providers", json={"name": "Long ID", "kind": "claude_code", "model": model_160, "config": {}})
    assert r.status_code == 200
    long_id = r.json()["id"]
    assert store.get_provider(long_id)["model"] == model_160
    r = csrf_client.post("/api/providers", json={"name": "Too long", "kind": "claude_code", "model": model_161, "config": {}})
    assert r.status_code == 400 and "160" in r.json()["error"] and len(store.list_providers()) == count + 2
    for bad in (model_161, "   ", "embedded space", "-leading-dash"):
        r = csrf_client.post(f"/api/providers/{pid}", json={"model": bad})
        assert r.status_code == 400, bad
        assert store.get_provider(pid)["model"] == model_example
    # Omitted and blank keep the prior record; punctuation is preserved exactly.
    assert csrf_client.post(f"/api/providers/{pid}", json={"name": "Renamed"}).status_code == 200
    assert store.get_provider(pid)["model"] == model_example
    assert csrf_client.post(f"/api/providers/{pid}", json={"model": model_punct}).status_code == 200
    assert store.get_provider(pid)["model"] == model_punct
    assert csrf_client.post(f"/api/providers/{pid}", json={"model": ""}).status_code == 200
    assert store.get_provider(pid)["model"] == model_punct
    # IDs that differ only after position 120 stay distinct.
    m1, m2 = "x" * 120 + "A", "x" * 120 + "B"
    p1 = csrf_client.post("/api/providers", json={"name": "D1", "kind": "claude_code", "model": m1, "config": {}}).json()["id"]
    p2 = csrf_client.post("/api/providers", json={"name": "D2", "kind": "claude_code", "model": m2, "config": {}}).json()["id"]
    assert store.get_provider(p1)["model"] == m1 and store.get_provider(p2)["model"] == m2
    # Recording metadata keeps the full 160-character boundary.
    rec = store.add_llm_record(case_id=None, run_id=None, stage="plan", provider_name="p", model="m" * 160,
                               request_text="", response_text="")
    assert len(rec["model"]) == 160
    # The model is passed unchanged as one argv element via the API Test too.
    marker = Path(store.path).parent / "model-args.json"
    script = _script(Path(store.path).parent, "ok-claude", capture=marker, success=True)
    assert csrf_client.post(f"/api/providers/{pid}", json={"config": {"cli_path": script}}).status_code == 200
    tested = csrf_client.post(f"/api/providers/{pid}/test")
    assert tested.status_code == 200 and tested.json()["ok"] is True
    args = json.loads(marker.read_text())["args"]
    assert args[args.index("--model") + 1] == model_punct
    # The exact ID is still in SQLite after reopening the store file.
    import sqlite3
    with sqlite3.connect(store.path) as conn:
        stored = conn.execute("SELECT model FROM providers WHERE id=?", (pid,)).fetchone()[0]
    assert stored == model_punct
    # Boundary lengths 120/121 and 160/161 are preserved/rejected exactly.
    for length in (120, 121):
        value = "b" * (length - 1) + "Q"
        resp = csrf_client.post("/api/providers", json={"name": f"L{length}", "kind": "claude_code", "model": value, "config": {}})
        assert resp.status_code == 200 and store.get_provider(resp.json()["id"])["model"] == value


def test_model_validation_is_shared_by_api_and_invocation(csrf_client, demo_app):
    assert provider_plugins.model_problem("claude_code", "db+cld@v2") is None
    assert provider_plugins.model_problem("claude_code", "a" * 160) is None
    assert provider_plugins.model_problem("claude_code", "a" * 161)
    for bad in ("", "   ", "two words", "-option", "line\nbreak"):
        assert provider_plugins.model_problem("claude_code", bad)
    r = csrf_client.post("/api/providers", json={"name": "Bad model", "kind": "claude_code", "model": "two words", "config": {}})
    assert r.status_code == 400
    page = csrf_client.get("/providers").text
    assert "Model suggestions only" in page and "Configure gateway access separately" in page
    assert "CLI/sign-in status" in page


def test_ca_upload_and_clear_conflict_and_warnings(csrf_client, demo_app, tmp_path):
    store = demo_app.state.store
    r = csrf_client.post("/api/providers", json={"name": "CA holder", "kind": "claude_code", "model": "sonnet", "config": {"_ca_cert": PEM_ROOT2}, "ca_cert": PEM_ROOT})
    assert r.status_code == 200
    pid = r.json()["id"]
    assert "_ca_cert" not in store.get_provider(pid)["config"]
    assert store.get_provider(pid, include_secret=True)["ca_cert"] == PEM_ROOT
    conflict = csrf_client.post(f"/api/providers/{pid}", json={"ca_cert": PEM_ROOT2, "clear_ca_cert": True})
    assert conflict.status_code == 400 and "not both" in conflict.json()["error"].lower()
    assert store.get_provider(pid, include_secret=True)["ca_cert"] == PEM_ROOT

    leaf = _cert("Leaf Server", ca=False)[1]
    expired = _cert("Old Root", ca=True, not_before_days=-30, not_after_days=-1)[1]
    leaf_resp = csrf_client.post("/api/providers", json={"name": "Leaf CA", "kind": "claude_code", "model": "sonnet", "config": {}, "ca_cert": leaf})
    assert leaf_resp.status_code == 200 and any("not marked as a CA" in w for w in leaf_resp.json().get("ca_warnings", []))
    expired_resp = csrf_client.post("/api/providers", json={"name": "Expired CA", "kind": "claude_code", "model": "sonnet", "config": {}, "ca_cert": expired})
    assert expired_resp.status_code == 200 and any("expired" in w for w in expired_resp.json().get("ca_warnings", []))
    assert "clear.checked = false" in csrf_client.get("/static/app.js").text


def test_inherited_node_ca_missing_malformed_and_relative_paths(tmp_path, monkeypatch):
    script = _script(tmp_path, "env-cli", capture=tmp_path / "seen.json", success=True)
    command = [sys.executable, script]
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(tmp_path / "missing.pem"))
    with pytest.raises(provider_plugins.PluginError) as exc:
        provider_plugins._run("claude_code", command, config={}, timeout=10, cwd=str(tmp_path))
    assert exc.value.code == "tls_ca_config" and "missing.pem" not in str(exc.value)
    malformed = tmp_path / "bad.pem"
    malformed.write_text("not a certificate", encoding="ascii")
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(malformed))
    with pytest.raises(provider_plugins.PluginError) as exc:
        provider_plugins._run("claude_code", command, config={}, timeout=10, cwd=str(tmp_path))
    assert exc.value.code == "tls_ca_config" and "not a certificate" not in str(exc.value)

    partial = tmp_path / "partial.pem"
    partial.write_text(PEM_ROOT + "-----BEGIN CERTIFICATE-----\nMIIBtruncated\n", encoding="ascii")
    with pytest.raises(tls.CACertError) as exc:
        tls.normalise_ca_cert(partial.read_text())
    assert "incomplete" in str(exc.value).lower()
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(partial))
    with pytest.raises(provider_plugins.PluginError) as exc:
        provider_plugins._run("claude_code", command, config={}, timeout=10, cwd=str(tmp_path))
    assert exc.value.code == "tls_ca_config" and "MIIBtruncated" not in str(exc.value)

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        unreadable = tmp_path / "unreadable.pem"
        unreadable.write_text(PEM_ROOT, encoding="ascii")
        unreadable.chmod(0)
        try:
            monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(unreadable))
            with pytest.raises(provider_plugins.PluginError) as exc:
                provider_plugins._run("claude_code", command, config={}, timeout=10, cwd=str(tmp_path))
            assert exc.value.code == "tls_ca_config" and "unreadable.pem" not in str(exc.value)
        finally:
            unreadable.chmod(0o600)

    # Relative inherited path is resolved against the parent/service cwd before the child changes cwd.
    rel = Path("relative-root.pem")
    (tmp_path / rel).write_text(PEM_ROOT2, encoding="ascii")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(rel))
    child = tmp_path / "child"
    child.mkdir()
    provider_plugins._run("claude_code", command, config={}, timeout=10, cwd=str(child))
    seen = json.loads((tmp_path / "seen.json").read_text())
    assert seen["env"]["NODE_EXTRA_CA_CERTS"] == str((tmp_path / rel).resolve())
    assert "Corp Root Two" in x509.load_pem_x509_certificate(seen["files"]["NODE_EXTRA_CA_CERTS"].encode()).subject.rfc4514_string()
    assert os.environ["NODE_EXTRA_CA_CERTS"] == str(rel)


def test_probe_reports_invalid_inherited_ca_file_without_disclosing_path(tmp_path, monkeypatch):
    script = _script(tmp_path, "env-probe", auth_stdout=json.dumps({"loggedIn": True}), auth_exit=0)
    missing = tmp_path / "secret-path-name.pem"
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(missing))
    probe = provider_plugins.probe_claude_code({"cli_path": script})
    assert probe["ready"] is False and probe["code"] == "tls_ca_config"
    assert "NODE_EXTRA_CA_CERTS" in probe["message"] and missing.name not in probe["message"]

    directory = tmp_path / "not-a-file"
    directory.mkdir()
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(directory))
    probe = provider_plugins.probe_claude_code({"cli_path": script})
    assert probe["ready"] is False and probe["code"] == "tls_ca_config"
    assert directory.name not in probe["message"]


def test_plugin_temp_ca_files_are_removed_after_error_and_timeout(tmp_path, monkeypatch):
    inherited = tmp_path / "inherited.pem"
    inherited.write_text(PEM_ROOT2, encoding="ascii")
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(inherited))
    failing = _script(tmp_path, "fail-ca", completion_stderr="failure", capture=tmp_path / "err-seen.json")
    cfg = {"kind": "claude_code", "ca_cert": PEM_ROOT, "model": "sonnet", "config": {"cli_path": failing, "timeout_seconds": 10}}
    result = run_provider_test(cfg)
    assert result["ok"] is False
    seen = json.loads((tmp_path / "err-seen.json").read_text())
    node_path, ssl_path = seen["env"]["NODE_EXTRA_CA_CERTS"], seen["env"]["SSL_CERT_FILE"]
    assert not Path(node_path).exists() and not Path(ssl_path).exists()
    subjects = {c.subject.rfc4514_string() for c in x509.load_pem_x509_certificates(seen["files"]["NODE_EXTRA_CA_CERTS"].encode())}
    assert subjects == {"CN=Corp Root", "CN=Corp Root Two"}
    assert os.environ["NODE_EXTRA_CA_CERTS"] == str(inherited)

    slow = tmp_path / "slow-cli"
    timeout_capture = tmp_path / "timeout-seen.json"
    slow.write_text(f"#!{sys.executable}\nimport os, time, json\n"
                    f"open({str(timeout_capture)!r}, 'w').write(json.dumps({{k: os.environ.get(k) for k in ('NODE_EXTRA_CA_CERTS','SSL_CERT_FILE')}}))\n"
                    "time.sleep(5)\n", encoding="utf-8")
    slow.chmod(0o755)
    cfg = {"kind": "claude_code", "ca_cert": PEM_ROOT, "model": "sonnet", "config": {"cli_path": str(slow), "timeout_seconds": 0.2}}
    result = run_provider_test(cfg)
    assert result["ok"] is False and result["error_code"] == "timeout"
    seen = json.loads((tmp_path / "timeout-seen.json").read_text())
    assert not Path(seen["NODE_EXTRA_CA_CERTS"]).exists() and not Path(seen["SSL_CERT_FILE"]).exists()
    assert os.environ["NODE_EXTRA_CA_CERTS"] == str(inherited)
