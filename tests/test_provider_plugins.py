"""Official subscription plug-ins: Claude Code login and OpenCode connections.

Every test uses a fake executable in a temporary folder; no real subscription or network is used.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import provider_plugins, users
from app.db import Store
from app.main import create_app
from app.providers import PROVIDER_KINDS, LLMProvider, ProviderError, stays_local
from offline.seed import add_stand_ins
from tests.test_users import fast, signed_in, team  # noqa: F401

CLAUDE_SCRIPT = r'''#!__PYTHON__
import json, os, sys, time
mode = __MODE__
marker = __MARKER__
args = sys.argv[1:]
if args == ["--version"]:
    print("2.1.358 (Claude Code)")
    sys.exit(0)
if args == ["auth", "status"]:
    print(json.dumps({"loggedIn": mode not in ("login", "probe_login"), "email": "private@example.test", "subscriptionType": "pro"}))
    sys.exit(0)
data = sys.stdin.read()
if marker:
    with open(marker, "w", encoding="utf-8") as fh:
        json.dump({"args": args, "stdin": data, "env": dict(os.environ), "cwd": os.getcwd()}, fh)
if mode == "slow":
    time.sleep(1.0)
if mode in ("login", "probe_login"):
    print(json.dumps({"type": "result", "subtype": "success", "is_error": True, "api_error_status": 401, "result": "Not logged in"}))
    sys.exit(1)
if mode == "limit":
    print(json.dumps({"type": "result", "subtype": "success", "is_error": True, "api_error_status": 429, "api_error": "usage_limit_reached", "result": "You've hit your weekly limit"}))
    sys.exit(1)
if mode == "cut":
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "partial", "stop_reason": "max_tokens"}))
    sys.exit(0)
if mode == "empty":
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "", "stop_reason": "end_turn"}))
    sys.exit(0)
if mode == "badjson":
    print("not json")
    sys.exit(0)
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": json.dumps({"ok": True}), "stop_reason": "end_turn", "modelUsage": {"claude-sonnet-test": {"inputTokens": 1}}, "usage": {"input_tokens": 12, "output_tokens": 7}, "duration_ms": 42}))
'''

OPENCODE_SCRIPT = r'''#!__PYTHON__
import json, os, sys, time
mode = __MODE__
marker = __MARKER__
args = sys.argv[1:]
if args == ["--version"]:
    print("2.6.7")
    sys.exit(0)
if args and args[-1] == "models":
    if marker:
        with open(marker, "w", encoding="utf-8") as fh:
            json.dump({"args": args, "env": dict(os.environ)}, fh)
    if mode == "no_models":
        sys.exit(0)
    print("claude-agent/opus")
    print("claude-agent/sonnet#high")
    print("opencode-go/model-test")
    print("not a model line")
    sys.exit(0)
if "api" in args:
    if marker:
        with open(marker, "w", encoding="utf-8") as fh:
            json.dump({"args": args, "env": dict(os.environ), "cwd": os.getcwd()}, fh)
    if mode == "slow":
        time.sleep(1.0)
    if mode == "unauthorized":
        print(json.dumps({"_tag": "UnauthorizedError", "message": "Unauthorized"}))
        print("HTTP 401 Unauthorized")
        sys.exit(1)
    if mode == "notfound":
        print(json.dumps({"_tag": "ModelNotFoundError", "message": "Model not found"}))
        print("HTTP 404 Not Found")
        sys.exit(1)
    if mode == "empty":
        print(json.dumps({"data": {"text": ""}}))
        sys.exit(0)
    if mode == "unexpected":
        print(json.dumps({"unexpected": True}))
        sys.exit(0)
    print(json.dumps({"data": {"text": json.dumps({"ok": True})}}))
    sys.exit(0)
print(json.dumps({"error": "unexpected"}))
sys.exit(2)
'''


def _script(tmp_path: Path, name: str, template: str, *, mode: str = "success", marker: Path | None = None) -> str:
    path = tmp_path / name
    body = (template.replace("__PYTHON__", sys.executable)
            .replace("__MODE__", repr(mode))
            .replace("__MARKER__", repr(str(marker) if marker else None)))
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def _claude_cfg(tmp_path: Path, *, mode: str = "success", marker: Path | None = None,
                timeout: float = 5, model: str = "sonnet") -> dict:
    return {
        "name": "Claude subscription", "kind": "claude_code", "model": model, "base_url": "",
        "config": {"cli_path": _script(tmp_path, "fake-claude", CLAUDE_SCRIPT, mode=mode, marker=marker), "timeout_seconds": timeout},
    }


def _opencode_cfg(tmp_path: Path, *, mode: str = "success", marker: Path | None = None,
                  timeout: float = 5, model: str = "claude-agent/opus#high", base_url: str = "") -> dict:
    return {
        "name": "OpenCode", "kind": "opencode", "model": model, "base_url": base_url,
        "config": {"cli_path": _script(tmp_path, "fake-opencode", OPENCODE_SCRIPT, mode=mode, marker=marker), "timeout_seconds": timeout},
    }


def test_subscription_kinds_are_official_non_local_and_keyless():
    assert PROVIDER_KINDS["claude_code"]["needs_key"] is False and PROVIDER_KINDS["claude_code"]["plugin"] is True
    assert PROVIDER_KINDS["opencode"]["needs_key"] is False and PROVIDER_KINDS["opencode"]["plugin"] is True
    assert stays_local({"kind": "claude_code", "model": "sonnet"}) is False
    assert stays_local({"kind": "opencode", "base_url": "http://127.0.0.1:49374", "model": "opencode-go/model"}) is False


def test_claude_code_completion_uses_safe_flags_stdin_and_clean_environment(tmp_path, monkeypatch):
    marker = tmp_path / "claude.json"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-should-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-should-not-leak")
    monkeypatch.setenv("VOLK_SECRET_KEY", "volk-secret")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "claude-oauth-env")
    cfg = _claude_cfg(tmp_path, marker=marker)
    resp = LLMProvider(cfg).complete("SYSTEM GUARDRAILS", "USER LOG DATA")
    assert resp.text == '{"ok": true}'
    assert resp.model == "claude-sonnet-test"
    assert resp.usage == {"input_tokens": 12, "output_tokens": 7, "duration_ms": 42}
    assert resp.raw["stop_reason"] == "end_turn"
    recorded = json.loads(marker.read_text())
    args = recorded["args"]
    assert args[:5] == ["-p", "--output-format", "json", "--model", "sonnet"]
    assert args[args.index("--system-prompt") + 1] == "SYSTEM GUARDRAILS"
    i = args.index("--tools")
    assert args[i + 1] == ""
    for flag in ("--safe-mode", "--strict-mcp-config", "--no-session-persistence"):
        assert flag in args
    assert args[args.index("--permission-mode") + 1] == "dontAsk"
    assert recorded["stdin"] == "USER LOG DATA"
    assert recorded["cwd"] != str(Path.cwd())
    env = recorded["env"]
    assert "ANTHROPIC_API_KEY" not in env and "OPENAI_API_KEY" not in env and "VOLK_SECRET_KEY" not in env
    assert env.get("CLAUDE_CODE_OAUTH_TOKEN") == "claude-oauth-env"
    assert env.get("HOME") and env.get("PATH")


def test_claude_code_accepts_gateway_model_ids_and_forwards_node_ca_env(tmp_path, monkeypatch):
    from tests.test_tls_ca import _cert
    marker = tmp_path / "claude-model.json"
    ca_file = tmp_path / "falcon-root-ca.pem"
    ca_file.write_text(_cert("Falcon Root CA Proxy")[1], encoding="ascii")
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(ca_file))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:8080")
    for model in ("db-cld-opus-4-6", "claude-opus-4-6@20260101", "anthropic/claude-opus:4#preview"):
        marker.unlink(missing_ok=True)
        cfg = _claude_cfg(tmp_path, marker=marker, model=model)
        assert LLMProvider(cfg).complete("SYS", "USER").text == '{"ok": true}'
        recorded = json.loads(marker.read_text())
        args = recorded["args"]
        assert args[args.index("--model") + 1] == model
        assert recorded["env"]["NODE_EXTRA_CA_CERTS"] == str(ca_file)
        assert recorded["env"]["HTTPS_PROXY"] == "http://proxy.corp.example:8080"


@pytest.mark.parametrize("mode,words", [
    ("limit", ["usage limit", "weekly limit"]),
    ("login", ["not signed in", "claude auth login"]),
    ("empty", ["empty response"]),
    ("badjson", ["empty response"]),
    ("cut", ["cut off"]),
])
def test_claude_code_failures_are_explicit(tmp_path, mode, words):
    cfg = _claude_cfg(tmp_path, mode=mode)
    with pytest.raises(ProviderError) as exc:
        LLMProvider(cfg).complete("SYS", "USER")
    for word in words:
        assert word in str(exc.value).lower()


def test_claude_code_timeout_missing_program_and_bad_model(tmp_path):
    with pytest.raises(ProviderError, match="did not answer"):
        LLMProvider(_claude_cfg(tmp_path, mode="slow", timeout=0.15)).complete("SYS", "USER")
    missing = {"kind": "claude_code", "model": "sonnet", "config": {"cli_path": str(tmp_path / "absent")}}
    with pytest.raises(ProviderError, match="not found") as exc:
        LLMProvider(missing).complete("SYS", "USER")
    assert "claude auth login" in str(exc.value)
    marker = tmp_path / "never.json"
    bad = _claude_cfg(tmp_path, marker=marker, model="-danger")
    with pytest.raises(ProviderError, match="characters"):
        LLMProvider(bad).complete("SYS", "USER")
    assert not marker.exists()


def test_claude_code_probe_shows_sign_in_without_account_details(tmp_path, monkeypatch):
    script = _script(tmp_path, "fake-claude-probe", CLAUDE_SCRIPT, mode="probe_ok")
    result = provider_plugins.probe_claude_code({"cli_path": script})
    assert result["kind"] == "claude_code" and result["available"] is True and result["ready"] is True
    assert result["version"].startswith("2.1.358")
    assert result["models"] == ["sonnet", "opus", "haiku"]
    assert "signed in" in result["message"].lower()
    assert "private@example.test" not in json.dumps(result)

    logged_out = provider_plugins.probe_claude_code({"cli_path": _script(tmp_path, "fake-claude-out", CLAUDE_SCRIPT, mode="probe_login")})
    assert logged_out["available"] is True and logged_out["ready"] is False
    assert "claude auth login" in logged_out["message"]

    missing = provider_plugins.probe_claude_code({"cli_path": str(tmp_path / "absent")})
    assert missing["available"] is False and missing["ready"] is False


@pytest.mark.parametrize("model,expected", [
    ("claude-agent/opus#high", {"providerID": "claude-agent", "id": "opus", "variant": "high"}),
    ("opencode-go/model-test", {"providerID": "opencode-go", "id": "model-test"}),
    ("openrouter/anthropic/claude-sonnet", {"providerID": "openrouter", "id": "anthropic/claude-sonnet"}),
])
def test_opencode_completion_sends_one_prompt_with_parsed_model(tmp_path, model, expected):
    marker = tmp_path / "opencode.json"
    cfg = _opencode_cfg(tmp_path, marker=marker, model=model, base_url="http://127.0.0.1:49374")
    resp = LLMProvider(cfg).complete("SYSTEM GUARDRAILS", "USER LOG DATA")
    assert resp.text == '{"ok": true}' and resp.model == model
    recorded = json.loads(marker.read_text())
    args = recorded["args"]
    assert args[:6] == ["--server", "http://127.0.0.1:49374", "api", "post", "/api/experimental/generate/text", "--data"]
    body = json.loads(args[6])
    assert body["model"] == expected
    assert "SYSTEM GUARDRAILS" in body["prompt"] and "USER LOG DATA" in body["prompt"]
    assert recorded["cwd"] != str(Path.cwd())
    assert "ANTHROPIC_API_KEY" not in recorded["env"] and "VOLK_SECRET_KEY" not in recorded["env"]


def test_opencode_completion_without_server_and_clean_env(tmp_path, monkeypatch):
    marker = tmp_path / "opencode-env.json"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-should-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-should-not-leak")
    monkeypatch.setenv("VOLK_SECRET_KEY", "volk-secret")
    monkeypatch.setenv("OPENCODE_CONFIG_CONTENT", "{}")
    cfg = _opencode_cfg(tmp_path, marker=marker, model="opencode-go/model-test")
    assert LLMProvider(cfg).complete("SYS", "USER").text == '{"ok": true}'
    recorded = json.loads(marker.read_text())
    assert "--server" not in recorded["args"]
    env = recorded["env"]
    assert "ANTHROPIC_API_KEY" not in env and "OPENAI_API_KEY" not in env and "VOLK_SECRET_KEY" not in env
    assert env.get("OPENCODE_CONFIG_CONTENT") == "{}"


@pytest.mark.parametrize("mode,words", [
    ("unauthorized", ["not connected", "opencode auth login"]),
    ("notfound", ["could not use the model", "opencode models"]),
    ("empty", ["empty response"]),
    ("unexpected", ["unexpected response"]),
])
def test_opencode_failures_are_explicit(tmp_path, mode, words):
    cfg = _opencode_cfg(tmp_path, mode=mode, model="claude-agent/opus")
    with pytest.raises(ProviderError) as exc:
        LLMProvider(cfg).complete("SYS", "USER")
    for word in words:
        assert word in str(exc.value).lower()


def test_opencode_timeout_missing_program_and_bad_model_or_url(tmp_path):
    with pytest.raises(ProviderError, match="did not answer"):
        LLMProvider(_opencode_cfg(tmp_path, mode="slow", timeout=0.15, model="claude-agent/opus")).complete("SYS", "USER")
    missing = {"kind": "opencode", "model": "claude-agent/opus", "config": {"cli_path": str(tmp_path / "absent")}}
    with pytest.raises(ProviderError, match="not found"):
        LLMProvider(missing).complete("SYS", "USER")
    for model in ("no-slash", "provider/", "-bad/model", "provider/bad model"):
        with pytest.raises(ProviderError):
            LLMProvider(_opencode_cfg(tmp_path, model=model)).complete("SYS", "USER")
    with pytest.raises(ProviderError, match="server URL"):
        LLMProvider(_opencode_cfg(tmp_path, base_url="ftp://bad")).complete("SYS", "USER")


def test_opencode_probe_lists_models_without_account_details(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-should-not-leak")
    marker = tmp_path / "opencode-models.json"
    script = _script(tmp_path, "fake-opencode-probe", OPENCODE_SCRIPT, mode="probe_ok", marker=marker)
    result = provider_plugins.probe_opencode({"cli_path": script})
    assert result["kind"] == "opencode" and result["available"] is True and result["ready"] is True
    assert result["version"] == "2.6.7"
    assert result["models"] == ["claude-agent/opus", "claude-agent/sonnet#high", "opencode-go/model-test"]
    assert "3 model" in result["message"]
    assert "ANTHROPIC_API_KEY" not in json.loads(marker.read_text())["env"]
    no_models = provider_plugins.probe_opencode({"cli_path": _script(tmp_path, "fake-opencode-empty", OPENCODE_SCRIPT, mode="no_models")})
    assert no_models["available"] is True and no_models["ready"] is False
    assert "connect a provider" in no_models["message"].lower()
    assert provider_plugins.probe_opencode({"cli_path": str(tmp_path / "absent")})["available"] is False
    bad_url = provider_plugins.probe_opencode({"cli_path": script}, base_url="not-a-url")
    assert bad_url["available"] is True and bad_url["ready"] is False


def test_models_api_saves_subscription_providers_without_keys_and_clears_old_keys(csrf_client, store, tmp_path):
    script = _script(tmp_path, "fake-claude-api", CLAUDE_SCRIPT, mode="success")
    r = csrf_client.post("/api/providers", json={
        "name": "Claude subscription", "kind": "claude_code", "model": "sonnet", "is_default": True,
        "base_url": "https://ignored.example", "api_key": "sk-should-never-be-stored",
        "config": {"cli_path": script},
    })
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    row = next(p for p in csrf_client.get("/api/providers").json()["providers"] if p["id"] == pid)
    assert row["kind"] == "claude_code" and row["has_api_key"] is False
    assert "sk-should-never-be-stored" not in json.dumps(row)
    assert row["base_url"] is None
    assert store.get_provider(pid, include_secret=True)["api_key"] in ("", None)

    r = csrf_client.post("/api/providers", json={
        "name": "API model", "kind": "anthropic", "model": "claude-test", "api_key": "sk-old-secret", "config": {},
    })
    assert r.status_code == 200
    api_pid = r.json()["id"]
    assert store.get_provider(api_pid)["has_api_key"] is True
    r = csrf_client.post(f"/api/providers/{api_pid}", json={
        "kind": "claude_code", "model": "sonnet", "base_url": "", "config": {"cli_path": script},
    })
    assert r.status_code == 200, r.text
    updated = store.get_provider(api_pid, include_secret=True)
    assert updated["kind"] == "claude_code" and updated["has_api_key"] is False and updated["api_key"] in ("", None)


def test_provider_plugins_endpoint_and_provider_test_use_the_cli(csrf_client, store, tmp_path):
    script = _script(tmp_path, "fake-claude-probe-api", CLAUDE_SCRIPT, mode="probe_ok")
    r = csrf_client.post("/api/providers", json={
        "name": "Claude sub", "kind": "claude_code", "model": "sonnet", "is_default": True,
        "config": {"cli_path": script},
    })
    assert r.status_code == 200
    pid = r.json()["id"]

    probe = csrf_client.get(f"/api/providers/plugins?kind=claude_code&provider_id={pid}")
    assert probe.status_code == 200, probe.text
    state = probe.json()["plugins"]["claude_code"]
    assert state["available"] is True and state["ready"] is True and state["version"].startswith("2.1.358")
    assert "private@example.test" not in probe.text

    tested = csrf_client.post(f"/api/providers/{pid}/test", json={})
    assert tested.status_code == 200, tested.text
    body = tested.json()
    assert body["ok"] is True and body["model"] == "claude-sonnet-test"
    assert store.get_provider(pid)["health"] == "healthy"
    assert any(a["action"] == "provider.tested" and a["object_id"] == str(pid) for a in store.list_audit(limit=10))

    page = csrf_client.get("/providers").text
    assert "Claude subscription (Claude Code login)" in page and "OpenCode connections (subscription or local)" in page
    assert 'id="pluginStatus"' in page and 'id="pluginStatus" role="status" hidden' in page
    assert "Program path" in page and 'id="modelHint"' in page and "db-cld-opus-4-6" in page
    empty = TestClient(create_app(Store(tmp_path / "empty-providers.db"))).get("/providers").text
    assert "subscription sign-in you already use" in empty


def test_plugin_probe_requires_models_access(store, monkeypatch, tmp_path):
    add_stand_ins(store)
    app = create_app(store)
    users.add_user(store, "adm", "correct horse battery", "admin")
    users.add_user(store, "ana", "correct horse battery", "analyst")
    monkeypatch.setattr("app.main.probe_plugin", lambda kind, config=None, base_url="": {
        "kind": kind, "available": True, "ready": False, "version": "", "models": [], "message": "checked",
    })
    ana, adm = signed_in(app, "ana"), signed_in(app, "adm")
    assert ana.get("/api/providers/plugins").status_code == 403
    ok = adm.get("/api/providers/plugins?kind=claude_code")
    assert ok.status_code == 200 and ok.json()["plugins"]["claude_code"]["message"] == "checked"
    assert set(adm.get("/api/providers/plugins").json()["plugins"]) == {"claude_code", "opencode"}
    assert TestClient(app).get("/api/providers/plugins").status_code == 401
