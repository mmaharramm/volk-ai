"""Official local plug-ins for subscription sign-ins.

These adapters call the official Claude Code and OpenCode command-line programs.
Volk never reads, copies or stores the subscription login; the official program owns
sign-in and refresh. Prompts still leave this computer to the provider the user chose,
so these provider kinds are never treated as local models.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import tls

PLUGIN_KINDS = ("claude_code", "opencode")
DEFAULT_CLAUDE_MODEL = "sonnet"
# Suggestions shown by the UI. The Claude Code CLI also accepts managed/gateway
# model IDs (for example db-cld-opus-4-6); any non-empty printable model string is
# passed through unchanged without shell expansion.
CLAUDE_MODELS = ("sonnet", "opus", "haiku")

_MODEL_RE = re.compile(r"^[^\s\x00-\x1f\x7f-][^\s\x00-\x1f\x7f]{0,159}$")
_SERVER_RE = re.compile(r"^https?://[^\s]+$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_MAX_OUTPUT = 4 * 1024 * 1024

_BASE_ENV = (
    "HOME", "PATH", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP", "TEMP",
    "TERM", "NO_COLOR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
)
_PLUGIN_ENV = {
    "claude_code": ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_OAUTH_TOKEN"),
    "opencode": (
        "OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG_DIR", "OPENCODE_DB",
        "OPENCODE_SERVER", "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_LOG_LEVEL", "OPENCODE_TERMINAL",
    ),
}


class PluginError(RuntimeError):
    pass


def _kind_label(kind: str) -> str:
    return "Claude Code" if kind == "claude_code" else "OpenCode"


def _not_found(kind: str) -> str:
    if kind == "claude_code":
        return "Claude Code was not found on this computer. Install Claude Code, run `claude auth login`, and try again."
    return "OpenCode was not found on this computer. Install OpenCode, connect a provider, and try again."


def _config(cfg: dict[str, Any]) -> dict[str, Any]:
    raw = cfg.get("config") if isinstance(cfg, dict) else None
    return raw if isinstance(raw, dict) else {}


def _safe_text(value: Any, limit: int = 500) -> str:
    text = " ".join(str(value or "").split())
    text = _EMAIL_RE.sub("[account]", text)
    return text[:limit]


def _env(kind: str) -> dict[str, str]:
    """A small environment for the official program; no Volk or API secrets leak to it."""
    env = {key: os.environ[key] for key in _BASE_ENV if key in os.environ}
    for key in _PLUGIN_ENV.get(kind, ()):
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault("NO_COLOR", "1")
    return env


def _ca_cert_from_config(config: Any) -> str:
    if not isinstance(config, dict):
        return ""
    if config.get("ca_cert"):
        return str(config["ca_cert"])
    inner = config.get("config")
    if isinstance(inner, dict) and inner.get("_ca_cert"):
        return str(inner["_ca_cert"])
    return ""


def _cli_path(cfg: dict[str, Any], default: str) -> str:
    raw = str(_config(cfg).get("cli_path") or default).strip()
    if not raw or len(raw) > 300 or any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise PluginError("The program path is not valid.")
    return os.path.expanduser(raw)


def _resolve_cli(path: str) -> str | None:
    if os.sep in path or (os.altsep and os.altsep in path):
        candidate = Path(path)
        return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None
    return shutil.which(path)


def _model(cfg: dict[str, Any], kind: str) -> str:
    model = str(cfg.get("model") or (DEFAULT_CLAUDE_MODEL if kind == "claude_code" else "")).strip()
    if not model:
        raise PluginError("OpenCode model is not set. Run `opencode models` on this computer and enter a model as provider/model.")
    if not _MODEL_RE.fullmatch(model):
        raise PluginError("The model name contains characters this adapter does not accept.")
    return model


def _timeout(cfg: dict[str, Any]) -> float:
    try:
        value = float(_config(cfg).get("timeout_seconds") or 300)
    except (TypeError, ValueError):
        value = 300.0
    return max(0.1, min(value, 3600.0))


def _run(kind: str, argv: list[str], *, config: dict[str, Any], timeout: float | None = None,
         input_text: str | None = None, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    label = _kind_label(kind)
    try:
        with tls.plugin_ca_env(_ca_cert_from_config(config)) as ca_env:
            env = _env(kind)
            env.update(ca_env)
            proc = subprocess.run(
                argv, input=input_text, text=True, capture_output=True,
                timeout=timeout if timeout is not None else _timeout(config),
                cwd=cwd, env=env, shell=False,
            )
    except FileNotFoundError as exc:
        raise PluginError(_not_found(kind)) from exc
    except subprocess.TimeoutExpired as exc:
        raise PluginError(f"{label} did not answer within {timeout if timeout is not None else _timeout(config):g} seconds.") from exc
    except OSError as exc:
        raise PluginError(f"Could not start {label}: {_safe_text(exc)}") from exc
    if len(proc.stdout or "") > _MAX_OUTPUT or len(proc.stderr or "") > _MAX_OUTPUT:
        raise PluginError(f"{label} returned too much output.")
    return proc


def _parse_json(text: str | None) -> Any:
    cleaned = (text or "").strip()
    if not cleaned:
        return None
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(cleaned[start:end + 1])
        except json.JSONDecodeError:
            pass
    return None


def _claude_argv(cli: str, model: str, system: str) -> list[str]:
    return [
        cli, "-p", "--output-format", "json", "--model", model,
        "--system-prompt", system,
        "--tools", "", "--safe-mode", "--strict-mcp-config",
        "--no-session-persistence", "--permission-mode", "dontAsk",
    ]


def _claude_error(data: dict[str, Any], proc: subprocess.CompletedProcess[str]) -> str:
    result = _safe_text(data.get("result"))
    status = data.get("api_error_status")
    error_type = str(data.get("api_error") or "").lower()
    lower = f"{result} {error_type}".lower()
    if status == 429 or "usage limit" in lower or "usage_limit" in lower or "rate_limit" in lower:
        return "Claude subscription usage limit reached" + (f": {result}" if result else ".")
    if status in (401, 403) or "not logged in" in lower or "login" in lower or "authentication" in lower or "oauth" in lower:
        return "Claude Code is not signed in or its sign-in has expired. Run `claude auth login` on this computer."
    if result:
        return f"Claude Code failed: {result}"
    stderr = _safe_text(proc.stderr)
    if stderr:
        return f"Claude Code failed: {stderr}"
    return f"Claude Code failed (exit {proc.returncode})."


def complete_claude_code(cfg: dict[str, Any], system: str, user: str) -> dict[str, Any]:
    """Run one plain completion through the official Claude Code CLI using its subscription login."""
    cli = _resolve_cli(_cli_path(cfg, "claude"))
    if not cli:
        raise PluginError(_not_found("claude_code"))
    model = _model(cfg, "claude_code")
    timeout = _timeout(cfg)
    with tempfile.TemporaryDirectory(prefix="volk-claude-") as cwd:
        proc = _run("claude_code", _claude_argv(cli, model, system), config=cfg, timeout=timeout, input_text=user, cwd=cwd)
    data = _parse_json(proc.stdout)
    data = data if isinstance(data, dict) else {}
    if proc.returncode != 0 or data.get("is_error") or data.get("subtype") not in (None, "success"):
        raise PluginError(_claude_error(data, proc))
    result = data.get("result")
    if not isinstance(result, str) or not result.strip():
        raise PluginError("Claude Code returned an empty response.")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    model_usage = data.get("modelUsage")
    used_model = next(iter(model_usage.keys()), "") if isinstance(model_usage, dict) and model_usage else model
    return {
        "text": result.strip(),
        "model": str(used_model or model),
        "usage": {
            "input_tokens": usage.get("input_tokens"),
            "output_tokens": usage.get("output_tokens"),
            "duration_ms": data.get("duration_ms"),
        },
        "raw": {"stop_reason": data.get("stop_reason"), "subtype": data.get("subtype")},
    }


def _opencode_model_ref(model: str) -> dict[str, str]:
    provider, sep, rest = model.partition("/")
    if not sep or not provider or not rest:
        raise PluginError("OpenCode model must be written as provider/model, for example `claude-agent/opus` or a model from `opencode models`.")
    variant = ""
    if "#" in rest:
        rest, variant = rest.rsplit("#", 1)
    if not rest:
        raise PluginError("OpenCode model must include the model name after provider/.")
    ref = {"providerID": provider, "id": rest}
    if variant:
        ref["variant"] = variant
    return ref


def _opencode_server(cfg: dict[str, Any]) -> str:
    server = str(cfg.get("base_url") or "").strip().rstrip("/")
    if not server:
        return ""
    if len(server) > 300 or not _SERVER_RE.fullmatch(server):
        raise PluginError("The OpenCode server URL must start with http:// or https:// and contain no spaces.")
    return server


def _opencode_error(data: Any, proc: subprocess.CompletedProcess[str], model: str) -> str:
    msg = ""
    if isinstance(data, dict):
        msg = _safe_text(data.get("message") or data.get("error") or data.get("_tag") or "")
    if not msg:
        msg = _safe_text(proc.stderr) or _safe_text(proc.stdout) or f"exit {proc.returncode}"
    lower = msg.lower()
    if "unauthorized" in lower or "not logged in" in lower or "authentication" in lower:
        return "OpenCode is not connected to this provider. Connect it in OpenCode (`/connect` or `opencode auth login`) and try again."
    if "model" in lower and any(word in lower for word in ("not found", "unknown", "unavailable")):
        return f"OpenCode could not use the model '{model}'. Run `opencode models` on this computer and choose one that is available."
    if "provider" in lower and any(word in lower for word in ("not found", "unknown")):
        return f"OpenCode could not use the model '{model}'. Run `opencode models` on this computer and choose one that is available."
    return f"OpenCode failed: {msg}"


def complete_opencode(cfg: dict[str, Any], system: str, user: str) -> dict[str, Any]:
    """Run one plain generation through the local OpenCode service and its connected accounts."""
    cli = _resolve_cli(_cli_path(cfg, "opencode"))
    if not cli:
        raise PluginError(_not_found("opencode"))
    model = _model(cfg, "opencode")
    ref = _opencode_model_ref(model)
    server = _opencode_server(cfg)
    timeout = _timeout(cfg)
    prompt = f"{system.strip()}\n\n{user}"
    body = json.dumps({"prompt": prompt, "model": ref}, ensure_ascii=False)
    argv = [cli] + (["--server", server] if server else []) + [
        "api", "post", "/api/experimental/generate/text", "--data", body,
    ]
    with tempfile.TemporaryDirectory(prefix="volk-opencode-") as cwd:
        proc = _run("opencode", argv, config=cfg, timeout=timeout, cwd=cwd)
    data = _parse_json(proc.stdout)
    if proc.returncode != 0 or (isinstance(data, dict) and ("_tag" in data or "error" in data) and not isinstance(data.get("data"), dict)):
        raise PluginError(_opencode_error(data, proc, model))
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict) or not isinstance(data["data"].get("text"), str):
        raise PluginError("OpenCode returned an unexpected response.")
    text = data["data"]["text"].strip()
    if not text:
        raise PluginError("OpenCode returned an empty response.")
    return {"text": text, "model": model, "usage": {}, "raw": {}}


def _probe_result(kind: str, *, available: bool, ready: bool, version: str = "", models: list[str] | None = None,
                  message: str = "") -> dict[str, Any]:
    return {
        "kind": kind, "available": available, "ready": ready, "version": version,
        "models": models or [], "message": message or ("Ready." if ready else "Not ready."),
    }


def _probe_version(cli: str, kind: str, config: dict[str, Any] | None = None) -> str:
    try:
        proc = _run(kind, [cli, "--version"], config=config or {}, timeout=10, cwd=tempfile.gettempdir())
    except PluginError:
        return ""
    if proc.returncode != 0:
        return ""
    lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
    return _safe_text(lines[0], 80) if lines else ""


def probe_claude_code(config: dict[str, Any] | None = None, base_url: str = "") -> dict[str, Any]:
    cfg = {"kind": "claude_code", "config": config or {}}
    try:
        cli = _resolve_cli(_cli_path(cfg, "claude"))
    except PluginError as exc:
        return _probe_result("claude_code", available=False, ready=False, models=list(CLAUDE_MODELS), message=str(exc))
    if not cli:
        return _probe_result("claude_code", available=False, ready=False, models=list(CLAUDE_MODELS), message=_not_found("claude_code"))
    version = _probe_version(cli, "claude_code", cfg)
    try:
        proc = _run("claude_code", [cli, "auth", "status"], config=cfg, timeout=15, cwd=tempfile.gettempdir())
        data = _parse_json(proc.stdout) if proc.returncode == 0 else None
    except PluginError as exc:
        return _probe_result("claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS), message=str(exc))
    if not isinstance(data, dict) or not data.get("loggedIn"):
        return _probe_result(
            "claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS),
            message="Claude Code is installed but not signed in. Run `claude auth login` on this computer.",
        )
    return _probe_result(
        "claude_code", available=True, ready=True, version=version, models=list(CLAUDE_MODELS),
        message="Claude Code is installed and signed in.",
    )


def _opencode_models(stdout: str) -> list[str]:
    seen: set[str] = set()
    models: list[str] = []
    for line in (stdout or "").splitlines():
        value = line.strip()
        if not value or len(value) > 160 or " " in value or "/" not in value:
            continue
        if not _MODEL_RE.fullmatch(value):
            continue
        if value not in seen:
            seen.add(value)
            models.append(value)
        if len(models) >= 200:
            break
    return models


def probe_opencode(config: dict[str, Any] | None = None, base_url: str = "") -> dict[str, Any]:
    config = config if isinstance(config, dict) else {}
    cfg = {"kind": "opencode", "base_url": str(base_url or config.get("base_url") or ""), "config": config}
    try:
        cli = _resolve_cli(_cli_path(cfg, "opencode"))
    except PluginError as exc:
        return _probe_result("opencode", available=False, ready=False, message=str(exc))
    if not cli:
        return _probe_result("opencode", available=False, ready=False, message=_not_found("opencode"))
    version = _probe_version(cli, "opencode", cfg)
    try:
        server = _opencode_server(cfg) if cfg.get("base_url") else ""
    except PluginError as exc:
        return _probe_result("opencode", available=True, ready=False, version=version, message=str(exc))
    argv = [cli] + (["--server", server] if server else []) + ["models"]
    try:
        proc = _run("opencode", argv, config=cfg, timeout=20, cwd=tempfile.gettempdir())
    except PluginError as exc:
        return _probe_result("opencode", available=True, ready=False, version=version, message=str(exc))
    if proc.returncode != 0:
        data = _parse_json(proc.stdout)
        return _probe_result(
            "opencode", available=True, ready=False, version=version,
            message=_opencode_error(data, proc, "(model list)"),
        )
    models = _opencode_models(proc.stdout)
    if not models:
        return _probe_result(
            "opencode", available=True, ready=False, version=version,
            message="OpenCode is installed but has no models connected. Connect a provider in OpenCode (`opencode auth login` or `/connect`).",
        )
    return _probe_result(
        "opencode", available=True, ready=True, version=version, models=models,
        message=f"OpenCode is installed and {len(models)} model(s) are available.",
    )


def probe_plugin(kind: str, config: dict[str, Any] | None = None, base_url: str = "") -> dict[str, Any]:
    if kind == "claude_code":
        return probe_claude_code(config, base_url)
    if kind == "opencode":
        return probe_opencode(config, base_url)
    raise ValueError(f"Unknown provider plug-in: {kind}")
