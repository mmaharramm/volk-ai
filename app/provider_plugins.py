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
MAX_MODEL_LENGTH = 160

_MODEL_RE = re.compile(r"^[^\s\x00-\x1f\x7f-][^\s\x00-\x1f\x7f]{0,159}$")
# Discovery of OpenCode models keeps its original provider/model shape.
_SERVER_RE = re.compile(r"^https?://[^\s]+$")
_TLS_ERROR = re.compile(
    r"certificate|self[-_ ]signed|unable to verify|unable to get (?:local )?issuer|unable to find issuer"
    r"|issuer certificate|chain verification|CERT_|ERR_TLS|SELF_SIGNED|DEPTH_ZERO_SELF_SIGNED|UNABLE_TO_VERIFY"
    r"|ssl(?:[: ]| error)|tls(?:[: ]| error)|handshake|verify error|root ca",
    re.IGNORECASE,
)
_PROXY_ERROR = re.compile(r"proxy authentication|proxy.*407|\b407\b|ERR_PROXY|tunnel.*407|CONNECT.*407", re.IGNORECASE)
_RATE_ERROR = re.compile(r"rate limit|usage limit|usage_limit|weekly limit|quota|too many requests|\b429\b", re.IGNORECASE)
_LOGIN_ERROR = re.compile(r"not logged in|login required|please log in|authentication|unauthori[sz]ed|oauth|invalid api key|invalid x-api-key|\b401\b", re.IGNORECASE)
_FORBIDDEN_ERROR = re.compile(r"forbidden|permission denied|access denied|not authori[sz]ed|model.*polic|\b403\b", re.IGNORECASE)
_MODEL_ERROR = re.compile(r"(?:model|route|deployment|endpoint).*(?:not found|unknown|unavailable|unsupported|does not exist|invalid|not allowed|denied|unavailable)|(?:not found|unknown|unavailable|unsupported|does not exist|invalid).*(?:model|route|deployment|endpoint)|\b404\b", re.IGNORECASE)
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
    """Safe, curated CLI error. Raw stdout/stderr/JSON must never be placed in it."""

    def __init__(self, message: str, *, code: str = "plugin_error", stage: str = "plugin", status: int | None = None,
                 exit_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.status = status
        self.exit_code = exit_code


def _kind_label(kind: str) -> str:
    return "Claude Code" if kind == "claude_code" else "OpenCode"


def _not_found(kind: str) -> str:
    if kind == "claude_code":
        return "Claude Code was not found on this computer. Install Claude Code, run `claude auth login`, and try again."
    return "OpenCode was not found on this computer. Install OpenCode, connect a provider, and try again."


def _config(cfg: dict[str, Any]) -> dict[str, Any]:
    raw = cfg.get("config") if isinstance(cfg, dict) else None
    return raw if isinstance(raw, dict) else {}


def _absolute_env_path(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return raw
    path = os.path.expanduser(raw)
    if not os.path.isabs(path):
        path = os.path.abspath(os.path.join(os.getcwd(), path))
    return path


def _env(kind: str) -> dict[str, str]:
    """A small environment for the official program; no Volk or API secrets leak to it."""
    env = {key: os.environ[key] for key in _BASE_ENV if key in os.environ}
    for key in _PLUGIN_ENV.get(kind, ()):
        if key in os.environ:
            env[key] = os.environ[key]
    # The child runs in a temporary cwd. Resolve CA paths while the parent cwd is still current.
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        if key in env:
            env[key] = _absolute_env_path(env[key])
    env.setdefault("NO_COLOR", "1")
    return env


def _load_ca_file(path_text: str) -> str:
    """Read and validate an inherited NODE_EXTRA_CA_CERTS file without returning its path/content."""
    path = Path(path_text)
    try:
        if not path.is_file():
            raise OSError("missing")
        data = path.read_bytes()
        if len(data) > tls.MAX_CA_BYTES:
            raise ValueError("too large")
        return tls.normalise_ca_cert(data.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - curated error, no path or content disclosed
        raise PluginError(
            "NODE_EXTRA_CA_CERTS does not point to a readable, valid PEM CA certificate. Set it to an absolute readable PEM path in the Volk service environment or upload a CA certificate for this provider.",
            code="tls_ca_config", stage="environment",
        ) from exc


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
        raise PluginError("The program path is not valid.", code="invalid_config", stage="config")
    return os.path.expanduser(raw)


def _resolve_cli(path: str) -> str | None:
    if os.sep in path or (os.altsep and os.altsep in path):
        candidate = Path(path)
        return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None
    return shutil.which(path)


def model_problem(kind: str, value: Any) -> str | None:
    """Why a model ID cannot be used, or None. Used by API validation and invocation."""
    if not isinstance(value, str) or not value:
        return "Model is required." if kind == "opencode" else "The model ID must not be empty."
    if len(value) > MAX_MODEL_LENGTH:
        return f"The model ID is longer than {MAX_MODEL_LENGTH} characters."
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return "The model ID contains characters this adapter does not accept (whitespace or control characters)."
    if value.startswith("-"):
        return "The model ID contains characters this adapter does not accept (it must not start with a dash)."
    if kind == "opencode":
        provider, sep, rest = value.partition("/")
        if not sep or not provider or not rest:
            return "OpenCode model must be written as provider/model, for example `claude-agent/opus` or a model from `opencode models`."
    return None


def _model(cfg: dict[str, Any], kind: str) -> str:
    raw = cfg.get("model")
    if kind == "claude_code" and raw in (None, ""):
        raw = DEFAULT_CLAUDE_MODEL
    if raw is None or raw == "":
        raise PluginError("OpenCode model is not set. Run `opencode models` on this computer and enter a model as provider/model.", code="invalid_model", stage="config")
    problem = model_problem(kind, raw)
    if problem:
        raise PluginError(problem, code="invalid_model", stage="config")
    return str(raw)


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
        env = _env(kind)
        inherited_pem = _load_ca_file(env["NODE_EXTRA_CA_CERTS"]) if env.get("NODE_EXTRA_CA_CERTS") else ""
        with tls.plugin_ca_env(_ca_cert_from_config(config), extra_ca_pem=inherited_pem) as ca_env:
            env.update(ca_env)
            proc = subprocess.run(
                argv, input=input_text, text=True, capture_output=True,
                timeout=timeout if timeout is not None else _timeout(config),
                cwd=cwd, env=env, shell=False,
            )
    except FileNotFoundError as exc:
        raise PluginError(_not_found(kind), code="not_found", stage="launch") from exc
    except subprocess.TimeoutExpired as exc:
        raise PluginError(f"{label} did not answer within {timeout if timeout is not None else _timeout(config):g} seconds.", code="timeout", stage="run") from exc
    except OSError as exc:
        raise PluginError(f"Could not start {label}. Check that the program exists and can be executed by the Volk service account.", code="launch_failed", stage="launch") from exc
    if len(proc.stdout or "") > _MAX_OUTPUT or len(proc.stderr or "") > _MAX_OUTPUT:
        raise PluginError(f"{label} returned too much output.", code="output_too_large", stage="run")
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


def _status_from(data: Any) -> int | None:
    if not isinstance(data, dict):
        return None
    for key in ("api_error_status", "status", "statusCode", "status_code"):
        raw = data.get(key)
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
        if isinstance(raw, str) and raw.strip().isdigit():
            return int(raw.strip())
    return None


def _classify_failure(kind: str, data: Any, proc: subprocess.CompletedProcess[str], *, model: str = "") -> PluginError:
    """Classify CLI output in memory and return a curated, bounded, non-disclosing error."""
    label = "Claude Code" if kind == "claude_code" else "OpenCode"
    status = _status_from(data)
    parts: list[str] = []
    if isinstance(data, dict):
        for key in ("result", "error", "message", "api_error", "error_type", "subtype", "_tag"):
            value = data.get(key)
            if value not in (None, "", []):
                parts.append(str(value))
    for value in (proc.stderr or "", proc.stdout or ""):
        if value:
            parts.append(str(value))
    text = " ".join(parts)[:20000]  # only used for pattern matching, never returned or persisted

    exit_code = proc.returncode if proc.returncode not in (0, None) else None

    def err(code: str, message: str) -> PluginError:
        return PluginError(message, code=code, stage="completion", status=status, exit_code=exit_code)

    def proxy_error() -> PluginError:
        return err("proxy_auth", "The proxy rejected the request (HTTP 407). Check the proxy address and credentials used by the Volk service account.")

    def tls_error() -> PluginError:
        return err("tls_certificate", f"{label} TLS certificate verification failed. Check the internal CA certificate configured for this provider or NODE_EXTRA_CA_CERTS, then try again.")

    def rate_error() -> PluginError:
        if kind == "claude_code":
            return err("rate_limit", "Claude subscription usage limit reached (weekly limit or quota). Wait for the limit to reset before trying again.")
        return err("rate_limit", "OpenCode provider rate limit reached (HTTP 429). Try again later or reduce lookups per run.")

    def login_error() -> PluginError:
        if kind == "claude_code":
            return err("not_authenticated", "Claude Code is not signed in or its sign-in has expired. Run `claude auth login` on this computer.")
        return err("not_authenticated", "OpenCode is not connected to this provider. Connect it in OpenCode (`/connect` or `opencode auth login`) and try again.")

    def forbidden_error() -> PluginError:
        if kind == "claude_code":
            return err("forbidden", "The provider denied access (HTTP 403). Check model or route permissions for this account; this is not a sign-in problem.")
        return err("forbidden", "OpenCode was denied access to this model or provider (HTTP 403). Check the connection and model permissions.")

    def model_error() -> PluginError:
        if kind == "claude_code":
            suffix = f" (HTTP {status})" if status else ""
            return err("model_or_route", f"The CLI or gateway rejected the requested model or route{suffix}. Check the exact model ID and gateway routing.")
        safe_model = model if model_problem("opencode", model) is None else "selected"
        return err("model_or_route", f"OpenCode could not use the model '{safe_model}'. Run `opencode models` on this computer and choose one that is available.")

    # Explicit HTTP statuses are the strongest evidence. Do not tell somebody to sign
    # in again because a 403 policy denial happens to contain a generic word like "auth".
    if status == 407:
        return proxy_error()
    if status == 401:
        return login_error()
    if status == 403:
        return forbidden_error()
    if status == 404:
        return model_error()
    if status == 429:
        return rate_error()
    if _PROXY_ERROR.search(text):
        return proxy_error()
    if _TLS_ERROR.search(text):
        return tls_error()
    if _RATE_ERROR.search(text):
        return rate_error()
    if _LOGIN_ERROR.search(text):
        return login_error()
    if _FORBIDDEN_ERROR.search(text):
        return forbidden_error()
    if _MODEL_ERROR.search(text):
        return model_error()
    details = []
    if status:
        details.append(f"HTTP {status}")
    if proc.returncode not in (0, None):
        details.append(f"exit {proc.returncode}")
    suffix = f" ({', '.join(details)})" if details else ""
    return err("cli_failed", f"{label} failed{suffix}. Check the model ID, gateway route and certificate configuration, then try again.")


def _probe_failure(kind: str, data: Any, proc: subprocess.CompletedProcess[str]) -> PluginError:
    err = _classify_failure(kind, data, proc)
    err.stage = "probe"
    return err


def _claude_error(data: dict[str, Any], proc: subprocess.CompletedProcess[str]) -> PluginError:
    return _classify_failure("claude_code", data, proc)


def complete_claude_code(cfg: dict[str, Any], system: str, user: str) -> dict[str, Any]:
    """Run one plain completion through the official Claude Code CLI using its subscription login."""
    cli = _resolve_cli(_cli_path(cfg, "claude"))
    if not cli:
        raise PluginError(_not_found("claude_code"), code="not_found", stage="locate")
    model = _model(cfg, "claude_code")
    timeout = _timeout(cfg)
    with tempfile.TemporaryDirectory(prefix="volk-claude-") as cwd:
        proc = _run("claude_code", _claude_argv(cli, model, system), config=cfg, timeout=timeout, input_text=user, cwd=cwd)
    data = _parse_json(proc.stdout)
    data = data if isinstance(data, dict) else {}
    if proc.returncode != 0 or data.get("is_error") or data.get("subtype") not in (None, "success"):
        raise _claude_error(data, proc)
    result = data.get("result")
    if not isinstance(result, str) or not result.strip():
        raise PluginError("Claude Code returned an empty response.", code="empty_response", stage="completion")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    model_usage = data.get("modelUsage")
    used_model = next(iter(model_usage.keys()), "") if isinstance(model_usage, dict) and model_usage else model
    # Never persist arbitrary CLI JSON metadata: only a syntactically valid model
    # ID and bounded numeric usage values are kept.
    if not isinstance(used_model, str) or model_problem("claude_code", used_model) is not None:
        used_model = model

    def safe_int(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 10_000_000_000:
            return None
        return value

    stop_reason = data.get("stop_reason") if data.get("stop_reason") in (
        "end_turn", "max_tokens", "length", "model_context_window_exceeded", "refusal", "content_filter",
        "pause_turn", "server_timeout", "schema_enforcement_failed",
    ) else None
    subtype = data.get("subtype") if data.get("subtype") in ("success",) else None
    return {
        "text": result.strip(),
        "model": used_model,
        "usage": {
            "input_tokens": safe_int(usage.get("input_tokens")),
            "output_tokens": safe_int(usage.get("output_tokens")),
            "duration_ms": safe_int(data.get("duration_ms")),
        },
        "raw": {"stop_reason": stop_reason, "subtype": subtype},
    }


def _opencode_model_ref(model: str) -> dict[str, str]:
    provider, sep, rest = model.partition("/")
    if not sep or not provider or not rest:
        raise PluginError("OpenCode model must be written as provider/model, for example `claude-agent/opus` or a model from `opencode models`.", code="invalid_model", stage="config")
    variant = ""
    if "#" in rest:
        rest, variant = rest.rsplit("#", 1)
    if not rest:
        raise PluginError("OpenCode model must include the model name after provider/.", code="invalid_model", stage="config")
    ref = {"providerID": provider, "id": rest}
    if variant:
        ref["variant"] = variant
    return ref


def _opencode_server(cfg: dict[str, Any]) -> str:
    server = str(cfg.get("base_url") or "").strip().rstrip("/")
    if not server:
        return ""
    if len(server) > 300 or not _SERVER_RE.fullmatch(server):
        raise PluginError("The OpenCode server URL must start with http:// or https:// and contain no spaces.", code="invalid_config", stage="config")
    return server


def _opencode_error(data: Any, proc: subprocess.CompletedProcess[str], model: str) -> PluginError:
    return _classify_failure("opencode", data, proc, model=model)


def complete_opencode(cfg: dict[str, Any], system: str, user: str) -> dict[str, Any]:
    """Run one plain generation through the local OpenCode service and its connected accounts."""
    cli = _resolve_cli(_cli_path(cfg, "opencode"))
    if not cli:
        raise PluginError(_not_found("opencode"), code="not_found", stage="locate")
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
        raise _opencode_error(data, proc, model)
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict) or not isinstance(data["data"].get("text"), str):
        raise PluginError("OpenCode returned an unexpected response.", code="invalid_output", stage="completion")
    text = data["data"]["text"].strip()
    if not text:
        raise PluginError("OpenCode returned an empty response.", code="empty_response", stage="completion")
    return {"text": text, "model": model, "usage": {}, "raw": {}}


def _probe_result(kind: str, *, available: bool, ready: bool, version: str = "", models: list[str] | None = None,
                  message: str = "", code: str = "") -> dict[str, Any]:
    return {
        "kind": kind, "available": available, "ready": ready, "version": version,
        "models": models or [], "message": message or ("Ready." if ready else "Not ready."),
        "code": code,
    }


def _probe_version(cli: str, kind: str, config: dict[str, Any] | None = None) -> str:
    try:
        proc = _run(kind, [cli, "--version"], config=config or {}, timeout=10, cwd=tempfile.gettempdir())
    except PluginError:
        return ""
    if proc.returncode != 0:
        return ""
    lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
    if not lines:
        return ""
    first = lines[0]
    if len(first) > 80 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,79}", first):
        return ""
    return first


def probe_claude_code(config: dict[str, Any] | None = None, base_url: str = "") -> dict[str, Any]:
    cfg = {"kind": "claude_code", "config": config or {}}
    try:
        cli = _resolve_cli(_cli_path(cfg, "claude"))
    except PluginError as exc:
        return _probe_result("claude_code", available=False, ready=False, models=list(CLAUDE_MODELS), message=str(exc), code=exc.code)
    if not cli:
        return _probe_result("claude_code", available=False, ready=False, models=list(CLAUDE_MODELS), message=_not_found("claude_code"), code="not_found")
    version = _probe_version(cli, "claude_code", cfg)
    try:
        proc = _run("claude_code", [cli, "auth", "status"], config=cfg, timeout=15, cwd=tempfile.gettempdir())
    except PluginError as exc:
        return _probe_result("claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS), message=str(exc), code=exc.code)
    data = _parse_json(proc.stdout)
    if proc.returncode != 0:
        err = _probe_failure("claude_code", data, proc)
        return _probe_result("claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS), message=str(err), code=err.code)
    # TLS/proxy failures can be reported on stderr even when stdout looks like a generic JSON object.
    if _TLS_ERROR.search(proc.stderr or "") or _PROXY_ERROR.search(proc.stderr or ""):
        err = _probe_failure("claude_code", data, proc)
        return _probe_result("claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS), message=str(err), code=err.code)
    if isinstance(data, dict) and data.get("loggedIn") is True:
        return _probe_result("claude_code", available=True, ready=True, version=version, models=list(CLAUDE_MODELS),
                             message="Claude Code is installed and signed in.", code="ready")
    if isinstance(data, dict) and data.get("loggedIn") is False:
        return _probe_result(
            "claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS),
            message="Claude Code is installed but not signed in. Run `claude auth login` on this computer.", code="not_authenticated",
        )
    if isinstance(data, dict) and data.get("is_error"):
        err = _probe_failure("claude_code", data, proc)
        return _probe_result("claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS), message=str(err), code=err.code)
    return _probe_result(
        "claude_code", available=True, ready=False, version=version, models=list(CLAUDE_MODELS),
        message="Claude Code returned an unexpected response to the status check. This does not prove that the CLI is signed in.", code="invalid_probe_output",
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
        return _probe_result("opencode", available=False, ready=False, message=str(exc), code=exc.code)
    if not cli:
        return _probe_result("opencode", available=False, ready=False, message=_not_found("opencode"), code="not_found")
    version = _probe_version(cli, "opencode", cfg)
    try:
        server = _opencode_server(cfg) if cfg.get("base_url") else ""
    except PluginError as exc:
        return _probe_result("opencode", available=True, ready=False, version=version, message=str(exc), code=exc.code)
    argv = [cli] + (["--server", server] if server else []) + ["models"]
    try:
        proc = _run("opencode", argv, config=cfg, timeout=20, cwd=tempfile.gettempdir())
    except PluginError as exc:
        return _probe_result("opencode", available=True, ready=False, version=version, message=str(exc), code=exc.code)
    if proc.returncode != 0:
        data = _parse_json(proc.stdout)
        err = _probe_failure("opencode", data, proc)
        return _probe_result("opencode", available=True, ready=False, version=version, message=str(err), code=err.code)
    models = _opencode_models(proc.stdout)
    if not models:
        return _probe_result(
            "opencode", available=True, ready=False, version=version,
            message="OpenCode is installed but has no models connected. Connect a provider in OpenCode (`opencode auth login` or `/connect`).",
            code="no_models",
        )
    return _probe_result(
        "opencode", available=True, ready=True, version=version, models=models,
        message=f"OpenCode is installed and {len(models)} model(s) are available.", code="ready",
    )


def probe_plugin(kind: str, config: dict[str, Any] | None = None, base_url: str = "") -> dict[str, Any]:
    if kind == "claude_code":
        return probe_claude_code(config, base_url)
    if kind == "opencode":
        return probe_opencode(config, base_url)
    raise ValueError(f"Unknown provider plug-in: {kind}")
