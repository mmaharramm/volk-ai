"""LLM provider adapters (Anthropic, OpenAI-compatible, Ollama)."""
from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import provider_plugins, tls

DEFAULT_BASE_URLS = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com/v1",
    "ollama": "http://127.0.0.1:11434",
}

PROVIDER_KINDS = {
    "anthropic": {"label": "Anthropic API (Claude)", "needs_key": True, "default_model": "claude-sonnet-5-6"},
    "openai": {"label": "OpenAI-compatible API (OpenAI, vLLM, LiteLLM, gateway)", "needs_key": True, "default_model": "gpt-4.1-mini"},
    "ollama": {"label": "Ollama (local native /api/chat)", "needs_key": False, "default_model": "qwen3:8b"},
    "claude_code": {
        "label": "Claude subscription (Claude Code login)", "needs_key": False, "default_model": "sonnet",
        "plugin": True, "destination_label": "Sign-in", "destination": "Subscription sign-in on this computer",
        "help": "Uses Claude Code installed and signed in on the computer running Volk. Volk stores no API key or Claude login. Model suggestions (sonnet, opus, haiku) are not fixed: enter your organization's exact model ID, for example db-cld-opus-4-6. Configure gateway/proxy access and credentials separately for the Volk service account (managed CLI profile or service environment); Volk does not forward arbitrary headers or tokens. An empty new selection uses sonnet. Save, then run Test with harmless test data and verify the destination independently.",
    },
    "opencode": {
        "label": "OpenCode connections (subscription or local)", "needs_key": False, "default_model": "",
        "plugin": True, "destination_label": "Uses", "destination": "OpenCode connections",
        "help": "Uses providers connected to OpenCode on this computer, such as Claude Agent or a local model. Volk stores no API key.",
    },
}


def stays_local(provider: dict[str, Any]) -> bool:
    """Does this model run on this computer or in the own network? If Volk cannot tell, the answer is no."""
    if provider.get("kind") in provider_plugins.PLUGIN_KINDS:
        return False
    if str(provider.get("model") or "").lower().endswith(("-cloud", ":cloud")):
        return False  # Ollama passes these on to its own cloud
    address = str(provider.get("base_url") or DEFAULT_BASE_URLS.get(str(provider.get("kind")), ""))
    try:
        host = (urlsplit(address if "://" in address else f"//{address}").hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return bool(host) and ("." not in host or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")))
    return ip.is_loopback or ip.is_link_local or (ip.is_private and not ip.is_unspecified)


def steps_in_outside(provider: dict[str, Any], every: list[dict[str, Any]]) -> list[str]:
    """The models outside the own network that get the data of this local model when it fails."""
    if not provider.get("failover_enabled") or not stays_local(provider):
        return []
    return [str(p.get("name") or p.get("kind")) for p in every if p.get("id") != provider.get("id") and p.get("failover_enabled") and not stays_local(p)]


class ProviderError(RuntimeError):
    def __init__(self, message: str, *, code: str = "provider_error", stage: str = "provider", status: int | None = None,
                 exit_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.status = status
        self.exit_code = exit_code


@dataclass
class LLMResponse:
    text: str
    model: str
    usage: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


class LLMProvider:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.kind = cfg["kind"]
        self.model = cfg.get("model") or PROVIDER_KINDS.get(self.kind, {}).get("default_model", "")
        self.base_url = (cfg.get("base_url") or DEFAULT_BASE_URLS.get(self.kind, "")).rstrip("/")
        self.api_key = cfg.get("api_key") or ""
        self.ca_cert = cfg.get("ca_cert") or ""
        self.config = cfg.get("config") or {}
        self._tls_verify = tls.verify_for(self.ca_cert)
        self.timeout = float(self.config.get("timeout_seconds") or 300)
        self.temperature = float(self.config.get("temperature") if self.config.get("temperature") is not None else 0.1)
        self.max_tokens = int(self.config.get("max_tokens") or 4096)

    def complete(self, system: str, user: str, *, max_tokens: int | None = None) -> LLMResponse:
        if self.kind in provider_plugins.PLUGIN_KINDS:
            try:
                if self.kind == "claude_code":
                    out = provider_plugins.complete_claude_code(self.cfg, system, user)
                    self._require_finished("Claude Code", (out.get("raw") or {}).get("stop_reason"))
                else:
                    out = provider_plugins.complete_opencode(self.cfg, system, user)
            except provider_plugins.PluginError as exc:
                raise ProviderError(str(exc), code=getattr(exc, "code", "plugin_error"), stage=getattr(exc, "stage", "plugin"),
                                    status=getattr(exc, "status", None), exit_code=getattr(exc, "exit_code", None)) from exc
            return LLMResponse(**out)
        if self.kind == "anthropic":
            return self._anthropic(system, user, max_tokens)
        if self.kind in ("openai", "ollama"):
            return self._openai_compatible(system, user, max_tokens)
        raise ProviderError(f"Unsupported provider kind: {self.kind}")

    def _output_limit(self, requested: int | None, floor: int) -> int:
        # Reasoning models spend the same allowance on thinking, so a small limit can end
        # before the first visible word.
        return max(int(requested or self.max_tokens), floor)

    def _post(self, who: str, url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> httpx.Response:
        """POST with a short wait when the service is busy."""
        for attempt in range(3):
            try:
                resp = httpx.post(url, json=body, headers=headers, timeout=self.timeout, verify=self._tls_verify)
            except httpx.HTTPError as exc:
                raise ProviderError(f"{who} request failed: {exc or type(exc).__name__}") from exc
            if resp.status_code not in (429, 500, 502, 503, 529) or attempt == 2:
                return resp
            try:
                wait = float(resp.headers.get("retry-after") or 2 * (attempt + 1))
            except ValueError:
                wait = 2.0 * (attempt + 1)
            time.sleep(max(0.5, min(wait, 20.0)))
        return resp

    def _model_hint(self, resp: httpx.Response) -> str:
        if resp.status_code != 404:
            return ""
        return f" The model '{self.model}' may be retired or not available to this key. Choose a current model on the AI providers page, for example {PROVIDER_KINDS[self.kind]['default_model']}."

    @staticmethod
    def _require_finished(who: str, reason: str | None, detail: str = "") -> None:
        """A cut-off or refused answer is not an answer, even when what arrived parses."""
        if reason in ("max_tokens", "length", "model_context_window_exceeded"):
            raise ProviderError(f"{who}: the answer was cut off ({reason}), so it is incomplete and was not used. Raise the output limit or narrow the scope.")
        if reason in ("refusal", "content_filter"):
            raise ProviderError(f"{who}: the model declined to answer ({reason}). This says nothing about the evidence. Try another model. {detail[:300]}".strip())
        if reason in ("pause_turn", "server_timeout", "schema_enforcement_failed"):
            raise ProviderError(f"{who}: the answer did not finish ({reason}) and was not used.")

    def _anthropic(self, system: str, user: str, max_tokens: int | None) -> LLMResponse:
        if not self.api_key:
            raise ProviderError("Anthropic provider has no API key configured.")
        # No temperature, top_p or top_k: current Claude models answer 400 to them.
        body = {
            "model": self.model,
            "max_tokens": self._output_limit(max_tokens, 16000),
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        started = time.time()
        resp = self._post("Anthropic", f"{self.base_url}/v1/messages", body, headers)
        if resp.status_code >= 400:
            raise ProviderError(f"Anthropic API error {resp.status_code}: {resp.text[:500]}{self._model_hint(resp)}")
        data = resp.json()
        self._require_finished("Claude", data.get("stop_reason"), json.dumps(data.get("stop_details") or ""))
        # Thinking blocks may come first, so read blocks by type.
        text_parts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
        usage = data.get("usage") or {}
        return LLMResponse(
            text="\n".join(text_parts).strip(),
            model=data.get("model") or self.model,
            usage={
                "input_tokens": usage.get("input_tokens"),
                "output_tokens": usage.get("output_tokens"),
                "duration_ms": int((time.time() - started) * 1000),
            },
            raw={"stop_reason": data.get("stop_reason")},
        )

    def _openai_compatible(self, system: str, user: str, max_tokens: int | None) -> LLMResponse:
        # OpenAI itself requires a key. A custom OpenAI-compatible endpoint (vLLM, LiteLLM, local gateway)
        # may be unauthenticated, so only enforce a key when talking to api.openai.com.
        if self.kind == "openai" and not self.api_key and "api.openai.com" in self.base_url:
            raise ProviderError("OpenAI provider has no API key configured.")
        # Ollama's native /api/chat supports JSON mode and the context size. If a custom
        # base_url ends in /v1, use the OpenAI-compatible endpoint instead.
        if self.kind == "ollama" and not self.base_url.endswith("/v1"):
            return self._ollama(system, user, max_tokens)
        return self._openai_chat(system, user, max_tokens)

    def _ollama_window(self) -> int | None:
        """The model's own context limit, or None when it is not known."""
        if self.config.get("context_tokens"):
            return int(self.config["context_tokens"])
        try:
            info = httpx.post(f"{self.base_url}/api/show", json={"model": self.model}, timeout=10, verify=self._tls_verify).json().get("model_info") or {}
            return next((int(v) for k, v in info.items() if k.endswith(".context_length")), None)
        except Exception:  # noqa: BLE001 - only a safety check; the request itself reports real errors
            return None

    def _ollama(self, system: str, user: str, max_tokens: int | None) -> LLMResponse:
        # Ollama uses 4096 tokens unless told otherwise and silently drops the part of the
        # prompt that does not fit. Ask for enough, and refuse rather than lose evidence.
        output = self._output_limit(max_tokens, 4096)
        needed = (len(system) + len(user)) // 3 + output + 256
        needed = (needed + 1023) // 1024 * 1024
        window = self._ollama_window()
        if window and needed > window:
            raise ProviderError(
                f"The prompt does not fit into the context window of {self.model} (about {needed} tokens needed, {window} available). "
                "Use a model with a larger window, or lower VOLK_MAX_MODEL_EVIDENCE_CHARS."
            )
        body = {
            "model": self.model, "stream": False, "format": "json",
            "options": {"temperature": self.temperature, "num_predict": output, "num_ctx": needed},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        started = time.time()
        resp = self._post("Ollama", f"{self.base_url}/api/chat", body)
        if resp.status_code >= 400:
            raise ProviderError(f"Ollama API error {resp.status_code}: {resp.text[:500]}")
        data = resp.json()
        self._require_finished("Ollama", data.get("done_reason"))
        return LLMResponse(
            text=(data.get("message") or {}).get("content", "").strip(), model=data.get("model") or self.model,
            usage={
                "input_tokens": data.get("prompt_eval_count"),
                "output_tokens": data.get("eval_count"),
                "duration_ms": int((time.time() - started) * 1000),
            },
            raw={"done_reason": data.get("done_reason")},
        )

    def _openai_chat(self, system: str, user: str, max_tokens: int | None) -> LLMResponse:
        url = f"{self.base_url}/chat/completions"
        limit = self._output_limit(max_tokens, 16000 if "api.openai.com" in self.base_url else 8000)
        body: dict[str, Any] = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": limit,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        # Ask compatible servers for strict JSON when supported; never rely on it exclusively.
        if self.config.get("json_mode", True):
            body["response_format"] = {"type": "json_object"}
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        started = time.time()
        resp = self._post("LLM", url, body, headers)
        # Support differs per model and server. Give up only the option that was rejected.
        for _ in range(3):
            if resp.status_code != 400:
                break
            named = next((k for k in ("max_tokens", "temperature", "response_format") if k in body and k in resp.text), None)
            if named is None and "response_format" in body and len(resp.text) < 200:
                named = "response_format"  # some servers reject it without saying so
            if named is None:
                break
            body.pop(named)
            if named == "max_tokens":
                body["max_completion_tokens"] = limit
            resp = self._post("LLM", url, body, headers)
        if resp.status_code >= 400:
            raise ProviderError(f"LLM API error {resp.status_code}: {resp.text[:500]}{self._model_hint(resp)}")
        data = resp.json()
        try:
            choice = data["choices"][0]
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("LLM returned an unexpected response shape.") from exc
        refusal = choice["message"].get("refusal")
        self._require_finished("LLM", "refusal" if refusal else choice.get("finish_reason"), str(refusal or ""))
        if isinstance(content, list):
            content = "\n".join(p.get("text", "") for p in content if isinstance(p, dict))
        usage = data.get("usage") or {}
        return LLMResponse(
            text=(content or "").strip(), model=data.get("model") or self.model,
            usage={
                "input_tokens": usage.get("prompt_tokens"),
                "output_tokens": usage.get("completion_tokens"),
                "duration_ms": int((time.time() - started) * 1000),
            },
            raw={"finish_reason": choice.get("finish_reason")},
        )


def parse_json_response(text: str) -> dict[str, Any]:
    """Extract the first JSON object from a model response.

    Models sometimes wrap JSON in code fences or add a sentence before/after.
    We strip fences and fall back to the outermost brace pair.
    """
    if not text or not text.strip():
        raise ProviderError("Model returned an empty response.")
    cleaned = text.strip()
    # Only fences around the answer count. Three backticks can also stand inside a JSON string.
    fence = re.search(r"^```(?:json)?\s*(.*?)\s*^```\s*$", cleaned, re.DOTALL | re.IGNORECASE | re.MULTILINE) or re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL | re.IGNORECASE)
    if fence and not cleaned.startswith("{"):
        cleaned = fence.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(cleaned[start:end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError as exc:
            raise ProviderError(f"Model response was not valid JSON: {exc}") from exc
    raise ProviderError("Model response did not contain a JSON object.")


def provider_to_llm(cfg: dict[str, Any]) -> LLMProvider:
    return LLMProvider(cfg)


def test_provider(cfg: dict[str, Any]) -> dict[str, Any]:
    """Cheap connectivity test."""
    llm = LLMProvider(cfg)
    try:
        resp = llm.complete(
            "You are a connectivity test. Reply with JSON only.",
            'Return exactly this JSON object: {"ok": true}',
            max_tokens=64,
        )
        parsed = parse_json_response(resp.text)
        return {"ok": bool(parsed.get("ok")), "message": f"Connected to {resp.model}.", "model": resp.model,
                "error_code": "", "stage": "test", "http_status": None, "exit_code": None}
    except Exception as exc:  # noqa: BLE001 - report any failure to the UI
        return {"ok": False, "message": str(exc), "error_code": getattr(exc, "code", "provider_error"),
                "stage": getattr(exc, "stage", "test"), "http_status": getattr(exc, "status", None),
                "exit_code": getattr(exc, "exit_code", None)}
