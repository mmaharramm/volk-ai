"""Minimal Model Context Protocol (MCP) client.

Supports stdio servers (newline-delimited JSON-RPC) and Streamable HTTP servers.
No MCP tool is ever auto-trusted: discovery records every tool as blocked by
default, and the harness can only call tools an administrator has explicitly
allowed and that are marked read-only.

This is intentionally small and dependency-free. Official MCP servers that use
the standard JSON-RPC 2.0 ``initialize`` / ``tools/list`` / ``tools/call``
methods work over stdio and Streamable HTTP.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import threading
import time
from typing import Any
from urllib.parse import urljoin

import httpx

from . import tls
from .security import hash_value

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "volk", "version": "0.1.0"}
DEFAULT_TIMEOUT = 30.0


# What a server process gets from Volk's environment. Everything else, such as passwords and
# API keys, has to be entered for that server on purpose.
CHILD_ENV = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TEMP", "TMP",
             "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "APPDATA", "LOCALAPPDATA", "USERPROFILE")
_INTERPRETER = re.compile(r"(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|npx|uvx|uv|pipx|docker|podman|java|ruby|perl|bash|sh|zsh)(?:\.exe)?$", re.IGNORECASE)
MAX_MESSAGE_BYTES = 32 * 1024 * 1024


class MCPError(RuntimeError):
    pass


class MCPToolChanged(MCPError):
    """The server offers something else under this name than what a person approved."""


def program_files(cfg: dict[str, Any]) -> list[str]:
    """The local files that a stdio server is started from, as far as its command line names them."""
    if (cfg.get("transport") or "stdio") != "stdio":
        return []
    command = shutil.which(str(cfg.get("command") or "")) or ""
    # An interpreter changes with every system update and says nothing about the server.
    named = [] if _INTERPRETER.match(os.path.basename(command)) else [command]
    return [p for p in [*named, *(str(a) for a in cfg.get("args") or [])] if p and os.path.isfile(p)]


def tool_hash(tool: dict[str, Any], cfg: dict[str, Any] | None = None) -> str:
    """Identity of a tool: all that the server says about it, and the files it is started from."""
    files = []
    for path in program_files(cfg or {}):
        try:
            with open(path, "rb") as f:
                files.append([path, hashlib.file_digest(f, "sha256").hexdigest()])
        except OSError:
            files.append([path, "unreadable"])
    return hash_value({"tool": tool, "files": files})


def _extract_result(resp: dict[str, Any]) -> Any:
    if "error" in resp and resp["error"]:
        err = resp["error"]
        if isinstance(err, dict):
            raise MCPError(f"MCP error {err.get('code')}: {err.get('message')}")
        raise MCPError(f"MCP error: {err}")
    return resp.get("result")


class _BaseClient:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.timeout = float((cfg.get("config") or {}).get("timeout_seconds") or DEFAULT_TIMEOUT)
        self._id = 0
        self._next_id()

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        raise NotImplementedError

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        raise NotImplementedError

    def initialize(self) -> dict[str, Any]:
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        try:
            self.notify("notifications/initialized", {})
        except Exception:  # noqa: BLE001 - some servers do not accept the notification
            pass
        if not isinstance(result, dict):
            raise MCPError("MCP initialize returned an unexpected result.")
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(20):
            params: dict[str, Any] = {}
            if cursor:
                params["cursor"] = cursor
            result = self.request("tools/list", params)
            if not isinstance(result, dict):
                raise MCPError("MCP tools/list returned an unexpected result.")
            batch = result.get("tools") or []
            if isinstance(batch, list):
                tools.extend([t for t in batch if isinstance(t, dict)])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        names = [t.get("name") for t in tools]
        if twice := sorted({str(n) for n in names if names.count(n) > 1}):
            raise MCPError(f"The MCP server lists a tool twice: {', '.join(twice[:5])}. Volk cannot tell which one would run.")
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        if not isinstance(result, dict):
            raise MCPError("MCP tools/call returned an unexpected result.")
        texts: list[str] = []
        structured = result.get("structuredContent")
        for block in result.get("content") or []:
            if isinstance(block, dict):
                if block.get("type") == "text":
                    texts.append(str(block.get("text") or ""))
                elif block.get("type") == "resource" and isinstance(block.get("resource"), dict):
                    texts.append(str(block["resource"].get("text") or block["resource"].get("uri") or ""))
        return {
            "text": "\n".join(t for t in texts if t).strip(),
            "structured": structured,
            "is_error": bool(result.get("isError")),
            "raw": result,
        }

    def close(self) -> None:
        pass

    def __enter__(self) -> "_BaseClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class StdioMCPClient(_BaseClient):
    def __init__(self, cfg: dict[str, Any]) -> None:
        super().__init__(cfg)
        self.proc: subprocess.Popen[bytes] | None = None
        self._buffer = b""

    def _start(self) -> None:
        command = self.cfg.get("command")
        if not command:
            raise MCPError("MCP stdio server has no command configured.")
        args = self.cfg.get("args") or []
        env = {k: v for k, v in os.environ.items() if k.upper() in CHILD_ENV}
        env.update({str(k): str(v) for k, v in (self.cfg.get("env") or {}).items()})
        try:
            self.proc = subprocess.Popen(
                [command, *[str(a) for a in args]],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                bufsize=0, env=env, cwd=os.getcwd(),
            )
        except OSError as exc:
            raise MCPError(f"Could not start MCP server '{command}': {exc}") from exc

    def _send(self, payload: dict[str, Any]) -> None:
        if self.proc is None:
            self._start()
        assert self.proc and self.proc.stdin
        try:
            self.proc.stdin.write((json.dumps(payload, separators=(",", ":")) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPError(f"MCP stdio server closed its input: {exc}") from exc

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        req_id = self._next_id()
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        assert self.proc and self.proc.stdout
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            # Own buffer: a server may send several lines at once, or stop in the middle of one.
            if b"\n" not in self._buffer:
                if not select.select([self.proc.stdout], [], [], max(0.05, deadline - time.time()))[0]:
                    continue
                chunk = os.read(self.proc.stdout.fileno(), 65536)
                if not chunk:
                    raise MCPError(f"MCP stdio server exited unexpectedly (code {self.proc.poll()}).")
                self._buffer += chunk
                if len(self._buffer) > MAX_MESSAGE_BYTES:
                    raise MCPError("The MCP server sent a message that is too large.")
                continue
            raw, self._buffer = self._buffer.split(b"\n", 1)
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == req_id and ("result" in msg or "error" in msg):
                return _extract_result(msg)
            # Ignore notifications and unrelated responses.
        raise MCPError(f"MCP stdio request '{method}' timed out after {self.timeout:.0f}s.")

    def close(self) -> None:
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    self.proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            self.proc = None


class HttpMCPClient(_BaseClient):
    """Streamable HTTP MCP client using JSON-RPC POST (with SSE response support)."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        super().__init__(cfg)
        self.url = cfg.get("url") or ""
        if not self.url:
            raise MCPError("MCP HTTP server has no URL configured.")
        self.headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            **{str(k): str(v) for k, v in (cfg.get("headers") or {}).items()},
        }
        self.session_id: str | None = None
        self._initialized = False
        self._verify = tls.verify_for(cfg.get("ca_cert"))
        self._client = httpx.Client(headers=self.headers, timeout=self.timeout, verify=self._verify)

    def initialize(self) -> dict[str, Any]:
        result = super().initialize()
        self._initialized = True
        return result

    def _post(self, payload: dict[str, Any]) -> httpx.Response:
        headers = dict(self.headers)
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        if self._initialized:
            headers["mcp-protocol-version"] = PROTOCOL_VERSION
        resp = self._client.post(self.url, json=payload, headers=headers)
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
        return resp

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        resp = self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})
        if resp.status_code >= 400:
            raise MCPError(f"MCP HTTP notification error {resp.status_code}: {resp.text[:200]}")

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        req_id = self._next_id()
        try:
            resp = self._post({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        except httpx.HTTPError as exc:
            raise MCPError(f"MCP HTTP request failed: {exc}") from exc
        if resp.status_code >= 400:
            raise MCPError(f"MCP HTTP error {resp.status_code}: {resp.text[:300]}")
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    if not raw:
                        continue
                    try:
                        msg = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(msg, dict) and msg.get("id") == req_id and ("result" in msg or "error" in msg):
                        return _extract_result(msg)
            raise MCPError("MCP SSE response did not contain a matching JSON-RPC result.")
        try:
            msg = resp.json()
        except ValueError as exc:
            raise MCPError("MCP HTTP response was not JSON.") from exc
        if isinstance(msg, list):
            for m in msg:
                if isinstance(m, dict) and m.get("id") == req_id:
                    return _extract_result(m)
            raise MCPError("MCP batch response did not contain a matching result.")
        if isinstance(msg, dict):
            return _extract_result(msg)
        raise MCPError("MCP HTTP returned an unexpected payload.")

    def close(self) -> None:
        self._client.close()


class SSEMCPClient(_BaseClient):
    """Legacy HTTP+SSE MCP transport (2024-11-05): GET event stream, POST messages to the announced endpoint."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        super().__init__(cfg)
        self.url = cfg.get("url") or ""
        if not self.url:
            raise MCPError("MCP SSE server has no URL configured.")
        extra = {str(k): str(v) for k, v in (cfg.get("headers") or {}).items()}
        self.stream_headers = {"accept": "text/event-stream", **extra}
        self.post_headers = {"content-type": "application/json", "accept": "application/json, text/event-stream", **extra}
        self._verify = tls.verify_for(cfg.get("ca_cert"))
        self._stream_client = httpx.Client(timeout=httpx.Timeout(self.timeout, read=None), verify=self._verify)
        self._post_client = httpx.Client(timeout=self.timeout, verify=self._verify)
        self._cond = threading.Condition()
        self._endpoint = ""
        self._responses: dict[Any, dict[str, Any]] = {}
        self._stream_error: str | None = None
        self._closed = False
        self._thread = threading.Thread(target=self._read_stream, name="volk-mcp-sse", daemon=True)
        self._thread.start()

    def _dispatch(self, event: str, data: str) -> None:
        if event == "endpoint":
            endpoint = urljoin(self.url, data.strip())
            with self._cond:
                self._endpoint = endpoint
                self._cond.notify_all()
            return
        try:
            msg = json.loads(data)
        except json.JSONDecodeError:
            return
        if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
            with self._cond:
                self._responses[msg["id"]] = msg
                self._cond.notify_all()

    def _read_stream(self) -> None:
        try:
            with self._stream_client.stream("GET", self.url, headers=self.stream_headers) as resp:
                if resp.status_code >= 400:
                    raise MCPError(f"MCP SSE error {resp.status_code}: {resp.text[:200]}")
                ctype = resp.headers.get("content-type", "").lower()
                if "text/event-stream" not in ctype:
                    raise MCPError("MCP SSE endpoint did not return an event stream.")
                event, data_lines = "", []
                for line in resp.iter_lines():
                    if self._closed:
                        break
                    if line == "":
                        if data_lines:
                            self._dispatch(event or "message", "\n".join(data_lines))
                        event, data_lines = "", []
                        continue
                    if line.startswith(":"):
                        continue
                    field, _, value = line.partition(":")
                    if value.startswith(" "):
                        value = value[1:]
                    if field == "event":
                        event = value
                    elif field == "data":
                        data_lines.append(value)
        except Exception as exc:  # noqa: BLE001 - tell pending requests why the stream stopped
            if not self._closed:
                with self._cond:
                    self._stream_error = (str(exc) or type(exc).__name__)[:300]
                    self._cond.notify_all()

    def _wait_endpoint(self) -> str:
        deadline = time.time() + self.timeout
        with self._cond:
            while not self._endpoint and not self._stream_error and not self._closed and time.time() < deadline:
                self._cond.wait(min(0.25, max(0.0, deadline - time.time())))
            if self._stream_error:
                raise MCPError(f"MCP SSE connection failed: {self._stream_error}")
            if not self._endpoint:
                raise MCPError("MCP SSE server did not announce a message endpoint in time.")
            return self._endpoint

    def _post(self, payload: dict[str, Any]) -> None:
        endpoint = self._wait_endpoint()
        try:
            resp = self._post_client.post(endpoint, json=payload, headers=self.post_headers)
        except httpx.HTTPError as exc:
            raise MCPError(f"MCP SSE message request failed: {exc}") from exc
        if resp.status_code >= 400:
            raise MCPError(f"MCP SSE message error {resp.status_code}: {resp.text[:300]}")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        req_id = self._next_id()
        with self._cond:
            self._responses.pop(req_id, None)
        self._post({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        deadline = time.time() + self.timeout
        with self._cond:
            while req_id not in self._responses and not self._stream_error and not self._closed and time.time() < deadline:
                self._cond.wait(min(0.25, max(0.0, deadline - time.time())))
            if req_id in self._responses:
                return _extract_result(self._responses.pop(req_id))
            if self._stream_error:
                raise MCPError(f"MCP SSE stream failed: {self._stream_error}")
        raise MCPError(f"MCP SSE request '{method}' timed out after {self.timeout:.0f}s.")

    def close(self) -> None:
        self._closed = True
        with self._cond:
            self._cond.notify_all()
        try:
            self._stream_client.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._post_client.close()
        except Exception:  # noqa: BLE001
            pass
        self._thread.join(timeout=1.0)


def make_client(cfg: dict[str, Any]) -> _BaseClient:
    transport = cfg.get("transport") or "stdio"
    if transport == "stdio":
        return StdioMCPClient(cfg)
    if transport == "sse":
        return SSEMCPClient(cfg)
    if transport in ("http", "streamable-http"):
        return HttpMCPClient(cfg)
    raise MCPError(f"Unsupported MCP transport: {transport}")


def discover_tools(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    with make_client(cfg) as client:
        client.initialize()
        return client.list_tools()


def call_tool(cfg: dict[str, Any], name: str, arguments: dict[str, Any], *, approved_hash: str | None = None) -> dict[str, Any]:
    """Call a tool. With ``approved_hash`` the server must still offer exactly the approved tool."""
    with make_client(cfg) as client:
        client.initialize()
        if approved_hash is not None:
            offered = next((t for t in client.list_tools() if t.get("name") == name), None)
            if offered is None or tool_hash(offered, cfg) != approved_hash:
                raise MCPToolChanged(f"The tool '{name}' changed since it was approved, so it was not called. Review it and approve it again.")
        return client.call_tool(name, arguments)
