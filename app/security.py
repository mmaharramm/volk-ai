"""Secret encryption, IDs, hashing, session auth and CSRF helpers."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .config import settings


def local_path(target: str | None) -> str:
    """A page inside Volk to return to after login. Browsers read ``//host`` and ``/\\host`` as another site."""
    target = target or ""
    if not target.startswith("/") or target.startswith("//") or "\\" in target or any(ord(c) < 32 for c in target):
        return "/"
    return target


def private_file(path: Path) -> None:
    """Create or restrict a file so that only the user running Volk can read it."""
    os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    os.chmod(path, 0o600)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def new_id(prefix: str, n: int = 6) -> str:
    return f"{prefix}-{secrets.token_hex(max(2, n // 2)).upper()}"


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def hash_value(value: Any) -> str:
    if isinstance(value, str):
        data = value.encode("utf-8")
    else:
        data = canonical_json(value).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Host allowlist and Origin helpers (B1)
# ---------------------------------------------------------------------------

def normalize_host(value: str | None) -> str | None:
    """Return a lower-case hostname without port/brackets, or None if malformed."""
    raw = (value or "").strip().lower()
    if not raw or any(ch in raw for ch in " \t\r\n/\\@?#*"):
        return None
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 1:
            return None
        host = raw[1:end]
        rest = raw[end + 1:]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return None
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
        return host
    if raw.count(":") == 1:
        host, port = raw.rsplit(":", 1)
        if not host or (port and not port.isdigit()):
            return None
        return host.rstrip(".") or None
    if raw.count(":") > 1:
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            return None
        return raw
    return raw.rstrip(".") or None


def parse_allowed_hosts(value: str | None) -> list[str]:
    out: list[str] = []
    for part in (value or "").split(","):
        host = normalize_host(part.strip())
        if host and host not in out:
            out.append(host)
    return out


def allowed_hostnames(bind_host: str | None = None, allowed_env: str | None = None) -> set[str]:
    """Hostnames accepted in the Host header: loopback, bind host and VOLK_ALLOWED_HOSTS."""
    if bind_host is None:
        bind_host = settings.bind_host
    if allowed_env is None:
        allowed_env = os.environ.get("VOLK_ALLOWED_HOSTS", "")
    hosts = {"localhost", "127.0.0.1", "::1"}
    bind = normalize_host(bind_host)
    if bind:
        hosts.add(bind)
    hosts.update(parse_allowed_hosts(allowed_env))
    return hosts


def host_allowed(host_header: str | None, allowed: set[str]) -> bool:
    host = normalize_host(host_header)
    return bool(host and host in allowed)


def origin_allowed(origin: str | None, allowed: set[str]) -> bool:
    """A state-changing request's Origin must be http(s) and use an allowed hostname."""
    raw = (origin or "").strip()
    if not raw or raw.lower() == "null":
        return False
    try:
        parts = urlsplit(raw)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    if parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment:
        return False
    if not parts.netloc:
        return False
    return host_allowed(parts.netloc, allowed)


def is_loopback_host(value: str | None) -> bool:
    host = normalize_host(value)
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


STDIO_MCP_PASSWORD_ERROR = (
    "Stdio MCP servers require a password, always. Set VOLK_PASSWORD or create an account (volk user add), restart Volk and sign in "
    "before adding or editing a stdio MCP server."
)


def stdio_mcp_allowed(accounts: bool = False) -> bool:
    """Adding or editing a stdio MCP server is only allowed when people have to sign in."""
    return accounts or bool(settings.password)


class SecretBox:
    """AES (Fernet) encryption for API keys, connector secrets and MCP secrets."""

    def __init__(self, key_path: Path | None = None, env_key: str | None = None) -> None:
        self._key_path = key_path or settings.key_path
        self._env_key = env_key if env_key is not None else settings.secret_key
        self._fernet: Fernet | None = None

    def _load_key(self) -> bytes:
        if self._env_key:
            return self._env_key.encode("utf-8")
        if self._key_path.exists():
            try:
                os.chmod(self._key_path, 0o600)
            except OSError:
                pass
            return self._key_path.read_bytes().strip()
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        key = Fernet.generate_key()
        fd = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        return key

    @property
    def fernet(self) -> Fernet:
        if self._fernet is None:
            self._fernet = Fernet(self._load_key())
        return self._fernet

    def encrypt(self, value: Any) -> str | None:
        if value is None or value == "" or value == {} or value == []:
            return None
        raw = value if isinstance(value, str) else canonical_json(value)
        return self.fernet.encrypt(raw.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str | None) -> str | None:
        if not token:
            return None
        try:
            return self.fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return None

    def decrypt_json(self, token: str | None, default: Any = None) -> Any:
        raw = self.decrypt(token)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return default

    @staticmethod
    def mask(value: str | None) -> str:
        if not value:
            return ""
        if len(value) <= 8:
            return "•" * len(value)
        return f"{value[:3]}{'•' * 8}{value[-3:]}"


secret_box = SecretBox()

# ---------------------------------------------------------------------------
# Optional single-user password auth + double-submit CSRF
# ---------------------------------------------------------------------------

COOKIE_SESSION = "volk_session"
COOKIE_CSRF = "volk_csrf"
CSRF_HEADER = "X-CSRF-Token"


class AuthManager:
    def __init__(self) -> None:
        self._serializer = URLSafeTimedSerializer(
            secret_box._load_key().decode("ascii"), salt="volk-session-v1"
        )

    @property
    def required(self) -> bool:
        return bool(settings.password)

    def verify_password(self, candidate: str) -> bool:
        if not settings.password:
            return True
        return hmac.compare_digest(candidate.encode("utf-8"), settings.password.encode("utf-8"))

    def make_session(self, user: dict[str, Any] | None = None) -> str:
        who = {"sub": user["name"], "epoch": user["epoch"]} if user else {"sub": "local-admin"}
        return self._serializer.dumps({**who, "nonce": secrets.token_hex(8)})

    def session_user(self, token: str | None, find: Any) -> dict[str, Any] | None:
        """The active account behind a session. ``find`` looks an account up by name."""
        try:
            who = self._serializer.loads(token or "", max_age=60 * 60 * 24 * 7)
        except BadSignature:  # also raised when the session is too old
            return None
        user = find(str(who.get("sub") or "")) if isinstance(who, dict) and who.get("epoch") else None
        return user if user and user["active"] and hmac.compare_digest(str(who["epoch"]), user["epoch"]) else None

    def verify_session(self, token: str | None) -> bool:
        if not self.required:
            return True
        if not token:
            return False
        try:
            self._serializer.loads(token, max_age=60 * 60 * 24 * 7)
            return True
        except SignatureExpired:
            return False
        except BadSignature:
            return False


auth_manager = AuthManager()


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)
