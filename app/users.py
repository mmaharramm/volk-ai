"""Local user accounts.

The first person who opens Volk creates the first account, an admin. From then on everybody signs in with
their own name and every action is logged under that name. Admins add people in Settings or on the command
line (``volk user add NAME``). One person can investigate and close a case alone.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from typing import Any

from .security import utcnow

ANONYMOUS = "local-analyst"
ROLES = ("analyst", "manager", "admin")
MIN_PASSWORD, MAX_PASSWORD = 12, 1000
_RESERVED = {ANONYMOUS, "local", "local-admin", "volk", "workflow", "cli", "system", "ai", "ai_agent", "model"}
_LOCK_AFTER, _LOCK_SECONDS = 5, 300
ONE_TIME_HOURS = 72

current_actor: ContextVar[str] = ContextVar("volk_actor", default=ANONYMOUS)
_hashing = threading.BoundedSemaphore(4)  # one hash needs 32 MB


class UserError(ValueError):
    pass


class OneTimeExpired(UserError):
    pass


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024).hex()


def _checked(password: str) -> str:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise UserError(f"The password needs {MIN_PASSWORD} to {MAX_PASSWORD} characters.")
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${_hash(password, salt)}"


def _row(conn: Any, name: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE name = ?", (name.strip().lower(),)).fetchone()
    return _current(dict(row)) if row else None


def _no_password(one_time_hash: str) -> str:
    """Fills password_hash while a one-time password is open. No password fits it, and Volk can recognise it."""
    digest = hashlib.sha512(one_time_hash.encode())
    return f"scrypt${digest.hexdigest()[:32]}${digest.hexdigest()}"


def _current(user: dict[str, Any]) -> dict[str, Any]:
    """An older version of Volk sets a password without touching the one-time columns. That password counts, so the one-time password is over."""
    if user["must_change"] and user["password_hash"] != _no_password(user["one_time_hash"]):
        return {**user, "one_time_hash": "", "must_change": 0, "one_time_until": ""}
    return user


def accounts_in_use(store: Any) -> bool:
    """True once an account exists, also when all are disabled: disabling the last one must not open Volk to everybody."""
    with store.connect() as conn:
        return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def _shown(user: dict[str, Any]) -> dict[str, Any]:
    """Accounts from older versions can have the role "reviewer". They count as analyst; the stored value stays, so an older version still works."""
    return {**user, "role": user["role"] if user["role"] in ROLES else "analyst"}


def list_users(store: Any) -> list[dict[str, Any]]:
    with store.connect() as conn:
        rows = [_shown(_current(dict(r))) for r in conn.execute("SELECT * FROM users ORDER BY name").fetchall()]
    admins = [r["name"] for r in rows if r["active"] and r["role"] == "admin"]
    return [{**{k: r[k] for k in ("name", "role", "active", "created_at", "must_change")}, "last_admin": admins == [r["name"]]} for r in rows]


def get_user(store: Any, name: str) -> dict[str, Any] | None:
    with store.connect() as conn:
        user = _row(conn, name)
    return _shown(user) if user else None


def one_time_password() -> str:
    """About 100 bits, in groups that can be read out and typed."""
    letters = "abcdefghjkmnpqrstuvwxyz23456789"  # without i, l, o, 0 and 1
    return "-".join("".join(secrets.choice(letters) for _ in range(5)) for _ in range(4))


def _password_columns(password: str, one_time: bool) -> tuple[str, str, int, str]:
    """password_hash, one_time_hash, must_change, one_time_until.

    A one-time password has its own column, and password_hash then fits no password: an older version of Volk
    knows neither the expiry nor the duty to change it, and would accept it for good.
    """
    if not one_time:
        return _checked(password), "", 0, ""
    until = datetime.now(timezone.utc) + timedelta(hours=ONE_TIME_HOURS)
    one_time_hash = _checked(password)
    return _no_password(one_time_hash), one_time_hash, 1, until.isoformat(timespec="seconds")


def one_time_expired(user: dict[str, Any]) -> bool:
    return bool(user["must_change"]) and user["one_time_until"] < datetime.now(timezone.utc).isoformat(timespec="seconds")


def add_user(store: Any, name: str, password: str, role: str = "analyst", *, by: str = "cli", one_time: bool = False, only_first: bool = False) -> dict[str, Any]:
    """``only_first`` is for the setup page: of two requests at the same time exactly one wins."""
    name = name.strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9._-]{1,31}", name) or name in _RESERVED:
        raise UserError("Use a name of 2 to 32 letters, digits, dots, dashes or underscores that starts with a letter. Names that Volk uses itself are not allowed.")
    if role not in ROLES:
        raise UserError("The role must be one of: " + ", ".join(ROLES) + ".")
    secret = _password_columns(password, one_time)
    with store.connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        anybody = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None
        if only_first and anybody:
            raise UserError("Volk has been set up already. Sign in instead.")
        if role != "admin" and not anybody:
            raise UserError("The first account must have the role admin, because only admins can change connectors, providers and settings.")
        if _row(conn, name):
            raise UserError(f"The account '{name}' exists already.")
        conn.execute("INSERT INTO users(name, role, active, epoch, created_at, password_hash, one_time_hash, must_change, one_time_until) VALUES (?,?,1,?,?,?,?,?,?)",
                     (name, role, secrets.token_hex(8), utcnow(), *secret))
    store.audit(name if only_first else by, "user.added", "user", name, {"role": role})
    return get_user(store, name)  # type: ignore[return-value]


def change_user(store: Any, name: str, *, password: str | None = None, active: bool | None = None, role: str | None = None, by: str = "cli", one_time: bool = False) -> dict[str, Any]:
    """Every change ends the sessions of this account."""
    name = name.strip().lower()
    if role is not None and role not in ROLES:
        raise UserError("The role must be one of: " + ", ".join(ROLES) + ".")
    secret = _password_columns(password, one_time) if password is not None else None
    with store.connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = _row(conn, name)
        if not user:
            raise UserError(f"There is no account '{name}'.")
        stays_admin = (role or user["role"]) == "admin" and (user["active"] if active is None else active)
        if user["role"] == "admin" and user["active"] and not stays_admin and not conn.execute(
                "SELECT 1 FROM users WHERE role = 'admin' AND active = 1 AND name != ?", (name,)).fetchone():
            raise UserError(f"{name} is the only active admin. Make somebody else an admin first.")
        new = secret or tuple(user[k] for k in ("password_hash", "one_time_hash", "must_change", "one_time_until"))
        conn.execute("UPDATE users SET password_hash = ?, one_time_hash = ?, must_change = ?, one_time_until = ?, active = ?, role = ?, epoch = ? WHERE name = ?",
                     (*new, user["active"] if active is None else int(active), role or user["role"], secrets.token_hex(8), name))
    store.audit(by, "user.changed", "user", name, {"password": "one-time" if one_time and secret else secret is not None, "active": active, "role": role})
    return get_user(store, name)  # type: ignore[return-value]


def password_is_right(user: dict[str, Any] | None, password: str) -> bool:
    # An unknown name takes as long as a wrong password, so the answer does not show which names exist.
    _, salt, expected = (user["one_time_hash" if user["must_change"] else "password_hash"] if user else f"scrypt${'00' * 16}${'00' * 64}").split("$")
    with _hashing:
        right = hmac.compare_digest(_hash(password[:MAX_PASSWORD + 1], bytes.fromhex(salt)), expected)
    return bool(user) and right


def count_attempt(store: Any, name: str, address: str) -> int:
    """Count an attempt before its password is compared, so parallel guesses cannot slip through."""
    now = time.time()
    with store.connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM sign_in_attempts WHERE at < ?", (now - _LOCK_SECONDS,))
        count = lambda where, *args: conn.execute(f"SELECT COUNT(*) AS n FROM sign_in_attempts WHERE {where}", args).fetchone()["n"]  # noqa: E731
        # The limit per name and address comes first, so a stranger cannot easily lock out somebody else.
        if count("name = ? AND address = ?", name, address) >= _LOCK_AFTER or count("address = ?", address) >= 4 * _LOCK_AFTER or count("name = ?", name) >= 10 * _LOCK_AFTER:
            raise UserError("Too many failed attempts. Try again in a few minutes.")
        return conn.execute("INSERT INTO sign_in_attempts(name, address, at) VALUES (?,?,?)", (name, address, now)).lastrowid


def forget_attempts(store: Any, name: str, address: str) -> None:
    with store.connect() as conn:
        conn.execute("DELETE FROM sign_in_attempts WHERE name = ? AND address = ?", (name, address))


def sign_in(store: Any, name: str, password: str, address: str = "") -> dict[str, Any] | None:
    """The account, or None. After several failures there is a pause of some minutes."""
    name = name.strip().lower()[:64]
    count_attempt(store, name, address)
    user = get_user(store, name)
    right = password_is_right(user, password)
    if user and right and user["active"] and one_time_expired(user):
        forget_attempts(store, name, address)
        store.audit("volk", "user.sign_in_failed", "user", name, {"reason": "one-time password expired"})
        raise OneTimeExpired("This one-time password has expired. Ask an admin for a new one.")
    if user and right and user["active"]:
        forget_attempts(store, name, address)
        return user
    store.audit("volk", "user.sign_in_failed", "user", name, {})
    return None


def sign_out(store: Any, name: str) -> None:
    """End every session of this account, also copies of the cookie."""
    with store.connect() as conn:
        conn.execute("UPDATE users SET epoch = ? WHERE name = ?", (secrets.token_hex(8), name))


# What every account may change. All other changes need an admin, so a new route is closed until somebody lists it here.
_ID = r"[^/]+"
_EVERYBODY = re.compile("|".join((
    r"POST /api/session", r"POST /api/account/(?:password|sign-out-everywhere)",
    r"POST /api/tell", r"POST /api/tell/threads", rf"(?:PATCH|DELETE) /api/tell/threads/{_ID}", rf"POST /api/tell/threads/{_ID}/(?:messages|send)",
    r"POST /api/cases", rf"PATCH /api/cases/{_ID}", rf"POST /api/cases/{_ID}/(?:run|runs|phase|outcome|escalate|close|reopen|queries|tests|intel|constraints|ask|findings|plan|report)", rf"DELETE /api/cases/{_ID}/constraints/{_ID}", rf"PUT /api/cases/{_ID}/coverage",
    rf"POST /api/runs/{_ID}/(?:cancel|pause|resume)", rf"POST /api/evidence/{_ID}/injection-review", rf"POST /api/findings/{_ID}/(?:triage|recheck)", rf"POST /api/detections/{_ID}/status",
    # Report check: every account may work on a report; saving a skill to the library is in the skills area.
    r"POST /api/reports", rf"PATCH /api/reports/{_ID}", rf"POST /api/reports/{_ID}/(?:start|recheck)",
    # Read-only use of what an admin has set up and approved.
    r"POST /api/query", r"POST /api/intel/(?:lookup|search)", rf"POST /api/mcp-servers/{_ID}/call", r"POST /api/policy/check", r"POST /api/guard/preview", r"POST /api/voice/transcribe")))


# Nobody should have to set up rights before the first hunt, so everybody may work on what a hunt needs. A team can narrow or widen this.
# Accounts, workspace settings, AI recordings and MCP servers stay with an admin: an MCP server can be a command on this computer.
AREAS_KEY, OPEN_AREAS = "everybody_may", ("skills", "templates", "patterns")
AREAS: dict[str, tuple[str, re.Pattern[str]]] = {
    "skills": ("Skills", re.compile(rf"(?:POST|PATCH|DELETE) /api/skills(?:/{_ID}(?:/new-version)?)?|POST /api/reports/{_ID}/save-skill")),
    "templates": ("Hunt templates", re.compile(rf"(?:POST|PATCH|DELETE) /api/templates(?:/{_ID})?")),
    "patterns": ("Own words to hide", re.compile(rf"(?:POST|DELETE) /api/secret-patterns(?:/{_ID})?")),
    "sources": ("Data sources and threat intelligence", re.compile(rf"(?:POST|DELETE) /api/(?:connectors|ti-providers)(?:/{_ID}(?:/test)?)?")),
    "models": ("AI models", re.compile(rf"(?:POST|DELETE) /api/providers(?:/{_ID}(?:/test)?)?")),
    "notifications": ("Notification channels", re.compile(rf"(?:POST|PATCH|DELETE) /api/notify/(?:channels(?:/{_ID}(?:/test)?)?|deliveries/{_ID}/(?:retry|resend))")),
}


def clean_areas(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not all(isinstance(a, str) and a in AREAS for a in raw):
        raise ValueError(f"Choose from: {', '.join(AREAS)}.")
    return [a for a in AREAS if a in raw]


def open_areas(store: Any) -> list[str]:
    """What every account may change. A damaged setting opens nothing."""
    raw = store.get_setting(AREAS_KEY)
    try:
        return list(OPEN_AREAS) if raw is None else clean_areas(raw)
    except ValueError:
        return []


def may_change(role: str, method: str, path: str, areas: list[str] | tuple[str, ...] = ()) -> bool:
    call = f"{method} {path}"
    return role == "admin" or _EVERYBODY.fullmatch(call) is not None or any(AREAS[a][1].fullmatch(call) for a in areas)
