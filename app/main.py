"""Volk web application: FastAPI backend + server-rendered responsive UI."""
from __future__ import annotations

import sys
import functools
import hmac
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import Body, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from . import agent_activity, ai_tools, report_check, report_files, skills, team_secrets, tell_chat, voice
from .action_guard import POLICY_KEY, ActionRequest, action_guard, clean_policy, stored_policy
from .assurance import question_of, short_answer
from .config import settings
from .connectors import CONNECTOR_KINDS, QUERY_LANGUAGES, build_connector, test_connector
from .db import NOT_HANDED_OVER, Store
from .iocs import defang, extract_iocs
from .json_fields import parse_headers
from .mcp_client import MCPError, MCPToolChanged, call_tool, discover_tools

MCP_TRANSPORTS = ("stdio", "http", "sse", "streamable-http")
from .methodology import (
    AUDIENCES,
    CONFIDENCE_LEVELS,
    DETECTION_OUTPUT_TYPES,
    DETECTION_STATUSES,
    ESCALATION_MATRIX,
    FINDING_STATUSES,
    HMM_LEVELS,
    HUNT_PHASES,
    HUNT_TYPES,
    INCIDENT_DISPOSITIONS,
    INCIDENT_PHASES,
    OUTCOMES,
    PHASE_SETS,
    PRIORITY_FACTORS,
    RULES_OF_ENGAGEMENT,
    SEVERITIES,
    TRIGGER_SOURCES,
    can_advance,
    compute_priority,
    gate_checks,
    next_phase,
    phase_ids,
    phase_info,
    phases_for,
    priority_band,
)
from .notify import (
    BLOCK_REASONS as NOTIFY_BLOCK_REASONS,
    EVENTS as NOTIFY_EVENTS,
    delivery_block_reason as notify_delivery_block,
    resend_delivery as notify_resend_delivery,
    retry_block_reason as notify_retry_block,
    retry_delivery,
    send_test as notify_send_test,
    validate_events as validate_notify_events,
    validate_url as validate_notify_url,
)
from .policy import check_mcp_call, check_query, check_tool_name, policy_summary
from .provider_plugins import PLUGIN_KINDS, model_problem, probe_plugin
from .providers import PROVIDER_KINDS, steps_in_outside, test_provider
from .reports import assessment, build_report_payload, plain_title, render_markdown
from .run_manager import RunConflict, RunLimitReached, RunManager
from .security import (
    COOKIE_CSRF,
    COOKIE_SESSION,
    CSRF_HEADER,
    STDIO_MCP_PASSWORD_ERROR,
    allowed_hostnames,
    auth_manager,
    host_allowed,
    new_csrf_token,
    origin_allowed,
    secret_box,
    stdio_mcp_allowed,
    utcnow,
    hash_value,
    local_path,
    parse_ts,
)
from . import default_skills
from .seed import ensure_defaults
from .assurance import result_note
from .hiding import Hidden, cut, hide
from .closing import last_closure, open_points
from .first_start import SetupCode, is_local
from .users import AREAS, AREAS_KEY, clean_areas, open_areas, OneTimeExpired, UserError, ANONYMOUS, add_user, change_user, list_users, one_time_expired, one_time_password, password_is_right, accounts_in_use, count_attempt, current_actor, forget_attempts, get_user, may_change, sign_in, sign_out
from .services import (
    ServiceError,
    add_case_intel,
    add_constraint,
    record_test,
    advance_phase,
    ask_case,
    attention_counts,
    attention_summary,
    case_coverage,
    case_export_bundle,
    case_graph,
    close_case,
    reopen_case,
    create_hunt,
    create_incident,
    tell_something,
    dashboard_metrics,
    delete_constraint,
    enrich_case,
    escalate_hunt,
    escalation_context,
    evidence_manifest,
    export_findings,
    list_cases_filtered,
    manual_query,
    recheck_finding,
    set_case_coverage,
    set_detection_status,
    set_outcome,
    record_finding,
    record_plan,
    review_injection_warning,
    triage_finding,
    write_report,
    update_case_fields,
    validate_template_payload,
    verify_case_evidence,
    workspace_coverage,
)
from .ti import TI_KINDS, TIError, TIProvider, TIPolicyError, supports_collections, test_ti_provider
from .ti_policy import get_ti_policy_from_store, normalize_owned_domains, prepare_indicator
from .tls import CACertError, ca_warnings, normalise_ca_cert
from .workflow import AI_PAUSED, ai_paused, no_model, Workflow, WorkflowError

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
TEMPLATES_DIR = ROOT / "templates"

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_PATHS = {"/login", "/logout", "/healthz", "/readyz", "/api/session"}
WITHOUT_PASSWORD = {"/setup", "/healthz", "/readyz"}  # all that answers before the first account exists
BEFORE_NEW_PASSWORD = {"/password", "/logout", "/healthz", "/readyz", "/api/account/password", "/api/session"}
TERMINAL_RUN_STATUSES = {"completed", "failed", "cancelled", "interrupted"}


def _run_view(run: dict[str, Any]) -> dict[str, Any]:
    """Attach the run outcome (kept separate from status) and terminal flag."""
    r = dict(run)
    data = r.get("data") or {}
    outcome = data.get("run_outcome")
    if not outcome:
        outcome = "complete" if r.get("status") == "completed" else (r.get("status") or "unknown")
    r["run_outcome"] = outcome
    r["terminal"] = r.get("status") in TERMINAL_RUN_STATUSES
    return r


def _with_use(rows: list[dict[str, Any]], use: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**r, "use": use.get(r["id"]) or {"calls": 0, "cases": 0, "last_used_at": None}} for r in rows]


def _models(store: Store) -> list[dict[str, Any]]:
    """``steps_in_outside`` names the models outside the own network that get the data when this local model fails."""
    rows = _with_use(store.list_providers(), store.provider_use())
    return [{**r, "steps_in_outside": steps_in_outside(r, rows)} for r in rows]


def _chat_models(store: Store) -> list[dict[str, Any]]:
    """Only fields needed to identify the destination of a question or draft."""
    return [{"id": p["id"], "name": p["name"], "model": p.get("model") or "", "kind": p.get("kind") or "",
             "is_default": bool(p.get("is_default")), "failover_enabled": bool(p.get("failover_enabled"))}
            for p in store.list_providers()]


def _connector_use(store: Store) -> dict[int, dict[str, Any]]:
    return {int(key): {"calls": u["calls_by_ai"] + u["calls_by_people"], "cases": u["cases"], "last_used_at": u["last_used"]["at"]}
            for (source, key), u in store.tool_use().items() if source == "connector" and key.isdigit()}


MAX_REQUEST_BYTES = 10 * 1024 * 1024


def _json_body(body: bytes) -> dict[str, Any]:
    if not body:
        return {}
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise HTTPException(400, "The request is not a valid JSON object.")
    return data


RECORDS_ADMIN = "Only an account with the role admin can read AI recordings, because they hold raw log data."


class SecretInText(Exception):
    """A person typed a password or key into a text field. Nothing is saved until they choose."""

    def __init__(self, found: list[dict[str, Any]]) -> None:
        self.found = found


def _err(message: str, status: int = 400, code: str = "") -> JSONResponse:
    return JSONResponse({"error": message, **({"code": code} if code else {})}, status_code=status)


def _ca_input(body: dict[str, Any]) -> tuple[str | None, str | None]:
    raw = body.get("ca_cert")
    if raw in (None, ""):
        return None, None
    if body.get("clear_ca_cert"):
        return None, "Choose either a new CA certificate or remove the stored one, not both."
    try:
        return normalise_ca_cert(raw), None
    except CACertError as exc:
        return None, str(exc)


def _provider_model(kind: str, body: dict[str, Any], existing: dict[str, Any] | None = None) -> tuple[str | None, str | None]:
    """Resolve one model ID without silently cutting or normalising it."""
    raw = body.get("model")
    if raw is None or raw == "":
        if existing is not None:
            return str(existing.get("model") or ""), None
        default = str(PROVIDER_KINDS.get(kind, {}).get("default_model") or "")
        if kind == "opencode" or not default:
            return None, "Model is required."
        raw = default
    if not isinstance(raw, str):
        return None, "The model ID must be a string."
    problem = model_problem(kind, raw)
    if problem:
        return None, problem
    return raw, None


def _refused(exc: ServiceError) -> JSONResponse:
    return JSONResponse({**exc.extra, "error": str(exc), **({"code": exc.code} if exc.code else {})}, status_code=exc.status_code)


def _clean_config(raw: Any, kind: str) -> dict[str, Any]:
    """Only keep string-ish config values; ignore secrets."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if v is None or str(k).startswith("_"):
            continue
        out[str(k)[:64]] = v if isinstance(v, (bool, int, float)) else str(v)[:1000]
    return out


def _parse_optional_headers(raw: Any) -> tuple[dict[str, str] | None, str | None]:
    """Return parsed headers; None means not supplied (keep existing on edit)."""
    if raw is None:
        return None, None
    if raw == {} or (isinstance(raw, str) and not raw.strip()):
        return {}, None
    try:
        return parse_headers(raw), None
    except ValueError as exc:
        return None, str(exc)


def _clean_str_map(raw: Any, max_items: int = 40) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in list(raw.items())[:max_items]:
        if k is None or v is None:
            continue
        out[str(k)[:128]] = str(v)[:4000]
    return out


def _clean_args(raw: Any) -> list[str]:
    if isinstance(raw, str):
        # Accept one argument per line or a JSON array.
        s = raw.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed][:40]
            except json.JSONDecodeError:
                pass
        return [x for x in [ln.strip() for ln in s.splitlines()] if x][:40]
    if isinstance(raw, list):
        return [str(x) for x in raw][:40]
    return []


def _case_for_template(store: Store, case_id: str) -> dict[str, Any] | None:
    c = store.get_case(case_id)
    return enrich_case(c) if c else None


def over_tls(request: Request) -> bool:
    """Also true behind a proxy that says so. A false claim only makes the cookie stricter."""
    return "https" in (request.url.scheme, (request.headers.get("x-forwarded-proto") or "").strip().lower())


def setup_needed(store: Store) -> bool:
    """Nobody can sign in yet. Then Volk answers nothing but the setup page, so it may listen on any address."""
    return not settings.password and not accounts_in_use(store)


def case_retention_days(store: Store) -> int:
    try:
        days = int(store.get_setting("case_retention_days", 0) or 0)
    except (TypeError, ValueError):
        return 0
    return days if 0 <= days <= 3650 else 0


def workspace_readiness(store: Store) -> dict[str, Any]:
    """Workspace readiness for orchestrators: distinct from liveness (/healthz).

    Checks that the SQLite file accepts a write lock, has the core tables and passes a quick
    integrity check. A model or data source being unreachable does not change this answer.
    """
    checks = {"database_writable": False, "schema_ready": False, "integrity_ok": False}
    try:
        with store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
            checks["database_writable"] = True
            tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
            checks["schema_ready"] = {"cases", "evidence", "audit_log", "runs", "settings"} <= tables
            row = conn.execute("PRAGMA quick_check(1)").fetchone()
            checks["integrity_ok"] = bool(row and row[0] == "ok")
        ready = all(checks.values())
        return {"ok": ready, "ready": ready, "app": settings.app_name, "version": settings.version,
                "execution_mode": settings.execution_mode, "checks": checks, "time": utcnow()}
    except Exception as exc:  # noqa: BLE001 - readiness reports the failure instead of crashing
        return {"ok": False, "ready": False, "app": settings.app_name, "version": settings.version,
                "execution_mode": settings.execution_mode, "checks": checks, "error": str(exc)[:200], "time": utcnow()}


def create_app(store: Store | None = None) -> FastAPI:
    store = store or Store()
    # Runs still marked running belong to a previous process. Runs with durable checkpoints are recovered below;
    # older or non-resumable rows are marked interrupted before serving.
    resumable = store.resumable_running_runs()
    store.mark_interrupted_runs(exclude=set(resumable))
    ensure_defaults(store)
    pack, pack_problems = default_skills.install(store)
    wf = Workflow(store)
    run_manager = RunManager(store, wf)

    app = FastAPI(title="Volk", version=settings.version, docs_url=None, redoc_url=None)
    app.state.store = store
    app.state.workflow = wf
    app.state.run_manager = run_manager
    setup_code = app.state.setup_code = SetupCode()
    if setup_needed(store):
        print(f"\nVolk is not set up yet. Open it in the browser and create your account.\nSetup code, only needed from another computer or behind a proxy: {setup_code.text}\n", file=sys.stderr, flush=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    # Jinja globals/filters available in every template.
    templates.env.globals.update({
        "APP_NAME": settings.app_name,
        "APP_VERSION": settings.version,
        "PHASES": {"hunt": HUNT_PHASES, "incident": INCIDENT_PHASES},
        "INCIDENT_DISPOSITIONS": INCIDENT_DISPOSITIONS,
        "SEVERITIES": SEVERITIES,
        "OUTCOMES": OUTCOMES,
        "HUNT_TYPES": HUNT_TYPES,
        "TRIGGER_SOURCES": TRIGGER_SOURCES,
        "PRIORITY_FACTORS": PRIORITY_FACTORS,
        "DETECTION_OUTPUT_TYPES": DETECTION_OUTPUT_TYPES,
        "DETECTION_STATUSES": DETECTION_STATUSES,
        "FINDING_STATUSES": FINDING_STATUSES,
        "CONFIDENCE_LEVELS": CONFIDENCE_LEVELS,
        "AUDIENCES": AUDIENCES,
        "CONNECTOR_KINDS": CONNECTOR_KINDS,
        "PROVIDER_KINDS": PROVIDER_KINDS,
        "TI_KINDS": TI_KINDS,
        "QUERY_LANGUAGES": QUERY_LANGUAGES,
        "RULES_OF_ENGAGEMENT": RULES_OF_ENGAGEMENT,
        "ESCALATION_MATRIX": ESCALATION_MATRIX,
        "HMM_LEVELS": HMM_LEVELS,
        "phase_info": phase_info,
        "phases_for": phases_for,
        "priority_band": priority_band,
        "next_phase": next_phase,
    })
    templates.env.filters["defang"] = lambda v: defang(str(v or ""))
    templates.env.filters["mask"] = lambda v: secret_box.mask(str(v or ""))

    def base_ctx(request: Request, **extra: Any) -> dict[str, Any]:
        ws = store.get_setting("workspace_name", "Local workspace")
        with store.connect() as conn:
            n_hunts = conn.execute("SELECT COUNT(*) AS n FROM cases WHERE kind='hunt' AND status='open'").fetchone()["n"]
            n_inc = conn.execute("SELECT COUNT(*) AS n FROM cases WHERE kind='incident' AND status='open'").fetchone()["n"]
            n_det = conn.execute("SELECT COUNT(*) AS n FROM detections WHERE status IN ('draft','in_review')").fetchone()["n"]
            n_find = conn.execute("SELECT COUNT(*) AS n FROM findings f JOIN cases c ON c.id = f.case_id AND c.status = 'open' WHERE COALESCE(f.human_disposition,'') = '' AND " + NOT_HANDED_OVER).fetchone()["n"]
        n_attention = attention_counts(store)["total"]
        ctx = {
            "request": request,
            "app_name": settings.app_name,
            "version": settings.version,
            "workspace_name": ws,
            "ai_paused": ai_paused(store), "can_confirm_ai": bool(getattr(request.state, "admin", False)),
            "read_only": settings.execution_mode == "read_only",
            "execution_mode": settings.execution_mode,
            "csrf_token": request.state.csrf_token,
            "auth_required": auth_manager.required or accounts_in_use(store), "accounts": accounts_in_use(store), "signed_in_as": current_actor.get(), "may": getattr(request.state, "may", dict.fromkeys(AREAS, True)), "may_configure": getattr(request.state, "admin", True),
            "current_path": request.url.path,
            "nav_counts": {"hunts": n_hunts, "incidents": n_inc, "detections": n_det, "findings": n_find, "attention": n_attention},
            "max_concurrent_runs": store.get_setting("max_concurrent_runs", settings.max_concurrent_runs),
        }
        ctx.update(extra)
        return ctx

    def page(request: Request, name: str, **extra: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, base_ctx(request, **extra))

    @app.middleware("http")
    async def guard_middleware(request: Request, call_next):
        response = await _guarded(request, call_next)
        if not request.url.path.startswith("/static/"):
            # After signing out, the Back button must not show the last case again.
            response.headers["Cache-Control"] = "no-store"
        return response

    async def _guarded(request: Request, call_next):
        path = request.url.path
        # B1: reject unknown Host before any auth/CSRF/handler work, and check Origin on state changes.
        allowed_hosts = allowed_hostnames(settings.bind_host)
        if not host_allowed(request.headers.get("host"), allowed_hosts):
            return JSONResponse({"error": "Host not allowed."}, status_code=421)
        if request.method not in SAFE_METHODS:
            size = request.headers.get("content-length")
            if size is None and "transfer-encoding" in request.headers:
                return JSONResponse({"error": "The request does not state its size."}, status_code=411)
            if size and (not size.isdigit() or int(size) > MAX_REQUEST_BYTES):
                return JSONResponse({"error": "The request is larger than 10 MB."}, status_code=413)
            origin = request.headers.get("origin")
            if origin is not None:
                if not origin_allowed(origin, allowed_hosts):
                    return JSONResponse({"error": "Origin not allowed."}, status_code=403)
            else:
                fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
                if fetch_site and fetch_site not in ("same-origin", "none"):
                    return JSONResponse({"error": "Cross-site request not allowed."}, status_code=403)
        csrf = request.cookies.get(COOKIE_CSRF) or new_csrf_token()
        request.state.csrf_token = csrf

        # Auth: accounts, or the optional single-user password ----------------------------------
        accounts = accounts_in_use(store)
        user = auth_manager.session_user(request.cookies.get(COOKIE_SESSION), lambda name: get_user(store, name)) if accounts else None
        if user and one_time_expired(user):
            user = None  # the session ends with the one-time password it was opened with
        current_actor.set(user["name"] if user else ANONYMOUS)
        if accounts and path == "/setup":
            return RedirectResponse("/", status_code=303)
        if not accounts and setup_needed(store) and path not in WITHOUT_PASSWORD and not path.startswith("/static/"):
            return _err("Volk is not set up yet. Open it in the browser and create your account.", 401, "setup") if path.startswith("/api/") else RedirectResponse("/setup", status_code=303)
        if (accounts or auth_manager.required) and path not in PUBLIC_PATHS and not path.startswith("/static/"):
            if not (user if accounts else auth_manager.verify_session(request.cookies.get(COOKIE_SESSION))):
                if path.startswith("/api/"):
                    return _err("Authentication required.", 401, "sign_in")
                nxt = quote(str(request.url.path) + (("?" + request.url.query) if request.url.query else ""), safe="/?=&")
                return RedirectResponse(f"/login?next={nxt}", status_code=303)

        if user and user["must_change"] and path not in BEFORE_NEW_PASSWORD and not path.startswith("/static/"):
            return _err("Choose your own password first.", 403, "must_change") if path.startswith("/api/") else RedirectResponse("/password", status_code=303)

        request.state.admin = not accounts or bool(user and user["role"] == "admin")
        areas = open_areas(store)
        request.state.may = {a: request.state.admin or a in areas for a in AREAS}

        # CSRF for API writes -------------------------------------------------------------------
        if request.method not in SAFE_METHODS and path.startswith("/api/"):
            header = request.headers.get(CSRF_HEADER, "")
            if not header or not hmac.compare_digest(header, csrf):
                return _err("CSRF token missing or invalid. Reload the page and try again.", 403, "csrf")

            if accounts and path != "/api/session" and not may_change(user["role"] if user else "", request.method, request.scope["path"], areas):
                return JSONResponse({"error": "Only an account with the role admin can change this."}, status_code=403)

        response = await call_next(request)
        if request.cookies.get(COOKIE_CSRF) != csrf:
            response.set_cookie(COOKIE_CSRF, csrf, httponly=False, samesite="lax", secure=False, max_age=60 * 60 * 24 * 7)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    # =====================================================================================
    # Auth + health
    # =====================================================================================
    @app.post("/api/voice/transcribe")
    async def api_voice_transcribe(request: Request):
        if not (request.headers.get("content-type") or "").lower().startswith("multipart/form-data"):
            return _err("Send the recording as multipart/form-data in the 'audio' field.", 415)
        try:
            form = await request.form()
        except Exception:  # noqa: BLE001
            return _err("Could not read the audio upload.", 400)
        audio = form.get("audio")
        if audio is None or not hasattr(audio, "read"):
            return _err("Attach a recording in the 'audio' field.", 400)
        try:
            data = await audio.read(voice.MAX_AUDIO_BYTES + 1)
        finally:
            close = getattr(audio, "close", None)
            if close:
                try:
                    await close()
                except Exception:  # noqa: BLE001
                    pass
        if len(data) > voice.MAX_AUDIO_BYTES:
            return _err("The recording is too large.", 413)
        try:
            text = await run_in_threadpool(voice.transcribe_wav, data)
        except voice.VoiceError as exc:
            return _err(str(exc), exc.status)
        except Exception as exc:  # noqa: BLE001
            return _err(f"Voice transcription failed: {str(exc)[:200]}", 500)
        store.audit(current_actor.get(), "voice.transcribed", "voice", "", {"chars": len(text), "engine": "local"})
        return {"ok": True, "text": text}

    @app.get("/api/voice/status")
    def api_voice_status():
        return voice.status()

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "app": settings.app_name, "version": settings.version, "execution_mode": settings.execution_mode, "time": utcnow()}

    @app.get("/readyz")
    def readyz():
        out = workspace_readiness(store)
        return JSONResponse(out, status_code=200 if out["ready"] else 503)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/"):
        if not auth_manager.required and not accounts_in_use(store):
            return RedirectResponse("/", status_code=303)
        return templates.TemplateResponse(request, "login.html", base_ctx(request, next=local_path(next), error=None))

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(request: Request, password: str = Form(""), next: str = Form("/"), username: str = Form("")):
        if accounts_in_use(store):
            try:
                user, error = sign_in(store, username, password, request.client.host if request.client else ""), "Wrong name or password."
            except UserError as exc:
                user, error = None, str(exc)
            if not user:
                return templates.TemplateResponse(request, "login.html", base_ctx(request, next=local_path(next), error=error, name=username.strip()[:64]), status_code=401)
            resp = RedirectResponse(local_path(next), status_code=303)
            resp.set_cookie(COOKIE_SESSION, auth_manager.make_session(user), secure=over_tls(request), httponly=True, samesite="lax", max_age=60 * 60 * 24 * 7)
            return resp
        if auth_manager.required:
            address = request.client.host if request.client else ""
            try:
                count_attempt(store, "(shared password)", address)
            except UserError as exc:
                return templates.TemplateResponse(request, "login.html", base_ctx(request, next=local_path(next), error=str(exc)), status_code=401)
        if not auth_manager.required or auth_manager.verify_password(password):
            if auth_manager.required:
                forget_attempts(store, "(shared password)", address)
            resp = RedirectResponse(local_path(next), status_code=303)
            if auth_manager.required:
                resp.set_cookie(COOKIE_SESSION, auth_manager.make_session(), secure=over_tls(request), httponly=True, samesite="lax", max_age=60 * 60 * 24 * 7)
            return resp
        return templates.TemplateResponse(request, "login.html", base_ctx(request, next=local_path(next), error="Incorrect password."), status_code=401)

    def _signed_in(request: Request, resp: Any, user: dict[str, Any] | None) -> Any:
        resp.set_cookie(COOKIE_SESSION, auth_manager.make_session(user), secure=over_tls(request), httponly=True, samesite="lax", max_age=60 * 60 * 24 * 7)
        return resp

    def _address(request: Request) -> str:
        return request.client.host if request.client else ""

    @app.get("/setup", response_class=HTMLResponse)
    def setup_page(request: Request):
        return _setup(request)

    def _setup(request: Request, error: str = "", name: str = "", status: int = 200) -> Any:
        """Only while no account exists. An installation with a shared password gets here after signing in with it."""
        if accounts_in_use(store):
            return RedirectResponse("/login", status_code=303)
        ctx = {"version": settings.version, "code_needed": not auth_manager.required and not is_local(request), "shared_password": auth_manager.required, "error": error, "name": name}
        return templates.TemplateResponse(request, "setup.html", ctx, status_code=status)

    @app.post("/setup", response_class=HTMLResponse)
    def setup_submit(request: Request, name: str = Form(""), password: str = Form(""), password_again: str = Form(""), code: str = Form("")):
        if not accounts_in_use(store) and not auth_manager.required and not is_local(request):
            if seconds := setup_code.wait(_address(request)):
                return _setup(request, f"Too many wrong codes. Try again in {seconds} seconds.", name, 429)
            if not setup_code.matches(_address(request), code):
                return _setup(request, "The setup code is wrong. It is in the terminal where Volk was started.", name, 403)
        if password != password_again:
            return _setup(request, "The two passwords are not the same.", name, 400)
        try:
            user = add_user(store, name, password, "admin", only_first=True)
        except UserError as exc:
            return _setup(request, str(exc), name, 400)
        return _signed_in(request, RedirectResponse("/", status_code=303), user)

    @app.post("/api/session")
    async def api_sign_in(request: Request):
        """Sign in again without leaving the page, so text that somebody has typed is kept."""
        body = _json_body(await request.body())
        if not accounts_in_use(store):
            return _err("Sign in on the sign-in page.", 400)
        try:
            user = await run_in_threadpool(sign_in, store, str(body.get("name") or ""), str(body.get("password") or ""), _address(request))
        except OneTimeExpired as exc:
            return _err(str(exc), 401, "expired")
        except UserError as exc:
            return _err(str(exc), 429, "too_many_attempts")
        if not user:
            return _err("Wrong name or password.", 401, "wrong")
        token = new_csrf_token()
        resp = JSONResponse({"ok": True, "name": user["name"], "csrf_token": token, **({"code": "must_change"} if user["must_change"] else {})})
        resp.set_cookie(COOKIE_CSRF, token, httponly=False, samesite="lax", secure=False, max_age=60 * 60 * 24 * 7)
        return _signed_in(request, resp, user)

    @app.post("/logout")
    def logout(request: Request):
        """A POST, so no foreign page can sign somebody out with a link. The Origin is checked for every POST."""
        if accounts_in_use(store) and (user := auth_manager.session_user(request.cookies.get(COOKIE_SESSION), lambda name: get_user(store, name))):
            sign_out(store, user["name"])
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE_SESSION)
        return resp

    @app.get("/password", response_class=HTMLResponse)
    def password_page(request: Request):
        if not (user := get_user(store, current_actor.get())):
            return RedirectResponse("/", status_code=303)
        return templates.TemplateResponse(request, "password.html", {"version": settings.version, "name": user["name"], "must_change": bool(user["must_change"]), "csrf_token": request.state.csrf_token})

    @app.post("/api/account/password")
    async def api_own_password(request: Request):
        body = _json_body(await request.body())
        name, new = current_actor.get(), str(body.get("new") or "")
        if not (user := get_user(store, name)):
            return _err("There are no accounts.", 400)
        try:
            if not user["must_change"]:
                await run_in_threadpool(count_attempt, store, name, _address(request))
                if not await run_in_threadpool(password_is_right, user, str(body.get("current") or "")):
                    return _err("The present password is wrong.", 400, "wrong")
                forget_attempts(store, name, _address(request))
            if await run_in_threadpool(password_is_right, user, new):
                return _err("Choose a password that is different from the present one.", 400)
            user = await run_in_threadpool(functools.partial(change_user, store, name, password=new, by=name))
        except UserError as exc:
            return _err(str(exc), 400)
        return _signed_in(request, JSONResponse({"ok": True}), user)

    @app.post("/api/account/sign-out-everywhere")
    def api_sign_out_everywhere(request: Request):
        sign_out(store, current_actor.get())
        store.audit(current_actor.get(), "user.signed_out_everywhere", "user", current_actor.get(), {})
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE_SESSION)
        return resp

    def _people_closed(request: Request) -> JSONResponse | None:
        if not accounts_in_use(store):
            return _err("Create your own account first.", 400, "setup")
        return None if request.state.admin else _err("Only an account with the role admin can see this.", 403)

    @app.get("/api/people")
    def api_people(request: Request):
        return _people_closed(request) or {"people": [{**u, "active": bool(u["active"]), "must_change": bool(u["must_change"]), "is_me": u["name"] == current_actor.get()} for u in list_users(store)]}

    async def _person(request: Request, change: Any) -> Any:
        """``change`` gets the request and returns the account and, if one was made, its one-time password. That password is shown once and stored nowhere."""
        if closed := _people_closed(request):
            return closed
        try:
            user, password = await run_in_threadpool(change, _json_body(await request.body()))
        except UserError as exc:
            return _err(str(exc), 400)
        return {"ok": True, "name": user["name"], **({"one_time_password": password, "expires_at": user["one_time_until"]} if password else {})}

    @app.post("/api/people")
    async def api_add_person(request: Request):
        me, password = current_actor.get(), one_time_password()
        return await _person(request, lambda b: (add_user(store, str(b.get("name") or ""), password, str(b.get("role") or "analyst"), by=me, one_time=True), password))

    @app.patch("/api/people/{name}")
    async def api_change_person(request: Request, name: str):
        me = current_actor.get()

        def change(b: dict[str, Any]) -> Any:
            if b.get("active") not in (None, True, False) or not {"role", "active"} & set(b) or ("role" in b and not isinstance(b["role"], str)):
                raise UserError("Send 'role', or 'active' as true or false.")
            return change_user(store, name, role=b.get("role"), active=b.get("active"), by=me), None
        return await _person(request, change)

    @app.post("/api/people/{name}/one-time-password")
    async def api_one_time_password(request: Request, name: str):
        me, password = current_actor.get(), one_time_password()
        return await _person(request, lambda b: (change_user(store, name, password=password, by=me, one_time=True), password))

    # =====================================================================================
    # Dashboard / methodology
    # =====================================================================================
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        metrics = dashboard_metrics(store)
        providers = store.list_providers()
        connectors = [c for c in store.list_connectors() if c.get("enabled")]  # one that is switched off sees nothing
        ti_providers = store.list_ti_providers()
        mcp_servers = store.list_mcp_servers()
        onboarding = {
            "real_provider": any(p.get("health") == "healthy" for p in providers),
            "real_connector": any(c.get("status") == "connected" for c in connectors),
            "real_ti": any(p.get("enabled") and p.get("status") == "connected" for p in ti_providers),
            "mcp": any(m.get("enabled") for m in mcp_servers),
            "tested": sum(c.get("status") == "connected" for c in connectors),
            "failed": sum(c.get("status") == "error" for c in connectors),
        }
        audit = store.list_audit(limit=7, skip_records=True)
        attention = attention_summary(store)
        return page(request, "dashboard.html", metrics=metrics, onboarding=onboarding, audit=audit, attention=attention,
                    counts={"hunts": len(metrics["recent_hunts"]), "providers": len(providers), "connectors": len(connectors),
                            "all_connectors": len(store.list_connectors()), "connectors_untested": sum(c.get("status") == "unverified" for c in connectors),
                            "ti": len(ti_providers), "mcp": len(mcp_servers)})

    @app.get("/methodology", response_class=HTMLResponse)
    def methodology_page(request: Request):
        return page(request, "methodology.html")

    # =====================================================================================
    # Cases - pages
    # =====================================================================================
    @app.get("/hunts", response_class=HTMLResponse)
    def hunts_page(request: Request, status: str = "", phase: str = "", owner: str = "", q: str = "", sort: str = "default",
                   page_no: int = Query(1, alias="page"), page_size: int = 50):
        res = list_cases_filtered(store, kind="hunt", status=status, phase=phase, owner=owner, q=q, sort=sort,
                                  page=page_no, page_size=page_size)
        return page(request, "cases_list.html", kind="hunt", cases=res["cases"], filters=res["filters"],
                    total=res["total"], pages=res["pages"], page=res["page"], page_size=res["page_size"])

    @app.get("/incidents", response_class=HTMLResponse)
    def incidents_page(request: Request, status: str = "", phase: str = "", owner: str = "", q: str = "", sort: str = "default",
                       page_no: int = Query(1, alias="page"), page_size: int = 50):
        res = list_cases_filtered(store, kind="incident", status=status, phase=phase, owner=owner, q=q, sort=sort,
                                  page=page_no, page_size=page_size)
        return page(request, "cases_list.html", kind="incident", cases=res["cases"], filters=res["filters"],
                    total=res["total"], pages=res["pages"], page=res["page"], page_size=res["page_size"])

    # =====================================================================================
    # Report check - pages
    # =====================================================================================
    def _can_save_skill(request: Request) -> bool:
        return bool(getattr(request.state, "admin", False) or getattr(request.state, "may", {}).get("skills", False))

    @app.get("/reports", response_class=HTMLResponse)
    def reports_page(request: Request):
        return page(request, "reports.html", reports=store.list_reports(100))

    @app.get("/reports/new", response_class=HTMLResponse)
    def report_new_page(request: Request):
        connectors = [c for c in store.list_connectors() if c.get("enabled")]
        return page(request, "report_new.html", connectors=connectors, model=report_check.model_status(store))

    @app.get("/reports/{report_id}", response_class=HTMLResponse)
    def report_detail_page(request: Request, report_id: str):
        report = store.get_report(report_id)
        if not report:
            return templates.TemplateResponse(request, "not_found.html", base_ctx(request, message="Report not found."), status_code=404)
        state = report_check.public_report(store, report, can_save_skill=_can_save_skill(request))
        return page(request, "report_detail.html", report=state)

    @app.get("/findings", response_class=HTMLResponse)
    def findings_page(request: Request):
        return page(request, "findings.html")

    @app.get("/entities", response_class=HTMLResponse)
    def entities_page(request: Request):
        return page(request, "entities.html")

    def _simple_page(template: str):
        def view(request: Request):
            return page(request, template)
        return view

    for path, template in (("/agents", "agents.html"), ("/tools", "tools.html"), ("/skills", "skills.html"), ("/llm-records", "recordings.html"), ("/notifications", "notifications.html")):
        app.add_api_route(path, _simple_page(template), response_class=HTMLResponse, include_in_schema=False)

    @app.get("/api/agents")
    def api_agents():
        return {**ai_tools.agents(store), "generated_at": utcnow()}

    @app.get("/api/agents/activity")
    def api_agents_activity():
        """Live model-call counts per role. No case details, prompts, questions or evidence."""
        return {**agent_activity.snapshot(), "generated_at": utcnow()}

    @app.get("/api/tools")
    def api_tools():
        return {**ai_tools.tools(store), "generated_at": utcnow()}

    @app.get("/api/skills")
    def api_skills():
        return {"skills": [default_skills.describe(s, pack) for s in sorted(store.list_skills(), key=lambda s: s["name"].lower())], "areas": default_skills.AREAS, "problems": pack_problems, "used_by": "planner", "limits": {"guidance": skills.GUIDANCE, "per_run": skills.PER_RUN}, "generated_at": utcnow()}

    @app.get("/api/skills/{skill_id}")
    def api_skill(skill_id: str):
        skill = store.get_skill(skill_id)
        if not skill:
            return _err("Skill not found.", 404)
        versions, runs = store.skill_history(skill_id)
        return {"skill": default_skills.describe(skill, pack), "offer": None if skill["deleted"] else default_skills.offered(skill, pack), "versions": versions, "runs": runs}

    @app.post("/api/skills/{skill_id}/new-version")
    async def api_decide_skill_version(request: Request, skill_id: str):
        """Take the new text of a default skill, or keep the present one. The answer names the offered text, so nobody accepts one they did not see."""
        body, skill = _json_body(await request.body()), store.get_skill(skill_id)
        offer = default_skills.offered(skill, pack) if skill and not skill["deleted"] else None
        if not offer:
            return _err("There is no new version of this skill.", 404)
        if body.get("hash") != offer["hash"]:
            return _err("The offered version has changed. Reload the page and compare again.", 409)
        if body.get("decision") not in ("accept", "keep"):
            return _err("Choose accept or keep.")
        accept = body["decision"] == "accept"
        if accept:
            store.save_skill(skill_id, {k: offer[k] for k in skills.CONTENT}, offer["hash"], current_actor.get(), skill["enabled"])
        store.decided_default_version(skill_id, offer["hash"])
        now = store.get_skill(skill_id)
        store.audit(current_actor.get(), "skill.new_version_accepted" if accept else "skill.new_version_declined", "skill", skill_id, {"name": now["name"], "version": now["version"], "hash": now["hash"], "offered": offer["hash"]})
        return {"skill": default_skills.describe(now, pack)}

    async def _typed(request: Request, object_type: str = "case", object_id: str = "") -> dict[str, Any]:
        """The request of a person, for routes that store text or send it to the AI."""
        return _checked(_json_body(await request.body()), object_type, object_id)

    def _checked(body: dict[str, Any], object_type: str, object_id: str) -> dict[str, Any]:
        choice = body.pop("secrets", None)
        found = []
        for field, value in body.items():
            hide({field: value}, seen := Hidden())
            if seen.values:
                found.append({"field": field, "kinds": sorted(seen.kinds)})
        if not found:
            return body
        if choice == "remove":
            return hide(body)
        if choice != "keep":
            raise SecretInText(found)
        store.audit(current_actor.get(), "secret.kept_in_text", object_type, object_id, {"fields": found})
        return body

    @app.exception_handler(SecretInText)
    async def secret_in_text(request: Request, exc: SecretInText):
        what = "; ".join(f"{x['field'].replace('_', ' ')} ({', '.join(x['kinds'])})" for x in exc.found)
        team = all(k == "team secret" for x in exc.found for k in x["kinds"])
        return JSONResponse({"error": f"This text {'contains something your team hides from the AI' if team else 'seems to contain a password or key'}: {what}. Nothing was saved. Remove it, or confirm that you want to keep it.",
                             "code": "secret_in_text", "found": exc.found, "choices": ["remove", "keep"]}, status_code=409)

    @app.post("/api/skills", status_code=201)
    async def api_add_skill(request: Request):
        body = await _typed(request, "skill")
        try:
            content, warnings = skills.clean(body)
        except skills.SkillError as exc:
            return _err(str(exc))
        skill = store.save_skill(None, content, skills.digest(content), current_actor.get(), body.get("enabled") is not False)
        store.audit(current_actor.get(), "skill.added", "skill", skill["id"], {"name": skill["name"], "version": skill["version"], "hash": skill["hash"], "enabled": skill["enabled"], "warnings": warnings})
        return {"skill": skill, "warnings": warnings}

    @app.post("/api/skills/enabled")
    async def api_switch_skills(request: Request):
        """Switch a folder of skills on or off. The page sends the ones it showed, so nothing is switched on unseen."""
        body = _json_body(await request.body())
        ids, enabled = body.get("ids"), body.get("enabled")
        if not isinstance(ids, list) or not 1 <= len(ids) <= 500 or not all(isinstance(i, str) for i in ids) or not isinstance(enabled, bool):
            return _err("Send 'ids', a list of 1 to 500 skills, and 'enabled' as true or false.")
        if (changed := store.switch_skills(ids, enabled)) is None:
            return _err("One of these skills no longer exists, so nothing was changed. Reload the page.", 404)
        for s in changed:
            store.audit(current_actor.get(), "skill.changed", "skill", s["id"], {"name": s["name"], "version": s["version"], "hash": s["hash"], "enabled": s["enabled"], "warnings": []})
        return {"changed": len(changed)}

    @app.patch("/api/skills/{skill_id}")
    async def api_update_skill(request: Request, skill_id: str):
        body, old = await _typed(request, "skill", skill_id), store.get_skill(skill_id)
        if not old or old["deleted"]:
            return _err("Skill not found.", 404)
        try:
            content, warnings = skills.clean(body, old)
        except skills.SkillError as exc:
            return _err(str(exc))
        skill = store.save_skill(skill_id, content, skills.digest(content), current_actor.get(), old["enabled"] if body.get("enabled") is None else bool(body["enabled"]))
        store.audit(current_actor.get(), "skill.changed", "skill", skill_id, {"name": skill["name"], "version": skill["version"], "hash": skill["hash"], "enabled": skill["enabled"], "warnings": warnings})
        return {"skill": skill, "warnings": warnings}

    @app.delete("/api/skills/{skill_id}")
    def api_delete_skill(skill_id: str):
        old = store.get_skill(skill_id)
        if not old or old["deleted"]:
            return _err("Skill not found.", 404)
        store.delete_skill(skill_id)
        store.audit(current_actor.get(), "skill.deleted", "skill", skill_id, {"name": old["name"], "version": old["version"], "hash": old["hash"]})
        return {"ok": True}

    @app.get("/usage", response_class=HTMLResponse)
    def usage_page(request: Request):
        return page(request, "usage.html")

    def _new_form(request: Request, kind: str):
        conns = [c for c in store.list_connectors() if c["enabled"]]
        return page(request, "case_new.html", kind=kind, connectors=conns, default_factors={"asset_impact": 2, "threat_relevance": 2, "data_availability": 2, "detection_gap": 2})

    @app.get("/hunts/new", response_class=HTMLResponse)
    def hunt_new(request: Request):
        return _new_form(request, "hunt")

    @app.get("/incidents/new", response_class=HTMLResponse)
    def incident_new(request: Request):
        return _new_form(request, "incident")

    @app.get("/tell", response_class=HTMLResponse)
    def tell_page(request: Request):
        return page(
            request, "tell.html",
            providers=_chat_models(store),
        )

    def _case_detail(request: Request, case_id: str, kind: str, audience: str | None = None):
        raw_case = store.get_case(case_id)
        if not raw_case or raw_case["kind"] != kind:
            return templates.TemplateResponse(request, "not_found.html", base_ctx(request, message="Case not found."), status_code=404)
        case = enrich_case(raw_case)
        evidence = store.list_evidence(case_id, include_rows=False)
        runs = [_run_view(r) for r in store.list_runs(case_id=case_id, limit=20)]
        active_run_id = run_manager.active_for_case(case_id) or next((r["id"] for r in runs if r.get("status") == "running"), None)
        last_run_outcome = (case.get("data") or {}).get("last_run_outcome") or (runs[0].get("run_outcome") if runs else "") or ""
        detections = store.list_detections(case_id=case_id)
        audit = store.list_audit(limit=60, object_id=case_id, skip_records=True)
        if audience not in AUDIENCES:
            audience = "analyst"
        payload = {**build_report_payload(case, evidence, detections, audience), "audit_head": store.audit_head()}
        gates = gate_checks(case, len(evidence))
        can_adv, gate_msg, nxt = can_advance(case, len(evidence))
        phases = phases_for(kind)
        pids = phase_ids(kind)
        current_index = pids.index(case["phase"]) if case["phase"] in pids else 0
        data = case.get("data") or {}
        return page(
            request, "case_detail.html", case=case, kind=kind, skill_hints=default_skills.hints(store, raw_case, pack), phases=phases, phase_ids=pids, current_index=current_index,
            evidence=evidence, runs=runs, detections=detections, audit=audit, report=payload, all_clear=assessment(case, evidence, "analyst"), plain_title=plain_title(case["title"]), manual_plan=data.get("manual_plan"), report_md=render_markdown(payload),
            audience=audience, gates=gates, can_advance=can_adv, gate_message=gate_msg, next_phase_id=nxt,
            connectors=[c for c in store.list_connectors() if c["enabled"]],
            ti_providers=[t for t in store.list_ti_providers() if t["enabled"]],
            action_guard=action_guard.summary(stored_policy(store)), plan=data.get("plan") or {}, hypotheses=data.get("hypotheses") or [],
            queries=data.get("queries") or [], findings=data.get("findings") or [], timeline=data.get("timeline") or [],
            entities=data.get("entities") or [], gaps=data.get("coverage_gaps") or [], intel=data.get("intel") or [],
            mcp_results=data.get("mcp_results") or [], response_plan=data.get("response_plan") or {},
            closure=last_closure(data) if case["status"] == "closed" else None, open_points=open_points(case, evidence) if case["status"] != "closed" else None, outcome_note=data.get("outcome_note"), escalated_to=data.get("escalated_to"), question_hash=hash_value(question_of(data)),
            source_hunt_id=data.get("source_hunt_id"), data=data,
            active_run_id=active_run_id, last_run_outcome=last_run_outcome,
            providers=_chat_models(store),
            run_skills=[{"id": s["id"], "name": s["name"], "description": s.get("description") or ""} for s in sorted((s for s in store.list_skills() if s["enabled"]), key=lambda s: s["name"].lower())],
        )

    @app.get("/hunts/{case_id}", response_class=HTMLResponse)
    def hunt_detail(request: Request, case_id: str, audience: str | None = None):
        return _case_detail(request, case_id, "hunt", audience)

    @app.get("/incidents/{case_id}", response_class=HTMLResponse)
    def incident_detail(request: Request, case_id: str, audience: str | None = None):
        return _case_detail(request, case_id, "incident", audience)

    # =====================================================================================
    # Cases - API
    # =====================================================================================
    @app.post("/api/tell")
    async def api_tell(request: Request):
        body = await _typed(request)
        try:
            case = await run_in_threadpool(tell_something, store, body, current_actor.get())
            return {"ok": True, "id": case["id"], "redirect": f"/hunts/{case['id']}#panel-assessment"}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/tell/threads")
    def api_tell_threads():
        return {**tell_chat.list_threads(store, current_actor.get()), "generated_at": utcnow()}

    @app.post("/api/tell/threads")
    async def api_create_tell_thread(request: Request):
        body = await _typed(request, "tell_thread")
        try:
            return {"ok": True, **await run_in_threadpool(tell_chat.create_thread, store, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/tell/threads/{thread_id}")
    def api_get_tell_thread(thread_id: str):
        try:
            return tell_chat.get_thread(store, thread_id, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)

    @app.patch("/api/tell/threads/{thread_id}")
    async def api_update_tell_thread(request: Request, thread_id: str):
        body = await _typed(request, "tell_thread", thread_id)
        try:
            return {"ok": True, **await run_in_threadpool(tell_chat.update_thread, store, thread_id, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.delete("/api/tell/threads/{thread_id}")
    def api_delete_tell_thread(thread_id: str):
        try:
            return tell_chat.delete_thread(store, thread_id, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/tell/threads/{thread_id}/messages")
    async def api_tell_message(request: Request, thread_id: str):
        body = await _typed(request, "tell_thread", thread_id)
        try:
            return {"ok": True, **await run_in_threadpool(tell_chat.post_message, store, thread_id, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/tell/threads/{thread_id}/send")
    async def api_tell_send(request: Request, thread_id: str):
        body = await _typed(request, "tell_thread", thread_id)
        try:
            return await run_in_threadpool(tell_chat.send_report, store, thread_id, body, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases")
    async def api_create_case(request: Request):
        body = await _typed(request)
        kind = str(body.get("kind") or "hunt")
        try:
            if kind == "hunt":
                case = create_hunt(store, body, current_actor.get())
                return {"ok": True, "id": case["id"], "redirect": f"/hunts/{case['id']}"}
            if kind == "incident":
                case = create_incident(store, body, current_actor.get())
                return {"ok": True, "id": case["id"], "redirect": f"/incidents/{case['id']}"}
            return _err("kind must be 'hunt' or 'incident'.")
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/cases")
    def api_list_cases(kind: str = "", status: str = "", phase: str = "", owner: str = "", q: str = "", sort: str = "default",
                       page_no: int = Query(1, alias="page"), page_size: int = 50):
        if kind and kind not in ("hunt", "incident"):
            return _err("kind must be 'hunt' or 'incident'.")
        return list_cases_filtered(store, kind=kind or None, status=status, phase=phase, owner=owner, q=q, sort=sort,
                                   page=page_no, page_size=page_size)

    @app.get("/api/cases/{case_id}")
    def api_get_case(case_id: str):
        case = store.get_case(case_id)
        if not case:
            return _err("Case not found.", 404)
        case = enrich_case(case)
        ev = store.list_evidence(case_id, include_rows=False)
        left = open_points(case, store.list_evidence(case_id, include_rows=True)) if case["status"] != "closed" else {"points": [], "more": 0}
        return {"open_points": left, "case": case, "evidence": ev, "runs": [_run_view(r) for r in store.list_runs(case_id=case_id, limit=10)], "detections": store.list_detections(case_id=case_id), "gates": gate_checks(case, len(ev)), "skill_hints": default_skills.hints(store, case, pack)}

    @app.patch("/api/cases/{case_id}")
    async def api_update_case(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            out = update_case_fields(store, case_id, body, current_actor.get())
            return {"ok": True, **out}
        except ServiceError as exc:
            return _refused(exc)

    # =====================================================================================
    # Report check - API
    # =====================================================================================
    @app.post("/api/reports", status_code=201)
    async def api_create_report(request: Request):
        content_type = (request.headers.get("content-type") or "").lower()
        warnings: list[str] = []
        if content_type.startswith("multipart/form-data"):
            form = await request.form()
            text = str(form.get("text") or "")
            title = str(form.get("title") or "")
            time_range = str(form.get("time_range") or "7d")
            connector_id = form.get("connector_id") or None
            source_name, source_kind, source_sha256 = "Pasted text", "text", ""
            upload = form.get("file")
            has_upload = upload is not None and getattr(upload, "filename", "") not in (None, "")
            if has_upload:
                if text.strip():
                    return _err("Paste the text or choose a file, not both.")
                filename = str(getattr(upload, "filename", ""))
                try:
                    data = await upload.read(report_files.MAX_BYTES + 1)
                except Exception as exc:  # noqa: BLE001
                    return _err(f"The file could not be read: {str(exc)[:200]}", 400)
                try:
                    parsed = await run_in_threadpool(report_files.read_report_file, filename, data)
                except report_files.ReportFileError as exc:
                    return _err(str(exc), 400)
                text, source_name, source_kind, source_sha256 = parsed["text"], parsed["filename"], parsed["kind"], parsed["sha256"]
                warnings = parsed["warnings"]
            check = await run_in_threadpool(_checked, {"text": text, **({"secrets": str(form.get("secrets"))} if form.get("secrets") else {})}, "report", "")
            text = str(check.get("text") or "")
        else:
            body = await _typed(request, "report")
            text = str(body.get("text") or "")
            title = str(body.get("title") or "")
            time_range = str(body.get("time_range") or "7d")
            connector_id = body.get("connector_id")
            source_name = str(body.get("source_name") or "").strip()[:180]
            source_kind = str(body.get("source_kind") or ("text" if not source_name or source_name == "Pasted text" else "text"))
            source_sha256 = str(body.get("source_sha256") or "").strip()[:64]
        try:
            report = await run_in_threadpool(report_check.create_report, store, text=text, source_name=source_name, source_kind=source_kind,
                                             source_sha256=source_sha256, time_range=time_range, connector_id=connector_id,
                                             actor=current_actor.get(), title=title, warnings=warnings)
        except ServiceError as exc:
            return _refused(exc)
        state = report_check.public_report(store, report, can_save_skill=_can_save_skill(request))
        return JSONResponse({"ok": True, "id": report["id"], "redirect": f"/reports/{report['id']}", "report": state}, status_code=201)

    @app.get("/api/reports/{report_id}")
    def api_get_report(request: Request, report_id: str, since: int = 0):
        state = report_check.public_report(store, store.get_report(report_id), can_save_skill=_can_save_skill(request))
        if not state:
            return _err("Report not found.", 404)
        return {"report": state, "changed": state["revision"] > since}

    @app.patch("/api/reports/{report_id}")
    async def api_update_report(request: Request, report_id: str):
        body = await _typed(request, "report", report_id)
        try:
            report = await run_in_threadpool(report_check.update_report, store, report_id, body, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)
        return {"ok": True, "report": report_check.public_report(store, report, can_save_skill=_can_save_skill(request))}

    @app.post("/api/reports/{report_id}/start")
    async def api_start_report(request: Request, report_id: str):
        body = await _typed(request, "report", report_id)
        try:
            report = await run_in_threadpool(report_check.start_report, store, report_id, body, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)
        return {"ok": True, "report": report_check.public_report(store, report, can_save_skill=_can_save_skill(request))}

    @app.post("/api/reports/{report_id}/recheck")
    async def api_recheck_report(request: Request, report_id: str):
        body = await _typed(request, "report", report_id)
        try:
            report = await run_in_threadpool(report_check.recheck_report, store, report_id, body, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)
        return {"ok": True, "report": report_check.public_report(store, report, can_save_skill=_can_save_skill(request))}

    @app.post("/api/reports/{report_id}/save-skill")
    def api_save_report_skill(request: Request, report_id: str):
        try:
            saved = report_check.save_report_skill(store, report_id, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)
        state = report_check.public_report(store, store.get_report(report_id), can_save_skill=_can_save_skill(request))
        return {"ok": True, **saved, "report": state}

    @app.get("/api/search")
    def api_search(q: str = "", limit: int = 8):
        return store.search(q, limit=limit)

    @app.post("/api/cases/{case_id}/run")
    def api_run_case(request: Request, case_id: str, body: dict[str, Any] | None = Body(default=None)):
        """Synchronous legacy endpoint. Plain def so FastAPI runs it in a worker thread (never blocks the event loop)."""
        body = _checked(body or {}, "case", case_id)
        case = store.get_case(case_id)
        if not case:
            return _err("Case not found.", 404)
        if case.get("status") == "closed":
            return _err("This case is closed. Re-open it before running another AI workflow.", 400)
        if ai_paused(store):
            return _err(AI_PAUSED, 409)
        try:
            selected_skills = skills.selection(store, body.get("skill_ids"))
        except skills.SkillError as exc:
            return _err(str(exc), 400)
        try:
            reserved_rid = run_manager.reserve_sync(case_id, actor=current_actor.get())
        except RunConflict as exc:
            return JSONResponse({"error": str(exc), "run_id": exc.run_id}, status_code=409)
        except RunLimitReached as exc:
            return JSONResponse({"error": str(exc), "active_runs": exc.active}, status_code=429)
        try:
            out = wf.run_case(
                case_id, provider_id=int(body["provider_id"]) if body.get("provider_id") not in (None, "", 0, "0") else None,
                connector_id=int(body["connector_id"]) if body.get("connector_id") not in (None, "", 0, "0") else None,
                instruction=cut(str(body.get("instruction") or ""), 2000), actor=current_actor.get(), run_id=reserved_rid,
                skill_ids=[s["id"] for s in selected_skills] or None,
            )
            return {"ok": True, "run_id": out["run_id"], "run_outcome": out.get("run_outcome"), "warnings": out["warnings"], "usage": out["usage"], "evidence_count": len(out["evidence"]), "finding_count": len((out["case"].get("data") or {}).get("findings") or []), "redirect": str(request.headers.get("referer") or "")}
        except WorkflowError as exc:
            return _err(str(exc), 400)
        except Exception as exc:  # noqa: BLE001
            return _err(f"Workflow failed: {exc}", 500)
        finally:
            run_manager.release(reserved_rid)

    @app.post("/api/cases/{case_id}/runs")
    async def api_start_run(request: Request, case_id: str):
        """Start a background workflow run; poll GET /api/runs/{run_id}/events for progress."""
        body = await _typed(request, "case", case_id)
        case = store.get_case(case_id)
        if not case:
            return _err("Case not found.", 404)
        if case.get("status") == "closed":
            return _err("Closed cases cannot run the AI workflow.", 400)
        if ai_paused(store):
            return _err(AI_PAUSED, 409)
        named = body.get("provider_id")
        if not store.get_provider(int(named) if named not in (None, "", 0, "0") else None):
            return _err("This AI provider does not exist any more." if named not in (None, "", 0, "0") else no_model(store), 400)
        try:
            selected_skills = skills.selection(store, body.get("skill_ids"))
        except skills.SkillError as exc:
            return _err(str(exc), 400)
        try:
            rid = run_manager.start(
                case_id,
                provider_id=int(body["provider_id"]) if body.get("provider_id") not in (None, "", 0, "0") else None,
                connector_id=int(body["connector_id"]) if body.get("connector_id") not in (None, "", 0, "0") else None,
                instruction=cut(str(body.get("instruction") or ""), 2000), actor=current_actor.get(),
                skill_ids=[s["id"] for s in selected_skills] or None,
            )
        except RunConflict as exc:
            return JSONResponse({"error": str(exc), "run_id": exc.run_id}, status_code=409)
        except RunLimitReached as exc:
            return JSONResponse({"error": str(exc), "active_runs": exc.active}, status_code=429)
        return JSONResponse({
            "ok": True, "run_id": rid, "status": "running",
            "events_url": f"/api/runs/{rid}/events", "run_url": f"/api/runs/{rid}",
        }, status_code=202)

    @app.post("/api/cases/{case_id}/phase")
    async def api_advance_phase(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            case = advance_phase(store, case_id, body, current_actor.get())
            return {"ok": True, "phase": case["phase"]}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/outcome")
    async def api_set_outcome(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            case = set_outcome(store, case_id, body, current_actor.get())
            return {"ok": True, "outcome": case.get("outcome")}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/cases/{case_id}/escalation")
    def api_escalation_context(case_id: str):
        try:
            return {"escalation": escalation_context(store, case_id)}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/escalate")
    async def api_escalate(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            inc = await run_in_threadpool(escalate_hunt, store, case_id, body, current_actor.get())
            return {"ok": True, "incident_id": inc["id"], "redirect": f"/incidents/{inc['id']}"}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/close")
    async def api_close_case(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            case = await run_in_threadpool(close_case, store, case_id, body, current_actor.get())
            return {"ok": True, "status": case["status"]}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/reopen")
    async def api_reopen_case(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            case = await run_in_threadpool(reopen_case, store, case_id, body, current_actor.get())
            return {"ok": True, "status": case["status"], "outcome": case["outcome"] or ""}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/tests")
    async def api_record_test(request: Request, case_id: str):
        body = _json_body(await request.body())
        try:
            return {"ok": True, "test": record_test(store, case_id, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/queries")
    async def api_manual_query(request: Request, case_id: str):
        body = _json_body(await request.body())
        try:
            ev = await run_in_threadpool(manual_query, store, case_id, body, current_actor.get())
            return {"ok": True, "evidence_id": ev["id"], "row_count": ev["row_count"], "summary": ev["summary"]}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/intel")
    async def api_case_intel(request: Request, case_id: str):
        body = _json_body(await request.body())
        try:
            out = await run_in_threadpool(add_case_intel, store, case_id, body, current_actor.get())
            return {"ok": True, "evidence_id": out["evidence"]["id"], "result": out["result"]}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/evidence/{evidence_id}")
    def api_get_evidence(evidence_id: str):
        ev = store.get_evidence(evidence_id)
        if not ev:
            return _err("Evidence not found.", 404)
        return {"evidence": ev, "read_only": True, "integrity_hash": ev.get("result_hash"), "injection_review": store.get_injection_review(evidence_id)}

    @app.post("/api/evidence/{evidence_id}/injection-review")
    async def api_review_injection_warning(request: Request, evidence_id: str):
        body = _json_body(await request.body())
        try:
            return {"ok": True, **review_injection_warning(store, evidence_id, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/findings")
    async def api_record_finding(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            return JSONResponse({"ok": True, "finding": record_finding(store, case_id, body, current_actor.get())}, status_code=201)
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/plan")
    async def api_record_plan(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            return {"ok": True, "plan": record_plan(store, case_id, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.post("/api/cases/{case_id}/report")
    def api_write_report(case_id: str):
        try:
            return {"ok": True, "report": write_report(store, case_id, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/cases/{case_id}/report")
    def api_case_report(request: Request, case_id: str, audience: str = "analyst", format: str = "md"):
        case = store.get_case(case_id)
        if not case:
            return _err("Case not found.", 404)
        ev = store.list_evidence(case_id, include_rows=False)
        dets = store.list_detections(case_id=case_id)
        payload = {**build_report_payload(case, ev, dets, audience), "audit_head": store.audit_head()}
        if format == "json":
            return JSONResponse(payload)
        md = render_markdown(payload)
        filename = f"{case_id}-{audience}-report.md"
        return Response(md, media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    # =====================================================================================
    # Detections
    # =====================================================================================
    @app.get("/detections", response_class=HTMLResponse)
    def detections_page(request: Request, status: str = "", type: str = "", q: str = "", case_id: str = "", page_no: int = Query(1, alias="page")):
        found = store.page_detections(status=status, kind=type, q=q, case_id=case_id, page=page_no, rules=True)
        return page(request, "detections.html", detections=found["detections"], paging={k: found[k] for k in ("total", "page", "pages", "page_size")},
                    filters={"status": status, "type": type, "q": q, "case_id": case_id})

    @app.get("/api/detections")
    def api_detections(status: str = "", type: str = "", q: str = "", case_id: str = "", page: int = 1, page_size: int = 50):
        return {**store.page_detections(status=status, kind=type, q=q, case_id=case_id, page=page, page_size=page_size), "generated_at": utcnow()}

    @app.get("/api/detections/{detection_id}")
    def api_detection(detection_id: str):
        found = store.get_detection(detection_id)
        if not found:
            return _err("Detection not found.", 404)
        case = store.get_case(found["case_id"]) if found.get("case_id") else None
        return {"detection": {**found, "case_title": (case or {}).get("title") or "", "case_kind": (case or {}).get("kind") or ""}}

    @app.post("/api/detections/{detection_id}/status")
    async def api_detection_status(request: Request, detection_id: str):
        body = _json_body(await request.body())
        try:
            d = set_detection_status(store, detection_id, body, current_actor.get())
            return {"ok": True, "status": d["status"]}
        except ServiceError as exc:
            return _refused(exc)

    # =====================================================================================
    # Providers (AI)
    # =====================================================================================
    @app.get("/providers", response_class=HTMLResponse)
    def providers_page(request: Request):
        return page(request, "providers.html", providers=_models(store), defaults={k: v for k, v in PROVIDER_KINDS.items()})

    @app.get("/api/providers")
    def api_list_providers():
        rows = _models(store)
        return {"providers": rows, "count": len(rows), "generated_at": utcnow()}

    @app.get("/api/providers/plugins")
    def api_provider_plugins(request: Request, kind: str = "", provider_id: int | None = None):
        """Check installed subscription adapters without exposing any account details."""
        if not getattr(request.state, "may", {}).get("models", False):
            return _err("Only an account with access to AI models can check local sign-in.", 403)
        cfg: dict[str, Any] = {}
        base_url = ""
        if provider_id is not None:
            existing = store.get_provider(provider_id, include_secret=True)
            if existing and existing.get("kind") in PLUGIN_KINDS:
                cfg = {**(existing.get("config") or {}), "_ca_cert": existing.get("ca_cert") or ""}
                base_url = existing.get("base_url") or ""
                if not kind:
                    kind = existing["kind"]
        kinds = [kind] if kind in PLUGIN_KINDS else list(PLUGIN_KINDS)
        plugins = {}
        for name in kinds:
            plugins[name] = probe_plugin(name, cfg if name == kind else None, base_url if name == kind else "")
        return {"plugins": plugins, "generated_at": utcnow()}

    @app.post("/api/providers")
    async def api_add_provider(request: Request):
        body = _json_body(await request.body())
        kind = str(body.get("kind") or "")
        if kind not in PROVIDER_KINDS:
            return _err("Unknown provider kind.")
        name = str(body.get("name") or "").strip()
        if not name:
            return _err("Display name is required.")
        cfg = _clean_config(body.get("config"), kind)
        try:
            fprio = int(body.get("failover_priority") if body.get("failover_priority") is not None else 100)
        except (TypeError, ValueError):
            return _err("failover_priority must be an integer between 0 and 1000.", 400)
        if fprio < 0 or fprio > 1000:
            return _err("failover_priority must be an integer between 0 and 1000.", 400)
        base_url = str(body.get("base_url") or "").strip()[:300] or None
        if kind == "claude_code":
            base_url = None
        model, model_err = _provider_model(kind, body)
        if model_err:
            return _err(model_err, 400)
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        api_key = None if kind in PLUGIN_KINDS else (str(body.get("api_key") or "").strip() or None)
        pid = store.add_provider({"name": name[:80], "kind": kind, "base_url": base_url, "model": model, "api_key": api_key, "ca_cert": ca_cert, "config": cfg, "is_default": bool(body.get("is_default")), "failover_enabled": bool(body.get("failover_enabled")), "failover_priority": fprio})
        store.audit(current_actor.get(), "provider.added", "provider", str(pid), {"name": name, "kind": kind, "failover_enabled": bool(body.get("failover_enabled")), "ca_cert": bool(ca_cert)})
        out = {"ok": True, "id": pid}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.post("/api/providers/{provider_id}")
    async def api_update_provider(request: Request, provider_id: int):
        body = _json_body(await request.body())
        existing = store.get_provider(provider_id)
        if not existing:
            return _err("Provider not found.", 404)
        requested_kind = body.get("kind")
        kind = existing["kind"] if requested_kind in (None, "") else str(requested_kind)
        if kind not in PROVIDER_KINDS and kind != existing["kind"]:
            return _err("Unknown provider kind.")
        model, model_err = _provider_model(kind, body, existing)
        if model_err:
            return _err(model_err, 400)
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        patch: dict[str, Any] = {"name": str(body.get("name") or existing["name"])[:80], "kind": kind, "model": model, "config": _clean_config(body["config"] if isinstance(body.get("config"), dict) else existing.get("config") or {}, kind)}
        if body.get("base_url") is not None:  # not sent means not changed. Without its address, a provider falls back to the one of the vendor
            patch["base_url"] = None if kind == "claude_code" else (str(body["base_url"]).strip()[:300] or None)
        if body.get("is_default") is not None:
            patch["is_default"] = bool(body.get("is_default"))
        if kind in PLUGIN_KINDS:
            patch["clear_api_key"] = True
        else:
            if body.get("api_key"):
                patch["api_key"] = str(body["api_key"])
            if body.get("clear_api_key"):
                patch["clear_api_key"] = True
        if body.get("failover_enabled") is not None:
            patch["failover_enabled"] = bool(body.get("failover_enabled"))
        if body.get("failover_priority") is not None:
            try:
                fprio = int(body["failover_priority"])
            except (TypeError, ValueError):
                return _err("failover_priority must be an integer between 0 and 1000.", 400)
            if fprio < 0 or fprio > 1000:
                return _err("failover_priority must be an integer between 0 and 1000.", 400)
            patch["failover_priority"] = fprio
        if ca_cert:
            patch["ca_cert"] = ca_cert
        if body.get("clear_ca_cert"):
            patch["clear_ca_cert"] = True
        store.update_provider(provider_id, patch)
        store.audit(current_actor.get(), "provider.updated", "provider", str(provider_id), {"name": patch["name"], "kind": kind, "ca_cert_updated": bool(ca_cert or body.get("clear_ca_cert"))})
        out = {"ok": True}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.post("/api/providers/{provider_id}/test")
    def api_test_provider(provider_id: int):
        import time as _time
        cfg = store.get_provider(provider_id, include_secret=True)
        if not cfg:
            return _err("Provider not found.", 404)
        started = _time.time()
        res = test_provider(cfg)
        latency_ms = int((_time.time() - started) * 1000)
        ok = bool(res.get("ok"))
        message = str(res.get("message") or "")[:300]
        code = str(res.get("error_code") or res.get("code") or "")[:80]
        stage = str(res.get("stage") or "test")[:80]
        http_status = res.get("http_status") if isinstance(res.get("http_status"), int) else None
        exit_code = res.get("exit_code") if isinstance(res.get("exit_code"), int) else None
        store.set_provider_health(provider_id, ok=ok, error=message if not ok else None, latency_ms=latency_ms)
        res["latency_ms"] = latency_ms
        res["health"] = (store.get_provider(provider_id) or {}).get("health")
        res["error_code"] = code
        res["stage"] = stage
        res["http_status"] = http_status
        res["exit_code"] = exit_code
        store.audit(current_actor.get(), "provider.tested", "provider", str(provider_id), {
            "ok": ok, "outcome": "ok" if ok else "failed", "provider_id": provider_id, "stage": stage,
            "error_code": code, "http_status": http_status, "exit_code": exit_code,
            "message": message, "latency_ms": latency_ms,
        })
        return res

    @app.delete("/api/providers/{provider_id}")
    def api_delete_provider(provider_id: int):
        store.delete_provider(provider_id)
        store.audit(current_actor.get(), "provider.deleted", "provider", str(provider_id), {})
        return {"ok": True}

    # =====================================================================================
    # Connectors
    # =====================================================================================
    @app.get("/connectors", response_class=HTMLResponse)
    def connectors_page(request: Request):
        return page(request, "connectors.html", connectors=_with_use(store.list_connectors(), _connector_use(store)), guard=action_guard.summary(stored_policy(store)))

    @app.post("/api/connectors")
    async def api_add_connector(request: Request):
        body = _json_body(await request.body())
        kind = str(body.get("kind") or "")
        if kind not in CONNECTOR_KINDS:
            return _err("Unknown connector kind.")
        name = str(body.get("name") or "").strip() or CONNECTOR_KINDS[kind]["label"]
        config = _clean_config(body.get("config"), kind)
        secret = _clean_str_map(body.get("secret")) if isinstance(body.get("secret"), dict) else {}
        raw_headers = secret.pop("headers_json", None)
        legacy_headers = config.pop("headers_json", None)
        if raw_headers is None:
            raw_headers = legacy_headers
        headers, err = _parse_optional_headers(raw_headers)
        if err:
            return _err(err, 400)
        if headers:
            secret["headers_json"] = json.dumps(headers, separators=(",", ":"), ensure_ascii=False)
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        cid = store.add_connector({"name": name[:80], "kind": kind, "config": config, "secret": secret or None, "ca_cert": ca_cert, "enabled": bool(body.get("enabled", True))})
        store.audit(current_actor.get(), "connector.added", "connector", str(cid), {"name": name, "kind": kind, "ca_cert": bool(ca_cert)})
        out = {"ok": True, "id": cid}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.post("/api/connectors/{connector_id}")
    async def api_update_connector(request: Request, connector_id: int):
        body = _json_body(await request.body())
        existing = store.get_connector(connector_id, include_secret=True)
        if not existing:
            return _err("Connector not found.", 404)
        requested_kind = body.get("kind")
        kind = existing["kind"] if requested_kind in (None, "") else str(requested_kind)
        if kind not in CONNECTOR_KINDS and kind != existing["kind"]:
            return _err("Unknown connector kind.")
        supplied_config = body.get("config") if isinstance(body.get("config"), dict) else None
        config = _clean_config(supplied_config if supplied_config is not None else existing.get("config") or {}, kind)
        legacy_headers = config.pop("headers_json", None)
        if legacy_headers is None and supplied_config is not None and "headers_json" in supplied_config:
            legacy_headers = supplied_config.get("headers_json")
        supplied_secret = _clean_str_map(body.get("secret")) if isinstance(body.get("secret"), dict) else {}
        raw_headers = supplied_secret.pop("headers_json", None)
        if raw_headers is None:
            raw_headers = legacy_headers
        headers, err = _parse_optional_headers(raw_headers)
        if err:
            return _err(err, 400)
        merged_secret = {} if body.get("clear_secret") else dict(existing.get("secret") or {})
        merged_secret.update(supplied_secret)
        if headers is not None:
            if headers:
                merged_secret["headers_json"] = json.dumps(headers, separators=(",", ":"), ensure_ascii=False)
            else:
                merged_secret.pop("headers_json", None)
        patch: dict[str, Any] = {"name": str(body.get("name") or existing["name"])[:80], "kind": kind, "config": config, "enabled": bool(existing.get("enabled", True) if body.get("enabled") is None else body["enabled"])}
        if merged_secret:
            patch["secret"] = merged_secret
        if body.get("clear_secret"):
            patch["clear_secret"] = True
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        if ca_cert:
            patch["ca_cert"] = ca_cert
        if body.get("clear_ca_cert"):
            patch["clear_ca_cert"] = True
        # read_only cannot be changed: store.update_connector always forces read_only=1.
        store.update_connector(connector_id, patch)
        store.audit(current_actor.get(), "connector.updated", "connector", str(connector_id), {"name": patch["name"], "kind": kind, "ca_cert_updated": bool(ca_cert or body.get("clear_ca_cert"))})
        out = {"ok": True}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.post("/api/connectors/{connector_id}/test")
    def api_test_connector(connector_id: int):
        cfg = store.get_connector(connector_id, include_secret=True)
        if not cfg:
            return _err("Connector not found.", 404)
        res = test_connector(cfg)
        store.set_connector_status(connector_id, "connected" if res.get("ok") else "error", None if res.get("ok") else str(res.get("message") or "")[:500])
        store.audit(current_actor.get(), "connector.tested", "connector", str(connector_id), {"ok": res.get("ok"), "message": str(res.get("message") or "")[:300]})
        return res

    @app.delete("/api/connectors/{connector_id}")
    def api_delete_connector(connector_id: int):
        store.delete_connector(connector_id)
        store.audit(current_actor.get(), "connector.deleted", "connector", str(connector_id), {})
        return {"ok": True}

    # =====================================================================================
    # Threat intelligence
    # =====================================================================================
    @app.get("/intel", response_class=HTMLResponse)
    def intel_page(request: Request):
        with store.connect() as conn:
            cache = [dict(r) for r in conn.execute("SELECT provider, indicator, result_json, fetched_at FROM intel_cache ORDER BY fetched_at DESC LIMIT 20").fetchall()]
        for row in cache:
            try:
                r = json.loads(row.pop("result_json"))
                row["verdict"] = r.get("verdict")
                row["score"] = r.get("score")
                row["indicator_type"] = r.get("indicator_type")
            except Exception:  # noqa: BLE001
                row["verdict"] = "unknown"
        providers = store.list_ti_providers()
        collection_providers = [p for p in providers if p.get("enabled") and supports_collections(p)]
        return page(request, "intel.html", ti_providers=providers, recent=cache, collection_providers=collection_providers)

    @app.post("/api/ti-providers")
    async def api_add_ti(request: Request):
        body = _json_body(await request.body())
        kind = str(body.get("kind") or "")
        if kind not in TI_KINDS:
            return _err("Unknown threat-intelligence provider kind.")
        name = str(body.get("name") or "").strip()
        if not name:
            return _err("Display name is required.")
        config = _clean_config(body.get("config"), kind)
        raw_headers = body.get("headers_json")
        if raw_headers is None and isinstance(body.get("secret"), dict):
            raw_headers = body["secret"].get("headers_json")
        legacy_headers = config.pop("headers_json", None)
        if raw_headers is None:
            raw_headers = legacy_headers
        headers, err = _parse_optional_headers(raw_headers)
        if err:
            return _err(err, 400)
        secret = body.get("secret") if isinstance(body.get("secret"), dict) else {}
        raw_username = body.get("username") if body.get("username") is not None else secret.get("username")
        raw_password = body.get("password") if body.get("password") is not None else secret.get("password")
        username = str(raw_username or "").strip()[:200] or None
        password = str(raw_password) if raw_password not in (None, "") else None
        if password is not None:
            password = password[:2000] or None
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        tid = store.add_ti_provider({"name": name[:80], "kind": kind, "api_key": str(body.get("api_key") or "").strip() or None,
                                     "username": username, "password": password, "headers": headers or {}, "ca_cert": ca_cert, "config": config,
                                     "enabled": bool(body.get("enabled", True))})
        store.audit(current_actor.get(), "ti_provider.added", "ti_provider", str(tid), {"name": name, "kind": kind, "ca_cert": bool(ca_cert)})
        out = {"ok": True, "id": tid}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.post("/api/ti-providers/{ti_id}")
    async def api_update_ti(request: Request, ti_id: int):
        body = _json_body(await request.body())
        existing = store.get_ti_provider(ti_id)
        if not existing:
            return _err("Threat-intelligence provider not found.", 404)
        requested_kind = body.get("kind")
        kind = existing["kind"] if requested_kind in (None, "") else str(requested_kind)
        if kind not in TI_KINDS and kind != existing["kind"]:
            return _err("Unknown threat-intelligence provider kind.")
        supplied_config = body.get("config") if isinstance(body.get("config"), dict) else None
        config = _clean_config(supplied_config if supplied_config is not None else existing.get("config") or {}, kind)
        legacy_headers = config.pop("headers_json", None)
        raw_headers = body.get("headers_json")
        if raw_headers is None and isinstance(body.get("secret"), dict):
            raw_headers = body["secret"].get("headers_json")
        if raw_headers is None:
            raw_headers = legacy_headers
        headers, err = _parse_optional_headers(raw_headers)
        if err:
            return _err(err, 400)
        patch: dict[str, Any] = {"name": str(body.get("name") or existing["name"])[:80], "kind": kind, "config": config, "enabled": bool(existing.get("enabled", True) if body.get("enabled") is None else body["enabled"])}
        if headers is not None:
            patch["headers"] = headers
        if body.get("clear_headers"):
            patch["clear_headers"] = True
        if body.get("api_key"):
            patch["api_key"] = str(body.get("api_key"))
        if body.get("clear_api_key"):
            patch["clear_api_key"] = True
        secret = body.get("secret") if isinstance(body.get("secret"), dict) else {}
        raw_username = body.get("username") if body.get("username") is not None else secret.get("username")
        raw_password = body.get("password") if body.get("password") is not None else secret.get("password")
        if raw_username is not None and str(raw_username).strip():
            patch["username"] = str(raw_username).strip()[:200]
        if raw_password not in (None, ""):
            patch["password"] = str(raw_password)[:2000]
        if body.get("clear_basic_auth"):
            patch["clear_basic_auth"] = True
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        if ca_cert:
            patch["ca_cert"] = ca_cert
        if body.get("clear_ca_cert"):
            patch["clear_ca_cert"] = True
        store.update_ti_provider(ti_id, patch)
        store.audit(current_actor.get(), "ti_provider.updated", "ti_provider", str(ti_id), {"name": patch["name"], "kind": kind, "ca_cert_updated": bool(ca_cert or body.get("clear_ca_cert"))})
        out = {"ok": True}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.post("/api/ti-providers/{ti_id}/test")
    def api_test_ti(ti_id: int):
        cfg = store.get_ti_provider(ti_id, include_secret=True)
        if not cfg:
            return _err("Threat-intelligence provider not found.", 404)
        res = test_ti_provider(cfg)
        store.set_ti_status(ti_id, "connected" if res.get("ok") else "error", None if res.get("ok") else str(res.get("message") or "")[:500])
        store.audit(current_actor.get(), "ti_provider.tested", "ti_provider", str(ti_id), {"ok": res.get("ok"), "message": str(res.get("message") or "")[:300]})
        return res

    @app.delete("/api/ti-providers/{ti_id}")
    def api_delete_ti(ti_id: int):
        store.delete_ti_provider(ti_id)
        store.audit(current_actor.get(), "ti_provider.deleted", "ti_provider", str(ti_id), {})
        return {"ok": True}

    @app.post("/api/intel/lookup")
    async def api_intel_lookup(request: Request):
        body = _json_body(await request.body())
        indicator = str(body.get("indicator") or "").strip()
        if not indicator:
            return _err("Indicator is required.")
        provider = None
        if body.get("provider_id"):
            provider = store.get_ti_provider(int(body["provider_id"]), include_secret=True)
        if not provider:
            enabled = [p for p in store.list_ti_providers(include_secret=True) if p.get("enabled")]
            provider = enabled[0] if enabled else None
        owned, _auto = get_ti_policy_from_store(store)
        try:
            safe_indicator, kind = prepare_indicator(indicator, body.get("indicator_type"), owned_domains=owned, mode="manual")
        except TIPolicyError as exc:
            return _err(str(exc), 400)
        if not provider:
            return _err("No threat-intelligence provider configured.")
        try:
            result = await run_in_threadpool(TIProvider(provider, mode="manual", owned_domains=owned).lookup, safe_indicator, kind)
        except TIPolicyError as exc:
            return _err(str(exc), 400)
        except TIError as exc:
            return _err(str(exc), 502)
        store.set_intel_cache(provider.get("name") or provider["kind"], safe_indicator, result)
        store.audit(current_actor.get(), "intel.lookup", "indicator", safe_indicator[:120], {"provider": provider.get("name"), "verdict": result.get("verdict")})
        return {"ok": True, "result": result, "provided_by": provider.get("name")}

    @app.post("/api/intel/search")
    async def api_intel_search(request: Request):
        body = _json_body(await request.body())
        query = str(body.get("query") or "").strip()
        if not query:
            return _err("Search query is required.")
        pid = body.get("provider_id")
        provider = store.get_ti_provider(int(pid), include_secret=True) if pid else next((p for p in store.list_ti_providers(include_secret=True) if p.get("enabled") and supports_collections(p)), None)
        if not provider:
            return _err("Select an enabled provider for collection/actor search.")
        try:
            items = await run_in_threadpool(TIProvider(provider).search_collections, query, limit=min(int(body.get("limit") or 10), 20))
        except TIError as exc:
            return _err(str(exc), 502)
        store.audit(current_actor.get(), "intel.collection_search", "ti_provider", str(provider["id"]), {"query": query[:120], "results": len(items)})
        return {"ok": True, "items": items, "provider": provider.get("name")}

    # =====================================================================================
    # MCP servers
    # =====================================================================================
    @app.get("/mcp", response_class=HTMLResponse)
    def mcp_page(request: Request):
        servers = store.list_mcp_servers()
        tools_by_server: dict[int, list[dict[str, Any]]] = {}
        for s in servers:
            tools_by_server[s["id"]] = store.list_mcp_tools(server_id=s["id"])
        return page(request, "mcp.html", servers=servers, tools_by_server=tools_by_server, guard=action_guard.summary(stored_policy(store)), transports=list(MCP_TRANSPORTS))

    @app.post("/api/mcp-servers")
    async def api_add_mcp(request: Request):
        body = _json_body(await request.body())
        transport = str(body.get("transport") or "stdio")
        if transport not in MCP_TRANSPORTS:
            return _err("Transport must be stdio, http, sse or streamable-http.")
        if transport == "stdio" and not stdio_mcp_allowed(accounts_in_use(store)):
            return _err(STDIO_MCP_PASSWORD_ERROR, 403)
        name = str(body.get("name") or "").strip()
        if not name:
            return _err("Server name is required.")
        if transport == "stdio" and not str(body.get("command") or "").strip():
            return _err("Command is required for a stdio MCP server.")
        if transport != "stdio" and not str(body.get("url") or "").strip():
            return _err("URL is required for an HTTP, SSE or streamable-http MCP server.")
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        sid = store.add_mcp_server({
            "name": name[:80], "transport": transport, "command": str(body.get("command") or "").strip()[:500] or None,
            "args": _clean_args(body.get("args")), "url": str(body.get("url") or "").strip()[:1000] or None,
            "env": _clean_str_map(body.get("env")) if isinstance(body.get("env"), dict) else {},
            "headers": _clean_str_map(body.get("headers")) if isinstance(body.get("headers"), dict) else {},
            "ca_cert": ca_cert, "enabled": bool(body.get("enabled", True)),
        })
        # Discover tools now; failure is reported, server remains saved for editing.
        cfg = store.get_mcp_server(sid, include_secret=True)
        assert cfg
        try:
            tools = discover_tools(cfg)
            store.replace_mcp_tools(sid, tools)
            store.set_mcp_status(sid, "connected")
            err = None
        except Exception as exc:  # noqa: BLE001
            store.set_mcp_status(sid, "error", str(exc)[:500])
            err = str(exc)
        store.audit(current_actor.get(), "mcp_server.added", "mcp_server", str(sid), {"name": name, "transport": transport, "error": err, "ca_cert": bool(ca_cert)})
        warnings = ca_warnings(ca_cert) if ca_cert else []
        if err:
            out = {"ok": False, "id": sid, "error": f"Server saved, but tool discovery failed: {err}"}
            if warnings:
                out["ca_warnings"] = warnings
            return out
        out = {"ok": True, "id": sid, "tools": len(store.list_mcp_tools(server_id=sid))}
        if warnings:
            out["ca_warnings"] = warnings
        return out

    @app.post("/api/mcp-servers/{server_id}")
    async def api_update_mcp(request: Request, server_id: int):
        body = _json_body(await request.body())
        existing = store.get_mcp_server(server_id)
        if not existing:
            return _err("MCP server not found.", 404)
        transport = str(body.get("transport") or existing["transport"])
        if transport not in MCP_TRANSPORTS:
            return _err("Transport must be stdio, http, sse or streamable-http.")
        only_off = body.keys() == {"enabled"} and body["enabled"] is False
        if (existing.get("transport") == "stdio" or transport == "stdio") and not only_off and not stdio_mcp_allowed(accounts_in_use(store)):
            return _err(STDIO_MCP_PASSWORD_ERROR, 403)
        patch: dict[str, Any] = {
            "name": str(body.get("name") or existing["name"])[:80], "transport": transport,
            "command": str(body.get("command") or existing.get("command") or "").strip()[:500] or None,
            "args": _clean_args(body.get("args")) if body.get("args") is not None else existing.get("args") or [],
            "url": str(body.get("url") or existing.get("url") or "").strip()[:1000] or None,
            "enabled": bool(existing.get("enabled", True) if body.get("enabled") is None else body["enabled"]),
        }
        if isinstance(body.get("env"), dict):
            patch["env"] = _clean_str_map(body["env"])
        if isinstance(body.get("headers"), dict):
            patch["headers"] = _clean_str_map(body["headers"])
        ca_cert, ca_err = _ca_input(body)
        if ca_err:
            return _err(ca_err, 400)
        if ca_cert:
            patch["ca_cert"] = ca_cert
        if body.get("clear_ca_cert"):
            patch["clear_ca_cert"] = True
        store.update_mcp_server(server_id, patch)
        store.audit(current_actor.get(), "mcp_server.updated", "mcp_server", str(server_id), {"name": patch["name"], "ca_cert_updated": bool(ca_cert or body.get("clear_ca_cert"))})
        out = {"ok": True}
        if ca_cert:
            warnings = ca_warnings(ca_cert)
            if warnings:
                out["ca_warnings"] = warnings
        return out

    @app.delete("/api/mcp-servers/{server_id}")
    def api_delete_mcp(server_id: int):
        store.delete_mcp_server(server_id)
        store.audit(current_actor.get(), "mcp_server.deleted", "mcp_server", str(server_id), {})
        return {"ok": True}

    @app.post("/api/mcp-servers/{server_id}/refresh")
    def api_refresh_mcp(server_id: int):
        cfg = store.get_mcp_server(server_id, include_secret=True)
        if not cfg:
            return _err("MCP server not found.", 404)
        try:
            tools = discover_tools(cfg)
        except MCPError as exc:
            store.set_mcp_status(server_id, "error", str(exc)[:500])
            return _err(f"Tool discovery failed: {exc}", 502)
        store.replace_mcp_tools(server_id, tools)
        store.set_mcp_status(server_id, "connected")
        store.audit(current_actor.get(), "mcp_server.refreshed", "mcp_server", str(server_id), {"tools": len(tools)})
        return {"ok": True, "tools": len(store.list_mcp_tools(server_id=server_id))}

    @app.post("/api/mcp-servers/{server_id}/tools/{tool_name}")
    async def api_mcp_tool_policy(request: Request, server_id: int, tool_name: str):
        body = _json_body(await request.body())
        tools = {t["name"]: t for t in store.list_mcp_tools(server_id=server_id)}
        if tool_name not in tools:
            return _err("Tool not found on this server.", 404)
        allowed = bool(body.get("allowed"))
        if allowed and not tools[tool_name]["read_only"]:
            return _err("This tool is not marked read-only by the server. Volk v0.1 cannot allow write-capable tools.", 400)
        if allowed:
            name_check = check_tool_name(tool_name)
            if not name_check["allowed"]:
                store.audit(current_actor.get(), "policy.mcp_tool_blocked", "mcp_tool", f"{server_id}:{tool_name}", {"violations": name_check["violations"]})
                return _err(name_check["violations"][0]["message"], 400)
            if body.get("definition_hash") and body["definition_hash"] != tools[tool_name]["definition_hash"]:
                return _err("This tool changed since the page was loaded. Reload the page and read it again before you allow it.", 409)
        ok = store.set_mcp_tool_policy(server_id, tool_name, allowed=allowed)
        store.audit(current_actor.get(), "mcp_tool.policy_changed", "mcp_tool", f"{server_id}:{tool_name}", {"allowed": allowed, "definition_hash": tools[tool_name]["definition_hash"]})
        return {"ok": ok, "allowed": allowed}

    @app.post("/api/mcp-servers/{server_id}/call")
    async def api_mcp_call(request: Request, server_id: int):
        body = _json_body(await request.body())
        tool_name = str(body.get("tool") or "")
        cfg = store.get_mcp_server(server_id, include_secret=True)
        if not cfg:
            return _err("MCP server not found.", 404)
        tools = {t["name"]: t for t in store.list_mcp_tools(server_id=server_id)}
        t = tools.get(tool_name)
        if not t:
            return _err("Tool not found.", 404)
        if not (t["allowed"] and t["read_only"] and cfg.get("enabled")):
            return _err("Tool is not allowed or not read-only. Enable it explicitly before calling.", 403)
        args = body.get("arguments") if isinstance(body.get("arguments"), dict) else {}
        decision = check_mcp_call(tool_name, args)
        if not decision["allowed"]:
            msgs = "; ".join(v["message"] for v in decision["violations"])
            store.audit(current_actor.get(), "policy.mcp_blocked", "mcp_tool", f"{server_id}:{tool_name}", {"violations": decision["violations"]})
            return _err(f"MCP call blocked by read-only policy: {msgs}", 403)
        try:
            res = await run_in_threadpool(functools.partial(call_tool, cfg, tool_name, args, approved_hash=t["approved_hash"]))
        except MCPToolChanged as exc:
            store.withdraw_mcp_tool(server_id, tool_name)
            store.audit(current_actor.get(), "mcp_tool.changed", "mcp_tool", f"{server_id}:{tool_name}", {"approved_hash": t["approved_hash"]})
            return _err(str(exc), 409)
        except MCPError as exc:
            return _err(f"MCP call failed: {exc}", 502)
        store.audit(current_actor.get(), "mcp_tool.called", "mcp_tool", f"{server_id}:{tool_name}", {"is_error": res.get("is_error")})
        return {"ok": not res.get("is_error"), "result": res}

    # =====================================================================================
    # Query lab, settings, guard, audit
    # =====================================================================================
    @app.get("/query", response_class=HTMLResponse)
    def query_lab_page(request: Request):
        return page(request, "query_lab.html", connectors=[c for c in store.list_connectors() if c["enabled"]], guard=action_guard.summary(stored_policy(store)))

    @app.post("/api/query")
    async def api_query_lab(request: Request):
        body = _json_body(await request.body())
        query = str(body.get("query") or "").strip()
        if not query:
            return _err("Query is required.")
        connector = store.get_connector(int(body["connector_id"])) if body.get("connector_id") else store.get_connector(None)
        if not connector or not connector.get("enabled"):
            return _err("No enabled connector selected.")
        if not connector.get("read_only"):
            return _err("Connector is not read-only.", 403)
        decision = check_query(query, language=connector.get("query_language") or connector.get("kind"))
        if not decision["allowed"]:
            msgs = "; ".join(v["message"] for v in decision["violations"])
            store.audit(current_actor.get(), "policy.query_blocked", "connector", str(connector["id"]), {"query": query[:300], "violations": decision["violations"], "query_lab": True})
            return _err(f"Query blocked by read-only policy: {msgs}", 403)
        cfg = store.get_connector(int(connector["id"]), include_secret=True)
        assert cfg
        conn = build_connector(cfg)
        limit = max(1, min(int(body.get("limit") or 50), settings.max_query_rows, 500))
        try:
            res = await run_in_threadpool(conn.run_query, query, time_range=str(body.get("time_range") or "7d"), limit=limit)
        except Exception as exc:  # noqa: BLE001
            return _err(f"Read-only query failed: {exc}", 502)
        store.audit(current_actor.get(), "query_lab.executed", "connector", str(connector["id"]), {"language": conn.query_language, "row_count": res.row_count})
        return {"ok": True, "columns": res.columns or (list(res.rows[0].keys()) if res.rows else []), "rows": res.rows[:limit], "row_count": res.row_count, "truncated": res.truncated, "connector": connector.get("name"), "query_language": conn.query_language, "metadata": res.metadata, "note": result_note(res, query).strip()}

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        return page(
            request, "settings.html",
            guard=action_guard.summary(stored_policy(store)),
            data_dir=str(settings.data_dir), db_path=str(settings.db_path), auth_required=auth_manager.required or accounts_in_use(store),
            config=settings,
            token_budgets={"max_tokens_per_run": store.get_setting("max_tokens_per_run", settings.max_tokens_per_run),
                           "max_tokens_per_day": store.get_setting("max_tokens_per_day", settings.max_tokens_per_day)},
            llm_record_enabled=bool(store.get_setting("llm_record_enabled", False)),
            llm_record_retention_days=store.get_setting("llm_record_retention_days", 30),
            notify_enabled=bool(store.get_setting("notify_enabled", False)),
            public_base_url=store.get_setting("public_base_url", ""),
            ti_auto_domains=(store.get_setting("ti_auto_domains", False) is True),
            ti_owned_domains=get_ti_policy_from_store(store)[0],
            owned_domains=get_ti_policy_from_store(store)[0],
            everybody_may=open_areas(store), area_labels=[(key, label) for key, (label, _) in AREAS.items()],
            case_retention_days=case_retention_days(store),
        )

    @app.post("/api/settings")
    @app.patch("/api/settings")
    async def api_settings(request: Request):
        body = _json_body(await request.body())
        changes: dict[str, Any] = {}
        # A script that switches the protection on must not believe that it worked.
        if body.get("privacy_mode") not in (None, "raw") or body.get("pseudonymize_enabled"):
            return _err("Name replacement was removed from Volk. The AI provider receives host names, user names and addresses as collected. Nothing was changed.", 400)
        if ai_paused(store) and ("privacy_mode" in body or "pseudonymize_enabled" in body):
            return _err("Confirm real names with POST /api/settings/confirm-real-names. Nothing was changed.", 400)
        if "workspace_name" in body:
            name = str(body["workspace_name"] or "").strip()[:80] or "Local workspace"
            store.set_setting("workspace_name", name)
            changes["workspace_name"] = name
        for key, clean in ((AREAS_KEY, clean_areas), (POLICY_KEY, clean_policy)):
            if key in body:
                try:
                    changes[key] = clean(body[key])
                except ValueError as exc:
                    return _err(str(exc), 400)
                store.set_setting(key, changes[key])
        if "onboarding_done" in body:
            store.set_setting("onboarding_done", bool(body["onboarding_done"]))
            changes["onboarding_done"] = bool(body["onboarding_done"])
        for key in ("max_tokens_per_run", "max_tokens_per_day"):
            if key in body:
                try:
                    val = int(body[key])
                except (TypeError, ValueError):
                    return _err(f"{key} must be a non-negative integer.", 400)
                if val < 0:
                    return _err(f"{key} must be a non-negative integer (0 = unlimited).", 400)
                store.set_setting(key, val)
                changes[key] = val
        if "max_concurrent_runs" in body:
            try:
                cap = int(body["max_concurrent_runs"])
            except (TypeError, ValueError):
                return _err("max_concurrent_runs must be an integer between 1 and 32.", 400)
            if cap < 1 or cap > 32:
                return _err("max_concurrent_runs must be an integer between 1 and 32.", 400)
            store.set_setting("max_concurrent_runs", cap)
            changes["max_concurrent_runs"] = cap
        if "llm_record_enabled" in body:
            enabled = bool(body["llm_record_enabled"])
            store.set_setting("llm_record_enabled", enabled)
            changes["llm_record_enabled"] = enabled
        if "llm_record_retention_days" in body:
            try:
                days = int(body["llm_record_retention_days"])
            except (TypeError, ValueError):
                return _err("llm_record_retention_days must be an integer between 0 and 3650.", 400)
            if days < 0 or days > 3650:
                return _err("llm_record_retention_days must be an integer between 0 and 3650.", 400)
            store.set_setting("llm_record_retention_days", days)
            changes["llm_record_retention_days"] = days
            if days > 0:
                store.purge_llm_records(days)
        if "notify_enabled" in body:
            enabled = bool(body["notify_enabled"])
            store.set_setting("notify_enabled", enabled)
            changes["notify_enabled"] = enabled
        if "case_retention_days" in body:
            raw_days = body["case_retention_days"]
            if isinstance(raw_days, bool):
                return _err("case_retention_days must be an integer between 0 and 3650.", 400)
            try:
                days = int(raw_days)
            except (TypeError, ValueError):
                return _err("case_retention_days must be an integer between 0 and 3650.", 400)
            if not 0 <= days <= 3650:
                return _err("case_retention_days must be an integer between 0 and 3650.", 400)
            store.set_setting("case_retention_days", days)
            changes["case_retention_days"] = days
            if days > 0:
                changes["purged_cases"] = len(store.purge_closed_cases(days, actor=current_actor.get()))
        if "public_base_url" in body:
            base = str(body.get("public_base_url") or "").strip().rstrip("/")[:300]
            if base and not (base.startswith("http://") or base.startswith("https://")):
                return _err("public_base_url must start with http:// or https:// or be empty.", 400)
            store.set_setting("public_base_url", base)
            changes["public_base_url"] = base
        if "ti_auto_domains" in body or "auto_enrich_domains" in body:
            raw_auto = body["ti_auto_domains"] if "ti_auto_domains" in body else body["auto_enrich_domains"]
            if not isinstance(raw_auto, bool):
                return _err("ti_auto_domains must be a boolean (true/false).", 400)
            store.set_setting("ti_auto_domains", raw_auto)
            changes["ti_auto_domains"] = raw_auto
        if "ti_owned_domains" in body or "owned_domains" in body:
            raw_owned = body["ti_owned_domains"] if "ti_owned_domains" in body else body["owned_domains"]
            try:
                owned_domains = normalize_owned_domains(raw_owned)
            except ValueError as exc:
                return _err(str(exc), 400)
            store.set_setting("ti_owned_domains", owned_domains)
            store.set_setting("owned_domains", owned_domains)
            changes["ti_owned_domains"] = owned_domains
            changes["owned_domains"] = owned_domains
        store.audit(current_actor.get(), "settings.updated", "workspace", "", changes)
        return {"ok": True, "changes": changes}

    @app.post("/api/settings/confirm-real-names")
    def api_confirm_real_names():
        """An admin accepts that the AI provider receives real names. Until then no text goes to a model."""
        if not ai_paused(store):
            return {"ok": True, "ai_paused": False}
        before = str(store.get_setting("privacy_mode"))
        store.audit(current_actor.get(), "settings.real_names_confirmed", "workspace", "", {"privacy_mode_before": before})
        store.set_setting("privacy_mode", "raw")
        return {"ok": True, "ai_paused": False}

    @app.get("/api/settings")
    def api_get_settings():
        return {
            "workspace_name": store.get_setting("workspace_name", "Local workspace"),
            "ai_paused": ai_paused(store),
            "max_tokens_per_run": store.get_setting("max_tokens_per_run", settings.max_tokens_per_run),
            "max_tokens_per_day": store.get_setting("max_tokens_per_day", settings.max_tokens_per_day),
            "max_concurrent_runs": store.get_setting("max_concurrent_runs", settings.max_concurrent_runs),
            "llm_record_enabled": bool(store.get_setting("llm_record_enabled", False)),
            "llm_record_retention_days": store.get_setting("llm_record_retention_days", 30),
            "notify_enabled": bool(store.get_setting("notify_enabled", False)),
            "public_base_url": store.get_setting("public_base_url", ""),
            "ti_auto_domains": (store.get_setting("ti_auto_domains", False) is True),
            "ti_owned_domains": get_ti_policy_from_store(store)[0],
            "owned_domains": get_ti_policy_from_store(store)[0],
            AREAS_KEY: open_areas(store), "areas": {a: label for a, (label, _) in AREAS.items()}, POLICY_KEY: stored_policy(store),
            "case_retention_days": case_retention_days(store),
            "generated_at": utcnow(),
        }

    @app.get("/api/guard")
    def api_guard():
        return action_guard.summary(stored_policy(store))

    @app.post("/api/guard/preview")
    async def api_guard_preview(request: Request):
        body = _json_body(await request.body())
        action = str(body.get("action") or "").strip()
        if not action:
            return _err("Choose an action to preview.")
        role = "admin"
        if accounts_in_use(store):
            user = get_user(store, current_actor.get())
            role = (user or {}).get("role") or "analyst"
        approved_by: list[tuple[str, str]] = []
        for item in body.get("approved_by") or []:
            if isinstance(item, dict) and item.get("name") and item.get("role"):
                approved_by.append((str(item["name"]), str(item["role"])))
        approval_ids = tuple(str(x) for x in (body.get("approval_ids") or []) if str(x).strip())
        created_raw = body.get("created_at")
        created = parse_ts(str(created_raw)) if created_raw not in (None, "") else parse_ts(utcnow())
        req = ActionRequest(
            action=action,
            target_type=str(body.get("target_type") or "").strip(),
            target_value=str(body.get("target_value") or "").strip()[:500],
            case_id=str(body.get("case_id") or "").strip()[:100],
            reason=str(body.get("reason") or "").strip()[:1000],
            requested_by=current_actor.get(),
            requested_by_role=role,
            target_in_evidence=body.get("target_in_evidence") is True,
            dry_run_completed=body.get("dry_run_completed") is True,
            rollback_note=str(body.get("rollback_note") or "").strip()[:1000],
            approval_ids=approval_ids,
            approved_by=tuple(approved_by),
            created_at=created,
        )
        policy = stored_policy(store)
        decision = action_guard.evaluate(req, policy=policy)
        return {
            "preview": True, "executed": False, "approved": False,
            "decision": decision,
            "policy_mode": policy["mode"],
            "disclaimer": "Non-executing policy preview. Nothing was requested, approved or executed; no approval was saved.",
            "generated_at": utcnow(),
        }



    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, limit: int = 250):
        limit = max(10, min(limit, 1000))
        return page(request, "audit.html", entries=store.list_audit(limit=limit, skip_records=True))

    # =====================================================================================
    # Policy, constraints, usage, integrity, export, entity graph
    # =====================================================================================
    @app.get("/api/policy")
    def api_policy():
        return policy_summary()

    @app.post("/api/policy/check")
    async def api_policy_check(request: Request):
        body = _json_body(await request.body())
        constraints: list[dict[str, Any]] = []
        case_id = str(body.get("case_id") or "").strip()
        if case_id:
            case = store.get_case(case_id)
            if not case:
                return _err("Case not found.", 404)
            constraints = (case.get("data") or {}).get("constraints") or []
        checked: dict[str, bool] = {}
        violations: list[dict[str, str]] = []
        if body.get("query") is not None:
            d = check_query(str(body.get("query") or ""), language=str(body.get("language") or ""), constraints=constraints)
            checked["query"] = True
            violations.extend(d["violations"])
        if body.get("tool") is not None:
            args = body.get("arguments") if isinstance(body.get("arguments"), dict) else {}
            d = check_mcp_call(str(body.get("tool") or ""), args, constraints=constraints)
            checked["tool"] = True
            violations.extend(d["violations"])
        if not checked:
            return _err("Provide a query and/or a tool to check.")
        return {"allowed": not violations, "violations": violations, "checked": checked}

    # ------------------------------------------------------------------ runs
    @app.get("/api/runs")
    def api_list_runs(case_id: str = "", limit: int = 20):
        rows = [_run_view(r) for r in store.list_runs(case_id=case_id or None, limit=max(1, min(limit, 100)))]
        return {"runs": rows, "count": len(rows)}

    @app.get("/api/runs/{run_id}")
    def api_get_run(run_id: str):
        run = store.get_run(run_id)
        if not run:
            if run_manager.is_active(run_id):
                return {"id": run_id, "run_id": run_id, "status": "queued", "run_outcome": "", "terminal": False, "latest_seq": 0}
            return _err("Run not found.", 404)
        view = _run_view(run)
        view.update({"run_id": run_id, "latest_seq": store.latest_run_event_seq(run_id), "generated_at": utcnow(),
                     "updated_at": view.get("finished_at") or view.get("started_at"),
                     "paused": store.is_run_pause_requested(run_id)})
        return view

    @app.get("/api/runs/{run_id}/events")
    def api_run_events(run_id: str, after: int = 0):
        working = run_manager.is_active(run_id)  # asked first: once this is false, nothing more is written
        run = store.get_run(run_id)
        if not run:
            if run_manager.is_active(run_id):
                return {"run_id": run_id, "status": "queued", "run_outcome": "", "terminal": False, "events": [],
                        "latest_seq": 0, "next_after": max(0, after)}
            return _err("Run not found.", 404)
        events = store.list_run_events(run_id, after=after)
        latest = store.latest_run_event_seq(run_id)
        view = _run_view(run)
        last_ts = events[-1]["ts"] if events else (view.get("finished_at") or view.get("started_at"))
        return {"run_id": run_id, "status": view["status"], "run_outcome": view["run_outcome"], "terminal": view["terminal"] and not working,
                "events": events, "latest_seq": latest, "next_after": events[-1]["seq"] if events else max(0, after),
                "generated_at": utcnow(), "updated_at": last_ts,
                "paused": store.is_run_pause_requested(run_id)}

    @app.post("/api/runs/{run_id}/cancel")
    def api_cancel_run(run_id: str):
        run = store.get_run(run_id)
        if not run:
            if run_manager.is_active(run_id):
                store.request_run_cancel(run_id)
                return {"ok": True, "run_id": run_id, "cancel_requested": True, "status": "cancelling"}
            return _err("Run not found.", 404)
        if run.get("status") in TERMINAL_RUN_STATUSES:
            return {"ok": True, "run_id": run_id, "cancel_requested": False, "status": run["status"]}
        store.request_run_cancel(run_id)
        store.add_run_event(run_id, stage="run", type="warning", title="Cancellation requested by operator", status="info")
        store.audit(current_actor.get(), "workflow.run.cancel_requested", "case", run["case_id"], {"run_id": run_id})
        return {"ok": True, "run_id": run_id, "cancel_requested": True, "status": "cancelling"}

    @app.post("/api/runs/{run_id}/pause")
    def api_pause_run(run_id: str):
        run = store.get_run(run_id)
        if not run:
            if run_manager.is_active(run_id):
                store.request_run_pause(run_id)
                return {"ok": True, "run_id": run_id, "paused": True, "status": "pausing"}
            return _err("Run not found.", 404)
        if run.get("status") in TERMINAL_RUN_STATUSES:
            return {"ok": True, "run_id": run_id, "paused": False, "status": run["status"]}
        store.request_run_pause(run_id)
        store.audit(current_actor.get(), "workflow.run.pause_requested", "case", run["case_id"], {"run_id": run_id})
        return {"ok": True, "run_id": run_id, "paused": True, "status": "pausing"}

    @app.post("/api/runs/{run_id}/resume")
    def api_resume_run(run_id: str):
        run = store.get_run(run_id)
        if not run and not run_manager.is_active(run_id):
            return _err("Run not found.", 404)
        store.clear_run_pause(run_id)
        store.audit(current_actor.get(), "workflow.run.resume_requested", "case", (run or {}).get("case_id") or "", {"run_id": run_id})
        return {"ok": True, "run_id": run_id, "paused": False, "status": (run or {}).get("status") or "running"}

    # -------------------------------------------------------------- findings
    @app.get("/api/findings")
    def api_list_findings(severity: str = "", status: str = "", disposition: str = "", technique: str = "",
                          entity: str = "", case_id: str = "", q: str = "", page: int = 1, page_size: int = 50, sort: str = ""):
        res = store.list_findings(
            severity=severity or None, ai_status=status or None, disposition=disposition or None,
            technique=technique or None, entity=entity or None, case_id=case_id or None, q=q,
            page=page, page_size=page_size, sort=sort,
        )
        res["generated_at"] = utcnow()
        res["updated_at"] = max((f.get("updated_at") or "" for f in res["findings"]), default="") or None
        return res

    @app.get("/api/findings/export")
    def api_export_findings(format: str = "csv", severity: str = "", status: str = "", disposition: str = "",
                            technique: str = "", entity: str = "", case_id: str = "", q: str = ""):
        if format not in ("csv", "md"):
            return _err("format must be csv or md.")
        body, media, filename = export_findings(
            store, format, severity=severity or None, ai_status=status or None, disposition=disposition or None,
            technique=technique or None, entity=entity or None, case_id=case_id or None, q=q,
        )
        store.audit(current_actor.get(), "findings.exported", "finding", "", {
            "format": format, "filters": {"severity": severity, "status": status, "disposition": disposition, "case_id": case_id},
        })
        return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    @app.post("/api/findings/{finding_id}/triage")
    async def api_triage_finding(request: Request, finding_id: str):
        body = await _typed(request, "finding", finding_id)
        try:
            f = await run_in_threadpool(triage_finding, store, finding_id, body, current_actor.get())
            return {"ok": True, "finding": f}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/cases/{case_id}/findings")
    def api_case_findings(case_id: str):
        if not store.get_case(case_id):
            return _err("Case not found.", 404)
        rows = store.list_findings(case_id=case_id, page=1, page_size=500)["findings"]
        return {"case_id": case_id, "findings": rows, "count": len(rows)}

    @app.get("/api/attention")
    def api_attention(limit: int = 100, offset: int = 0):
        return attention_summary(store, limit=limit, offset=offset)

    @app.get("/api/cases/{case_id}/graph")
    def api_case_graph(case_id: str):
        try:
            return case_graph(store, case_id)
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/approvals")
    def api_approvals(case_id: str = "", kind: str = ""):
        rows = store.list_approvals(case_id=case_id or None)
        if kind:
            rows = [a for a in rows if a.get("kind") == kind]
        return {"approvals": rows, "count": len(rows), "generated_at": utcnow()}

    @app.get("/api/audit")
    def api_audit(actor: str = "", action: str = "", case_id: str = "", q: str = "", skip_records: bool = False,
                  limit: int = 200, before_id: int | None = None, after_id: int | None = None):
        limit = max(1, min(limit, 1000))
        page = store.query_audit(limit=limit, actor=actor, action=action, case_id=case_id, q=q,
                                 skip_records=skip_records, before_id=before_id, after_id=after_id)
        return {**page, "generated_at": utcnow()}

    @app.get("/api/cases/{case_id}/constraints")
    def api_list_constraints(case_id: str):
        case = store.get_case(case_id)
        if not case:
            return _err("Case not found.", 404)
        return {"case_id": case_id, "constraints": (case.get("data") or {}).get("constraints") or []}

    @app.post("/api/cases/{case_id}/constraints")
    async def api_add_constraint(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            item = add_constraint(store, case_id, body, current_actor.get())
            return {"ok": True, "constraint": item}
        except ServiceError as exc:
            return _refused(exc)

    @app.delete("/api/cases/{case_id}/constraints/{constraint_id}")
    def api_delete_constraint(case_id: str, constraint_id: str):
        try:
            return delete_constraint(store, case_id, constraint_id, current_actor.get())
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/usage")
    def api_usage(days: int = 30):
        summary = store.usage_summary(days=days)
        summary["generated_at"] = utcnow()
        summary["budgets"] = {
            "max_tokens_per_run": store.get_setting("max_tokens_per_run", settings.max_tokens_per_run),
            "max_tokens_per_day": store.get_setting("max_tokens_per_day", settings.max_tokens_per_day),
            "daily_remaining": None,
        }
        try:
            cap = int(summary["budgets"]["max_tokens_per_day"] or 0)
            summary["budgets"]["daily_remaining"] = max(0, cap - int(summary["today"]["total_tokens"])) if cap else None
        except (TypeError, ValueError):
            pass
        return summary

    @app.get("/api/cases/{case_id}/usage")
    def api_case_usage(case_id: str):
        if not store.get_case(case_id):
            return _err("Case not found.", 404)
        return store.usage_for_case(case_id)

    @app.get("/api/cases/{case_id}/evidence/manifest")
    def api_evidence_manifest(case_id: str):
        if not store.get_case(case_id):
            return _err("Case not found.", 404)
        return evidence_manifest(store, case_id)

    @app.get("/api/cases/{case_id}/evidence/verify")
    def api_evidence_verify(case_id: str):
        try:
            return verify_case_evidence(store, case_id)
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/cases/{case_id}/export")
    def api_case_export(case_id: str):
        try:
            bundle = case_export_bundle(store, case_id)
        except ServiceError as exc:
            return _refused(exc)
        store.audit(current_actor.get(), "case.exported", "case", case_id, {"format": bundle.get("format")})
        return JSONResponse(bundle, headers={"Content-Disposition": f'attachment; filename="{case_id}-bundle.json"'})

    @app.get("/api/entities")
    def api_entities(type: str = "", q: str = "", limit: int = 100, page: int | None = None,
                     page_size: int | None = None, sort: str = "case_count"):
        total = store.count_entities(entity_type=type or None, q=q)
        rows = store.list_entities(entity_type=type or None, q=q, limit=limit, page=page, page_size=page_size, sort=sort)
        if page is not None or page_size is not None:
            ps = max(1, min(int(page_size or 50), 500))
            pg = max(1, int(page or 1))
        else:
            ps = max(1, min(int(limit or 100), 500))
            pg = 1
        return {"entities": rows, "count": len(rows), "total": total, "page": pg, "page_size": ps,
                "pages": max(1, (total + ps - 1) // ps), "generated_at": utcnow(),
                "updated_at": max((e.get("last_seen") or "" for e in rows), default="") or None}

    @app.get("/api/entity")
    def api_entity(type: str, value: str):
        res = store.get_entity(type, value)
        if not res:
            return _err("Entity not found.", 404)
        res["generated_at"] = utcnow()
        res["updated_at"] = (res.get("entity") or {}).get("last_seen")
        return res

    @app.get("/api/cases/{case_id}/entities")
    def api_case_entities(case_id: str):
        if not store.get_case(case_id):
            return _err("Case not found.", 404)
        rows = store.list_case_entities(case_id)
        return {"case_id": case_id, "entities": rows, "count": len(rows), "generated_at": utcnow(),
                "updated_at": max((e.get("last_seen") or "" for e in rows), default="") or None}

    @app.get("/api/audit/verify")
    def api_audit_verify(head: str = ""):
        return store.verify_audit(head.strip().lower() or None)

    @app.get("/api/audit/export")
    def api_audit_export(actor: str = "", action: str = "", case_id: str = "", q: str = "",
                         skip_records: bool = False, from_id: int = 0, limit: int | None = None):
        high_water = store.audit_high_water()
        cap = None if limit is None else max(1, int(limit))
        scope = store.audit_export_scope(actor=actor, action=action, case_id=case_id, q=q, skip_records=skip_records,
                                         from_id=max(0, int(from_id)), limit=cap, high_water=high_water)
        first, last = scope["first_id"], scope["last_id"]

        def lines():
            for entry in store.iter_audit(actor=actor, action=action, case_id=case_id, q=q, skip_records=skip_records,
                                          from_id=max(0, int(from_id)), to_id=high_water, limit=cap):
                yield json.dumps(entry, default=str) + "\n"

        filename = f"volk-audit-{first}-{last}.jsonl" if first is not None else "volk-audit-empty.jsonl"
        headers = {
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Volk-Audit-High-Water": str(high_water),
            "X-Volk-Audit-Scope": "audit-log-id-range",
            "X-Volk-Audit-First-Id": "" if first is None else str(first),
            "X-Volk-Audit-Last-Id": "" if last is None else str(last),
            "X-Volk-Audit-Total": str(scope["total"]),
            "X-Volk-Audit-Truncated": "true" if scope["truncated"] else "false",
        }
        return StreamingResponse(lines(), media_type="application/x-ndjson; charset=utf-8", headers=headers)

    # ------------------------------------------------ findings single / recheck
    @app.get("/api/findings/{finding_id}/rechecks")
    def api_finding_rechecks(finding_id: str):
        if not store.get_finding(finding_id):
            return _err("Finding not found.", 404)
        rows = store.list_finding_rechecks(finding_id)
        return {"finding_id": finding_id, "rechecks": rows, "count": len(rows), "generated_at": utcnow()}

    @app.get("/api/findings/{finding_id}")
    def api_get_finding(finding_id: str):
        f = store.get_finding(finding_id)
        if not f:
            return _err("Finding not found.", 404)
        f["rechecks"] = store.list_finding_rechecks(finding_id, limit=20)
        f["generated_at"] = utcnow()
        return {"finding": f}

    @app.post("/api/findings/{finding_id}/recheck")
    async def api_recheck_finding(request: Request, finding_id: str):
        body = _json_body(await request.body())
        try:
            out = await run_in_threadpool(recheck_finding, store, finding_id, body, current_actor.get())
            return {"ok": True, **out}
        except ServiceError as exc:
            return _refused(exc)

    # ------------------------------------------------------------- case Q&A
    @app.post("/api/cases/{case_id}/ask")
    async def api_ask_case(request: Request, case_id: str):
        body = await _typed(request, "case", case_id)
        try:
            out = await run_in_threadpool(ask_case, store, case_id, body, current_actor.get())
            return {"ok": True, **out}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/cases/{case_id}/qa")
    def api_case_qa(case_id: str):
        case = store.get_case(case_id)
        if not case:
            return _err("Case not found.", 404)
        qa = (case.get("data") or {}).get("qa") or []
        return {"case_id": case_id, "qa": qa, "count": len(qa), "all_clear": short_answer(store, case), "generated_at": utcnow()}

    # ------------------------------------------------------------- coverage
    @app.get("/api/cases/{case_id}/coverage")
    def api_case_coverage(case_id: str):
        try:
            return case_coverage(store, case_id)
        except ServiceError as exc:
            return _refused(exc)

    @app.put("/api/cases/{case_id}/coverage")
    async def api_put_case_coverage(request: Request, case_id: str):
        body = _json_body(await request.body())
        try:
            return {"ok": True, **set_case_coverage(store, case_id, body, current_actor.get())}
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/coverage")
    def api_workspace_coverage():
        return workspace_coverage(store)

    # ------------------------------------------------------------- templates
    @app.get("/api/templates")
    def api_list_templates(kind: str = ""):
        if kind and kind not in ("hunt", "incident"):
            return _err("kind must be 'hunt' or 'incident'.")
        rows = store.list_templates(kind=kind or None)
        return {"templates": rows, "count": len(rows), "generated_at": utcnow()}

    @app.get("/api/templates/{template_id}")
    def api_get_template(template_id: str):
        tpl = store.get_template(template_id)
        if not tpl:
            return _err("Template not found.", 404)
        return {"template": tpl, "generated_at": utcnow()}

    @app.post("/api/templates")
    async def api_create_template(request: Request):
        body = _json_body(await request.body())
        try:
            clean = validate_template_payload(body)
        except ServiceError as exc:
            return _refused(exc)
        clean["created_by"] = current_actor.get()
        tpl = store.add_template(clean)
        store.audit(current_actor.get(), "template.created", "template", tpl["id"], {"name": tpl["name"], "kind": tpl["kind"]})
        return {"ok": True, "template": tpl}

    @app.patch("/api/templates/{template_id}")
    async def api_update_template(request: Request, template_id: str):
        existing = store.get_template(template_id)
        if not existing:
            return _err("Template not found.", 404)
        if existing.get("builtin"):
            return _err("Built-in templates are read-only; create a custom template instead.", 400)
        body = _json_body(await request.body())
        try:
            clean = validate_template_payload(body, existing)
        except ServiceError as exc:
            return _refused(exc)
        updated = store.update_template(template_id, clean)
        store.audit(current_actor.get(), "template.updated", "template", template_id, {"name": clean["name"], "kind": clean["kind"]})
        return {"ok": True, "template": updated}

    @app.delete("/api/templates/{template_id}")
    def api_delete_template(template_id: str):
        existing = store.get_template(template_id)
        if not existing:
            return _err("Template not found.", 404)
        if existing.get("builtin"):
            return _err("Built-in templates cannot be deleted.", 400)
        store.delete_template(template_id)
        store.audit(current_actor.get(), "template.deleted", "template", template_id, {"name": existing["name"]})
        return {"ok": True}

    # ---------------------------------------------------------- the team's own secrets
    def _patterns(request: Request, work: Any) -> Any:
        if not request.state.may["patterns"]:
            return _err("Only an account with permission can see and change the team's own patterns.", 403)
        try:
            return work()
        except ServiceError as exc:
            return _refused(exc)

    @app.get("/api/secret-patterns")
    def api_secret_patterns(request: Request):
        return _patterns(request, lambda: {"patterns": team_secrets.listed(store), "limit": team_secrets.MAX, "kinds": team_secrets.KINDS})

    @app.post("/api/secret-patterns/check")
    async def api_check_secret_pattern(request: Request):
        body = _json_body(await request.body())
        return await run_in_threadpool(_patterns, request, lambda: team_secrets.check(store, body))

    @app.post("/api/secret-patterns")
    async def api_add_secret_pattern(request: Request):
        body, actor = _json_body(await request.body()), current_actor.get()
        return await run_in_threadpool(_patterns, request, lambda: team_secrets.add(store, body, actor))

    @app.delete("/api/secret-patterns/{pattern_id}")
    def api_remove_secret_pattern(request: Request, pattern_id: str):
        return _patterns(request, lambda: team_secrets.remove(store, pattern_id, current_actor.get()))

    # ---------------------------------------------------------- LLM records
    @app.get("/api/llm-records")
    def api_list_llm_records(request: Request, case_id: str = "", run_id: str = "", stage: str = "",
                             page_no: int = Query(1, alias="page"), page_size: int = 20):
        if not request.state.admin:
            return _err(RECORDS_ADMIN, 403)
        res = store.list_llm_records(case_id=case_id or None, run_id=run_id or None, stage=stage or None,
                                     page=page_no, page_size=page_size)
        res["enabled"] = bool(store.get_setting("llm_record_enabled", False))
        res["retention_days"] = store.get_setting("llm_record_retention_days", 30)
        res["generated_at"] = utcnow()
        return res

    @app.post("/api/llm-records/purge")
    def api_purge_llm_records():
        days = int(store.get_setting("llm_record_retention_days", 30) or 0)
        deleted = store.purge_llm_records(days)
        store.audit(current_actor.get(), "llm_records.purged", "llm_record", "", {"retention_days": days, "deleted": deleted})
        return {"ok": True, "deleted": deleted, "retention_days": days}

    @app.get("/api/llm-records/{record_id}")
    def api_get_llm_record(request: Request, record_id: str):
        if not request.state.admin:
            return _err(RECORDS_ADMIN, 403)
        rec = store.get_llm_record(record_id, decrypt=True)
        if not rec:
            return _err("LLM record not found.", 404)
        rec["generated_at"] = utcnow()
        return {"record": rec}

    @app.delete("/api/llm-records/{record_id}")
    def api_delete_llm_record(record_id: str):
        if not store.delete_llm_record(record_id):
            return _err("LLM record not found.", 404)
        store.audit(current_actor.get(), "llm_record.deleted", "llm_record", record_id, {})
        return {"ok": True, "deleted": record_id}

    # ---------------------------------------------------------- notifications
    @app.get("/api/notify/events")
    def api_notify_events():
        return {"events": NOTIFY_EVENTS, "all": "*", "enabled": bool(store.get_setting("notify_enabled", False))}

    @app.get("/api/notify/channels")
    def api_list_notify_channels(request: Request):
        rows = store.list_notify_channels()
        if not getattr(request.state, "admin", True):
            # Whoever knows such a URL can post to the channel.
            rows = [{**r, "url": "Only visible to admins"} for r in rows]
        return {"channels": rows, "count": len(rows), "enabled": bool(store.get_setting("notify_enabled", False)), "generated_at": utcnow()}

    @app.post("/api/notify/channels")
    async def api_add_notify_channel(request: Request):
        body = _json_body(await request.body())
        name = str(body.get("name") or "").strip()[:120]
        if not name:
            return _err("Channel name is required.")
        try:
            url = validate_notify_url(str(body.get("url") or ""))
            events = validate_notify_events(body.get("events") or [])
        except ValueError as exc:
            return _err(str(exc), 400)
        secret = str(body.get("secret") or "").strip() or None
        cid = store.add_notify_channel({"name": name, "url": url, "secret": secret, "events": events, "enabled": bool(body.get("enabled", True))})
        store.audit(current_actor.get(), "notify.channel.added", "notify_channel", str(cid), {"name": name, "events": events})
        return {"ok": True, "id": cid, "channel": store.get_notify_channel(cid)}

    @app.patch("/api/notify/channels/{channel_id}")
    async def api_update_notify_channel(request: Request, channel_id: int):
        existing = store.get_notify_channel(channel_id)
        if not existing:
            return _err("Notification channel not found.", 404)
        body = _json_body(await request.body())
        patch: dict[str, Any] = {}
        if "name" in body:
            name = str(body.get("name") or "").strip()[:120]
            if not name:
                return _err("Channel name cannot be empty.")
            patch["name"] = name
        if "url" in body:
            try:
                patch["url"] = validate_notify_url(str(body.get("url") or ""))
            except ValueError as exc:
                return _err(str(exc), 400)
        if body.get("events") is not None:
            try:
                patch["events"] = validate_notify_events(body.get("events") or [])
            except ValueError as exc:
                return _err(str(exc), 400)
        if body.get("enabled") is not None:
            patch["enabled"] = bool(body.get("enabled"))
        if body.get("secret"):
            patch["secret"] = str(body["secret"])
        if body.get("clear_secret"):
            patch["clear_secret"] = True
        updated = store.update_notify_channel(channel_id, patch)
        store.audit(current_actor.get(), "notify.channel.updated", "notify_channel", str(channel_id), {"name": (updated or {}).get("name")})
        return {"ok": True, "channel": updated}

    @app.delete("/api/notify/channels/{channel_id}")
    def api_delete_notify_channel(channel_id: int):
        if not store.delete_notify_channel(channel_id):
            return _err("Notification channel not found.", 404)
        store.audit(current_actor.get(), "notify.channel.deleted", "notify_channel", str(channel_id), {})
        return {"ok": True}

    @app.post("/api/notify/channels/{channel_id}/test")
    def api_test_notify_channel(channel_id: int):
        channel = store.get_notify_channel(channel_id)
        if not channel:
            return _err("Notification channel not found.", 404)
        if not channel.get("enabled"):
            return _err(NOTIFY_BLOCK_REASONS["channel_disabled"], 409, "channel_disabled")
        delivery = notify_send_test(store, channel_id)
        store.audit(current_actor.get(), "notify.channel.tested", "notify_channel", str(channel_id), {"status": (delivery or {}).get("status")})
        return {"ok": bool(delivery and delivery.get("status") == "delivered"), "delivery": delivery}

    @app.get("/api/notify/deliveries")
    def api_list_notify_deliveries(limit: int = 100, channel_id: int | None = None):
        rows = store.list_notify_deliveries(limit=limit, channel_id=channel_id)
        channels = {int(c["id"]): c for c in store.list_notify_channels(include_secret=True)}
        out = []
        for row in rows:
            channel = channels.get(int(row.get("channel_id") or 0))
            retry_block = notify_retry_block(store, row, channel)
            resend_block = notify_delivery_block(store, channel, str(row.get("event") or ""))
            out.append({
                **row,
                "retry_allowed": retry_block is None,
                "retry_code": retry_block or "",
                "retry_reason": NOTIFY_BLOCK_REASONS.get(retry_block or "", ""),
                "resend_allowed": resend_block is None,
                "resend_code": resend_block or "",
                "resend_reason": NOTIFY_BLOCK_REASONS.get(resend_block or "", ""),
            })
        return {"deliveries": out, "count": len(out), "generated_at": utcnow()}

    @app.post("/api/notify/deliveries/{delivery_id}/retry")
    def api_retry_notify_delivery(delivery_id: str):
        updated, error = retry_delivery(store, delivery_id)
        if error == "not_found":
            return _err("Delivery not found.", 404)
        if error:
            store.audit(current_actor.get(), "notify.delivery.retry_blocked", "notify_delivery", delivery_id, {"code": error})
            return JSONResponse({"error": NOTIFY_BLOCK_REASONS.get(error, error), "code": error}, status_code=409)
        store.audit(current_actor.get(), "notify.delivery.retried", "notify_delivery", delivery_id, {"status": (updated or {}).get("status")})
        return {"ok": bool(updated and updated.get("status") == "delivered"), "delivery": updated}

    @app.post("/api/notify/deliveries/{delivery_id}/resend")
    def api_resend_notify_delivery(delivery_id: str):
        updated, error = notify_resend_delivery(store, delivery_id)
        if error == "not_found":
            return _err("Delivery not found.", 404)
        if error:
            return JSONResponse({"error": NOTIFY_BLOCK_REASONS.get(error, error), "code": error}, status_code=409)
        store.audit(current_actor.get(), "notify.delivery.resent", "notify_delivery", delivery_id,
                    {"new_delivery_id": (updated or {}).get("id"), "status": (updated or {}).get("status")})
        return {"ok": bool(updated and updated.get("status") == "delivered"), "delivery": updated, "source_delivery_id": delivery_id}

    # =====================================================================================
    # Error handlers
    # =====================================================================================
    @app.exception_handler(400)
    async def bad_request_handler(request: Request, exc):
        return JSONResponse({"error": str(getattr(exc, "detail", "") or "Bad request")}, status_code=400)

    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "Not found"}, status_code=404)
        return templates.TemplateResponse(request, "not_found.html", base_ctx(request, message="Page not found."), status_code=404)

    if resumable:
        run_manager.resume_all(resumable)
    return app


# Module-level app for `uvicorn app.main:app`
app = create_app()
