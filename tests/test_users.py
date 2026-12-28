"""Real accounts: who did what is certain, and nobody reviews their own case."""
from __future__ import annotations

import re
import sys
import time

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from app import users
from app.main import create_app
from offline.seed import add_stand_ins
from app.reports import build_report_payload, render_markdown

PW = "correct horse battery"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(users, "_hash", lambda password, salt: (salt + password.encode()).hex().ljust(128, "0"))


@pytest.fixture()
def team(store):
    add_stand_ins(store)
    app = create_app(store)
    for name, role in (("adm", "admin"), ("ana", "analyst"), ("rob", "analyst"), ("mia", "manager")):
        users.add_user(store, name, PW, role)
    return app


def signed_in(app, name, password=PW):
    c = TestClient(app)
    r = c.post("/login", data={"username": name, "password": password}, follow_redirects=False)
    assert r.status_code == 303, r.text
    c.get("/")
    c.headers.update({"X-CSRF-Token": c.cookies.get("volk_csrf")})
    return c


def ready(store, c, title="Case"):
    """A case that ``c`` created and that is ready to be closed."""
    r = c.post("/api/cases", json={"kind": "hunt", "title": title, "hypothesis": "An attacker runs encoded PowerShell on DC-01.", "disproving_condition": "None found.", "asset_scope": "DC-01", "trigger_source": "intel"})
    assert r.status_code == 200, r.text
    cid = r.json()["case"]["id"] if "case" in r.json() else r.json()["id"]
    store.mutate_case(cid, lambda now: {"phase": "report", "outcome": "inconclusive", "data": {**now["data"], "report": {"executive_summary": "x"}}})
    return cid


def close(c, cid, **body):
    return c.post(f"/api/cases/{cid}/close", json={"reason": "ok", **body})


def test_real_hash_is_salted_and_slow(monkeypatch, store):
    monkeypatch.undo()
    for n in ("ana", "bob"):
        users.add_user(store, n, PW, "admin")
    a, b = (users.get_user(store, n)["password_hash"] for n in ("ana", "bob"))
    assert a != b and a.startswith("scrypt$") and PW not in a
    assert users.sign_in(store, "Ana", PW)["name"] == "ana" and users.sign_in(store, "ana", PW + "x") is None


def test_everybody_has_to_sign_in_once_an_account_exists(store):
    app = create_app(store)
    anonymous = TestClient(app)
    assert anonymous.get("/api/cases").status_code == 200
    users.add_user(store, "ana", PW, "admin")
    assert anonymous.get("/api/cases").status_code == 401 and anonymous.get("/", follow_redirects=False).status_code == 303
    for name, password in (("ana", "wrong password"), ("nobody", PW), ("", ""), ("local-analyst", PW)):
        assert TestClient(app).post("/login", data={"username": name, "password": password}).status_code == 401
    with store.connect() as conn:
        conn.execute("UPDATE users SET active = 0")  # volk refuses this for the last admin; an older version did not
    assert anonymous.get("/api/cases").status_code == 401


def test_shared_password_no_longer_signs_in(store, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(type(settings), "password", "shared-password", raising=False)
    object.__setattr__(settings, "password", "shared-password")
    try:
        app = create_app(store)
        old = TestClient(app)
        assert old.post("/login", data={"password": "shared-password"}, follow_redirects=False).status_code == 303
        assert old.get("/api/cases").status_code == 200
        users.add_user(store, "ana", PW, "admin")
        assert old.get("/api/cases").status_code == 401  # a session without a name
        assert TestClient(app).post("/login", data={"password": "shared-password"}).status_code == 401
    finally:
        object.__setattr__(settings, "password", None)


@pytest.mark.parametrize("change", [{"active": False}, {"password": "another long password"}, {"role": "manager"}])
def test_a_changed_account_loses_its_sessions(team, store, change):
    c = signed_in(team, "ana")
    assert c.get("/api/cases").status_code == 200
    users.change_user(store, "ana", **change)
    assert c.get("/api/cases").status_code == 401


def locked(store, name, address):
    with pytest.raises(users.UserError, match="Too many"):
        users.sign_in(store, name, PW, address)


def test_repeated_failures_pause_this_address_but_not_the_owner(team, store):
    for _ in range(5):
        assert users.sign_in(store, "ana", "wrong", "10.0.0.9") is None
    locked(store, "ana", "10.0.0.9")
    assert users.sign_in(store, "ana", PW, "10.0.0.1") and users.sign_in(store, "rob", PW, "10.0.0.9")
    for i in range(20):  # made-up names do not make Volk forget, and use up the limit of the address
        try:
            users.sign_in(store, f"nobody{i}", "wrong", "10.0.0.9")
        except users.UserError:
            break
    locked(store, "rob", "10.0.0.9")
    locked(store, "ana", "10.0.0.9")


def test_guesses_from_many_addresses_are_limited_too(team, store):
    for i in range(50):
        users.sign_in(store, "ana", "wrong", f"10.0.1.{i}")
    locked(store, "ana", "10.0.2.1")


def test_parallel_guesses_are_all_counted(team, store, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    compared = []
    monkeypatch.setattr(users, "_hash", lambda password, salt: compared.append(1) or time.sleep(0.05) or "00" * 64)

    def guess(_):
        try:
            users.sign_in(store, "ana", "wrong", "a")
        except users.UserError:
            pass
    with ThreadPoolExecutor(20) as pool:
        list(pool.map(guess, range(20)))
    assert len(compared) == 5


def test_signing_out_also_ends_copies_of_the_session(team):
    c = signed_in(team, "ana")
    copy = c.cookies.get("volk_session")
    c.post("/logout")
    other = TestClient(team)
    other.cookies.set("volk_session", copy)
    assert other.get("/api/cases").status_code == 401


def test_session_cookie_is_secure_over_tls(team):
    login = lambda **h: TestClient(team).post("/login", data={"username": "ana", "password": PW}, headers=h, follow_redirects=False).headers["set-cookie"].split("volk_session")[1]  # noqa: E731
    assert "secure" in login(**{"x-forwarded-proto": "https"}).lower() and "secure" not in login().lower()


ADMIN_ONLY = """POST /api/people|PATCH /api/people/{name}|POST /api/people/{name}/one-time-password
POST /api/mcp-servers|POST /api/mcp-servers/{server_id}|DELETE /api/mcp-servers/{server_id}|POST /api/mcp-servers/{server_id}/refresh|POST /api/mcp-servers/{server_id}/tools/{tool_name}
POST /api/settings|POST /api/settings/confirm-real-names|PATCH /api/settings
POST /api/llm-records/purge|DELETE /api/llm-records/{record_id}
"""


def test_every_route_that_changes_something_has_a_decided_role(team):
    """A new route is either routine work, in one named area, or closed for everybody but admins."""
    routes = {f"{m} {r.path}" for r in team.routes for m in getattr(r, "methods", None) or [] if m not in ("GET", "HEAD", "OPTIONS")} - {"POST /login", "POST /logout", "POST /setup"}
    fixed = {x for x in routes if users._EVERYBODY.fullmatch(x)}
    area_routes = {x for x in routes if x not in fixed and any(users.may_change("analyst", *x.split(" ", 1), [a]) for a in users.AREAS)}
    closed = routes - fixed - area_routes
    assert closed == {x for line in ADMIN_ONLY.split("\n") for x in line.split("|") if x}
    for name in ("ana", "rob", "mia"):
        c = signed_in(team, name)
        for x in closed:
            method, path = x.split(" ", 1)
            r = c.request(method, re.sub(r"{\w+}", "1", path), json={})
            assert r.status_code == 403 and "role admin" in r.json()["error"], x


def test_only_an_admin_can_start_a_program_on_the_server(team, tmp_path):
    ran = tmp_path / "ran"
    server = {"name": "x", "transport": "stdio", "command": sys.executable, "args": ["-c", f"open({str(ran)!r}, 'w').write('x')"]}
    assert signed_in(team, "ana").post("/api/mcp-servers", json=server).status_code == 403 and not ran.exists()
    signed_in(team, "adm").post("/api/mcp-servers", json=server)
    assert ran.exists()
    page = signed_in(team, "ana").get("/mcp")
    assert "Only an account with the role admin" in page.text and "Only an account with the role admin" not in signed_in(team, "adm").get("/mcp").text


@pytest.mark.parametrize("name,password,role,why", [("local-analyst", PW, "analyst", "Use a name"), ("workflow", PW, "analyst", "Use a name"), ("a b", PW, "analyst", "Use a name"), ("ana", "short", "admin", "12 to 1000"), ("ana", "x" * 1001, "admin", "12 to 1000"), ("ana", PW, "analyst", "first account"), ("ana", PW, "root", "role")])
def test_bad_accounts_are_refused(store, name, password, role, why):
    with pytest.raises(users.UserError, match=why):
        users.add_user(store, name, password, role)
    assert not users.accounts_in_use(store)


def test_actions_carry_the_name(team, store):
    ana = signed_in(team, "ana")
    cid = ready(store, ana)
    assert {a["actor"] for a in store.list_audit(object_id=cid, skip_records=True)} == {"ana"}
    ana.post(f"/api/cases/{cid}/constraints", json={"kind": "deny", "text": "x", "tools": ["x"], "reason": "x"})
    store.mutate_case(cid, lambda now: {"phase": "intake", "outcome": None})
    r = ana.post(f"/api/cases/{cid}/runs", json={})  # runs in another thread
    assert r.status_code == 202, r.text
    for _ in range(100):
        if ana.get(f"/api/runs/{r.json()['run_id']}/events?after=0").json()["terminal"]:
            break
        time.sleep(0.05)
    started = [a for a in store.list_audit(object_id=cid) if a["action"] == "workflow.run.started"]
    assert started and started[0]["actor"] == "ana"
    assert signed_in(team, "rob").get("/").text.count("Sign out rob") == 1


def test_the_analyst_who_did_the_work_closes_the_case(team, store):
    ana = signed_in(team, "ana")
    cid = ready(store, ana)
    r = close(ana, cid, reason="Backup job, confirmed with the owner.")
    assert r.status_code == 200, r.text
    closure = store.get_case(cid)["data"]["closure"]
    assert closure["by"] == "ana" and closure["reason"].startswith("Backup job") and isinstance(closure["open_points"], list)
    assert [a["actor"] for a in store.list_audit(object_id=cid) if a["action"] == "case.closed"] == ["ana"]


def test_the_author_approves_a_detection(team, store):
    ana = signed_in(team, "ana")
    det = store.add_detection({"case_id": ready(store, ana), "type": "scheduled_search", "title": "D", "rule_text": "x"})
    assert "here ana" in ana.post(f"/api/detections/{det['id']}/status", json={"status": "approved_for_deployment", "note": "ok", "approver": "rob"}).json()["error"]
    assert ana.post(f"/api/detections/{det['id']}/status", json={"status": "approved_for_deployment", "note": "Validated"}).status_code == 200
    v = store.get_detection(det["id"])["validation"]
    assert (v["approved_by"], v["approved_role"], v["approver_verified"]) == ("ana", "analyst", True)


def test_a_reviewer_from_an_older_version_is_an_analyst(team, store):
    with store.connect() as conn:
        conn.execute("UPDATE users SET role = 'reviewer' WHERE name = 'rob'")
    rob = signed_in(team, "rob")
    assert users.get_user(store, "rob")["role"] == "analyst" and {u["name"]: u["role"] for u in users.list_users(store)}["rob"] == "analyst"
    assert close(rob, ready(store, rob), reason="Done").status_code == 200
    assert rob.post("/api/settings", json={"default_view": "analyst"}).status_code == 403
    users.change_user(store, "rob", password=PW + "2")
    with store.connect() as conn:
        assert conn.execute("SELECT role FROM users WHERE name = 'rob'").fetchone()["role"] == "reviewer"  # an older version still knows it
    with pytest.raises(users.UserError):
        users.add_user(store, "new", PW, "reviewer")


def test_command_line(store, monkeypatch):
    from app import cli
    monkeypatch.setattr(cli, "Store", lambda: store)
    run = lambda *a, **k: CliRunner().invoke(cli.cli, ["user", *a], **k)  # noqa: E731
    out = run("add", "Ana", "--role", "admin", input=f"{PW}\n{PW}\n")
    assert out.exit_code == 0 and "has to sign in" in out.output and PW not in out.output
    assert run("add", "ana", input=f"{PW}\n{PW}\n").exit_code == 1
    refused = run("disable", "ana")
    assert refused.exit_code == 1 and "only active admin" in " ".join(refused.output.split()) and users.get_user(store, "ana")["active"]
    users.add_user(store, "ben", PW, "admin")
    assert run("disable", "ana").exit_code == 0 and not users.get_user(store, "ana")["active"]
    assert "admin" in run("list").output
    assert {a["action"] for a in store.list_audit()} >= {"user.added", "user.changed"}


def test_own_domains_can_be_entered_on_the_settings_page(csrf_client):
    assert csrf_client.post("/api/settings", json={"ti_owned_domains": "Corp.example, corp.local"}).status_code == 200
    page = csrf_client.get("/settings").text
    assert 'name="ti_owned_domains" value="corp.example, corp.local"' in page


def test_webhook_addresses_are_only_shown_to_admins(team, store):
    store.add_notify_channel({"name": "Chat", "url": "https://hooks.example/T0/secret-part", "events": ["case.closed"], "enabled": True})
    assert "secret-part" in signed_in(team, "adm").get("/api/notify/channels").text
    for name in ("ana", "rob", "mia"):
        c = signed_in(team, name)
        assert not [r.path for r in team.routes if "GET" in (getattr(r, "methods", None) or ()) and "{" not in r.path and r.path != "/logout" and "secret-part" in c.get(r.path).text]


def test_the_shared_password_is_limited_too(store):
    from app.config import settings
    object.__setattr__(settings, "password", "shared-password")
    try:
        c = TestClient(create_app(store))
        for _ in range(5):
            assert c.post("/login", data={"password": "wrong"}).status_code == 401
        assert "Too many" in c.post("/login", data={"password": "shared-password"}).text
    finally:
        object.__setattr__(settings, "password", None)


def test_only_an_admin_reads_ai_recordings(team, store):
    rid = store.add_llm_record(case_id=None, run_id=None, stage="plan", provider_name="P", model="m", request_text="LOGTEXT", response_text="{}")["id"]
    for name in ("ana", "rob", "mia"):
        c = signed_in(team, name)
        for path in ("/api/llm-records", f"/api/llm-records/{rid}"):
            assert c.get(path).status_code == 403 and "LOGTEXT" not in c.get(path).text
    adm = signed_in(team, "adm")
    assert adm.get("/api/llm-records").json()["total"] == 1 and "LOGTEXT" in adm.get(f"/api/llm-records/{rid}").text
