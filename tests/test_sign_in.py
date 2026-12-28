"""The first account, signing in, one-time passwords and people. Nothing answers before somebody has signed in."""
from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app import first_start, users
from app.main import create_app

pytestmark = pytest.mark.real_setup
PW, NEW = "correct horse battery", "another long password"
LOCAL = {"base_url": "http://127.0.0.1:8765", "client": ("127.0.0.1", 50000), "follow_redirects": False}
ORIGIN = {"Origin": "http://127.0.0.1:8765"}
FORM = {"name": "ana", "password": PW, "password_again": PW}


@pytest.fixture
def app(store, monkeypatch):
    monkeypatch.delenv("VOLK_ALLOWED_HOSTS", raising=False)
    monkeypatch.setattr(first_start, "listening_on", "127.0.0.1")
    return create_app(store)


def browser(app, name="", password=PW, **options):
    c = TestClient(app, **{**LOCAL, **options})
    c.headers.update(ORIGIN)
    if name:
        assert c.post("/login", data={"username": name, "password": password}).status_code == 303
        c.get("/login")
        c.headers["X-CSRF-Token"] = c.cookies.get("volk_csrf")
    return c


@pytest.fixture
def admin(app):
    c = browser(app)
    assert c.post("/setup", data=FORM).status_code == 303
    c.get("/")
    c.headers["X-CSRF-Token"] = c.cookies.get("volk_csrf")
    return c


def test_first_start(app, store, admin):
    assert users.get_user(store, "ana")["role"] == "admin" and admin.get("/").status_code == 200
    assert browser(app).get("/setup").headers["location"] == "/"
    late = browser(app).post("/setup", data={**FORM, "name": "eve"})
    assert users.get_user(store, "eve") is None and late.status_code == 303 and "volk_session" not in late.cookies


def every_get(app):
    return sorted({r.path for r in app.routes if "GET" in (getattr(r, "methods", None) or ())})


def test_nothing_answers_before_the_first_account(app):
    c = browser(app)
    for path in every_get(app):
        r = c.get(re.sub(r"\{[^}]+\}", "1", path))
        if path in ("/setup", "/healthz", "/readyz"):
            assert r.status_code == 200, path
        elif path.startswith("/api/"):
            assert r.status_code == 401 and r.json()["code"] == "setup", path
        else:
            assert r.status_code == 303 and r.headers["location"] == "/setup", path
    assert c.post("/api/cases", json={}).status_code == 401 and c.post("/login", data={"password": "x"}).headers["location"] == "/setup"


def test_nothing_answers_without_a_session(app, admin):
    c = browser(app)
    for path in every_get(app):
        r = c.get(re.sub(r"\{[^}]+\}", "1", path))
        if path.startswith("/api/"):
            assert r.status_code == 401 and r.json()["code"] == "sign_in", path
        elif path not in ("/login", "/healthz", "/readyz"):
            assert r.status_code == 303 and (r.headers["location"].startswith("/login") or path == "/setup"), path


@pytest.mark.parametrize("change", ["proxy_header", "allowed_hosts", "open_address", "unknown_address", "other_computer", "origin", "no_origin"])
def test_each_doubt_alone_asks_for_the_code(app, store, monkeypatch, change):
    options, headers = {}, dict(ORIGIN)
    if change == "allowed_hosts":
        monkeypatch.setenv("VOLK_ALLOWED_HOSTS", "volk.example.com")
    if change in ("open_address", "unknown_address"):
        monkeypatch.setattr(first_start, "listening_on", "0.0.0.0" if change == "open_address" else None)
    if change == "other_computer":
        options["client"] = ("192.168.1.20", 50000)
    c = TestClient(app, **{**LOCAL, **options})
    if change == "proxy_header":
        headers["X-Forwarded-For"] = "10.0.0.1"
    if change == "no_origin":
        headers = {}
    if change == "origin":
        monkeypatch.setattr("app.main.origin_allowed", lambda *a: True)
        headers["Origin"] = "https://volk.example.com"
    r = c.post("/setup", data=FORM, headers=headers)
    assert r.status_code == 403 and "setup code" in r.text.lower() and not users.accounts_in_use(store)
    assert c.post("/setup", data={**FORM, "code": app.state.setup_code.text.upper()}, headers=headers).status_code == 303
    assert users.accounts_in_use(store)


def test_page_shows_the_field_for_the_code_only_when_it_is_needed(app, monkeypatch):
    assert 'name="code"' not in browser(app).get("/setup").text
    monkeypatch.setattr(first_start, "listening_on", "0.0.0.0")
    assert 'name="code"' in browser(app).get("/setup").text


def test_wrong_codes_slow_down_one_address_only(app, monkeypatch, store):
    monkeypatch.setattr(first_start, "listening_on", "0.0.0.0")
    stranger, owner = browser(app, client=("203.0.113.9", 1)), browser(app)
    codes = [stranger.post("/setup", data={**FORM, "code": "0000"}).status_code for _ in range(8)]
    assert codes[:5] == [403] * 5 and 429 in codes and app.state.setup_code.wait("203.0.113.9") <= 60
    assert owner.post("/setup", data={**FORM, "code": app.state.setup_code.text}).status_code == 303


def test_two_setups_at_once_one_wins(app, store):
    gate = threading.Barrier(6)

    def go(i):
        c = browser(app)
        gate.wait()
        return c.post("/setup", data={**FORM, "name": f"user{i}"}).headers.get("location")
    with ThreadPoolExecutor(6) as pool:
        got = list(pool.map(go, range(6)))
    assert got.count("/") == 1 and len(users.list_users(store)) == 1


@pytest.mark.parametrize("change,words", [({"password_again": "x"}, "not the same"), ({"password": "short", "password_again": "short"}, "12 to"), ({"name": "admin user"}, "Use a name"), ({"name": "volk"}, "Use a name")])
def test_setup_refuses_and_keeps_the_name(app, store, change, words):
    r = browser(app).post("/setup", data={**FORM, **change})
    assert r.status_code == 400 and words in r.text and not users.accounts_in_use(store) and PW not in r.text


def test_code_and_passwords_are_written_nowhere(app, store, admin, capsys):
    made = admin.post("/api/people", json={"name": "ben"}).json()
    everything = json.dumps(store.list_audit()) + "\n".join(store_text(store))
    for secret in (app.state.setup_code.text, PW, made["one_time_password"]):
        assert secret not in everything


def store_text(store):
    with store.connect() as conn:
        for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            yield from (str(tuple(r)) for r in conn.execute(f'SELECT * FROM "{table}"').fetchall())


def test_one_time_password_opens_only_the_page_to_change_it(app, store, admin):
    made = admin.post("/api/people", json={"name": "Ben", "role": "analyst"}).json()
    assert re.fullmatch(r"(?:[a-z2-9]{5}-){3}[a-z2-9]{5}", made["one_time_password"]) and made["expires_at"]
    ben = browser(app, "ben", made["one_time_password"])
    assert ben.get("/").headers["location"] == "/password" and ben.get("/password").status_code == 200
    for method, path in (("GET", "/api/cases"), ("POST", "/api/cases"), ("GET", "/api/people")):
        r = ben.request(method, path, json={})
        assert r.status_code == 403 and r.json()["code"] == "must_change", path
    assert ben.post("/api/account/password", json={"new": made["one_time_password"]}).status_code == 400
    assert ben.post("/api/account/password", json={"new": NEW}).status_code == 200
    assert ben.get("/").status_code == 200 and browser(app, "ben", NEW).get("/").status_code == 200
    assert browser(app).post("/login", data={"username": "ben", "password": made["one_time_password"]}).status_code == 401


def test_one_time_password_expires_and_is_replaced(app, store, admin):
    first = admin.post("/api/people", json={"name": "ben"}).json()["one_time_password"]
    second = admin.post("/api/people/ben/one-time-password", json={}).json()["one_time_password"]
    assert first != second and not users.sign_in(store, "ben", first) and users.sign_in(store, "ben", second)
    with store.connect() as conn:
        conn.execute("UPDATE users SET one_time_until = '2020-01-01T00:00:00+00:00' WHERE name = 'ben'")
    with pytest.raises(users.OneTimeExpired):
        users.sign_in(store, "ben", second)


def test_the_last_admin_stays(app, store, admin):
    for body in ({"active": False}, {"role": "analyst"}):
        r = admin.patch("/api/people/ana", json=body)
        assert r.status_code == 400 and "only active admin" in r.json()["error"]
    with pytest.raises(users.UserError):
        users.change_user(store, "ana", active=False)  # also from the command line
    assert admin.get("/api/people").json()["people"][0]["last_admin"] is True
    users.add_user(store, "ben", PW, "admin")
    gate = threading.Barrier(2)

    def leave(name):
        gate.wait()
        try:
            users.change_user(store, name, role="analyst")
        except users.UserError:
            return False
        return True
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(leave, ("ana", "ben"))) == [False, True]


def test_only_admins_manage_people(app, store, admin):
    users.add_user(store, "ben", PW)
    ben = browser(app, "ben")
    assert ben.get("/api/people").status_code == 403 and ben.post("/api/people", json={"name": "x1"}).status_code == 403
    assert ben.patch("/api/people/ben", json={"role": "admin"}).status_code == 403 and ben.post("/api/people/ana/one-time-password", json={}).status_code == 403
    assert admin.patch("/api/people/ben", json={"active": "no"}).status_code == 400
    assert admin.patch("/api/people/ben", json={"active": False}).status_code == 200 and ben.get("/api/cases").status_code == 401
    assert [a["actor"] for a in store.list_audit() if a["action"] == "user.changed"] == ["ana"]


def test_own_password_needs_the_present_one(app, admin):
    assert admin.post("/api/account/password", json={"current": "wrong", "new": NEW}).json()["code"] == "wrong"
    other = browser(app, "ana")
    assert admin.post("/api/account/password", json={"current": PW, "new": NEW}).status_code == 200
    assert admin.get("/").status_code == 200 and other.get("/api/cases").status_code == 401  # other sessions end


def test_sign_in_again_without_leaving_the_page(app, store, admin):
    users.sign_out(store, "ana")
    assert admin.get("/api/cases").json()["code"] == "sign_in"
    assert admin.post("/api/session", json={"name": "ana", "password": "wrong"}).json()["code"] == "wrong"
    assert admin.post("/api/session", json={"name": "nobody", "password": PW}).json() == {"error": "Wrong name or password.", "code": "wrong"}
    r = admin.post("/api/session", json={"name": "ana", "password": PW})
    assert r.json()["name"] == "ana" and r.json()["csrf_token"] != admin.headers["X-CSRF-Token"]
    admin.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    assert admin.post("/api/account/sign-out-everywhere", json={}).status_code == 200 and admin.get("/api/cases").status_code == 401
    for _ in range(6):
        r = admin.post("/api/session", json={"name": "ana", "password": "wrong"})
    assert r.status_code == 429 and r.json()["code"] == "too_many_attempts"


def test_signing_out_needs_a_post_from_this_site(admin):
    assert admin.get("/logout").status_code == 405 and admin.get("/").status_code == 200
    assert admin.post("/logout", headers={"Origin": "https://evil.example"}).status_code == 403
    assert admin.post("/logout").headers["location"] == "/login" and admin.get("/").status_code == 303


def test_a_shared_password_leads_to_the_first_account(store, monkeypatch):
    from app.config import settings
    object.__setattr__(settings, "password", "shared secret") if settings.__dataclass_params__.frozen else monkeypatch.setattr(settings, "password", "shared secret")
    try:
        monkeypatch.delenv("VOLK_ALLOWED_HOSTS", raising=False)
        app = create_app(store)
        c = browser(app)
        assert c.get("/setup").status_code == 303 and c.post("/setup", data=FORM).status_code == 303 and not users.accounts_in_use(store)  # not without the password
        assert c.post("/login", data={"password": "shared secret"}).status_code == 303 and c.get("/").status_code == 200
        assert "stops working" in c.get("/setup").text
        assert c.post("/setup", data=FORM).headers["location"] == "/" and users.accounts_in_use(store)
        assert browser(app).post("/login", data={"password": "shared secret"}).status_code == 401
    finally:
        object.__setattr__(settings, "password", None)


def test_work_from_before_the_first_account_stays(store, monkeypatch):
    cid = store.create_case("hunt", "Before", {"hypothesis": "x"}, phase="intake")["id"]
    store.audit("local-analyst", "case.created", "case", cid, {})
    monkeypatch.delenv("VOLK_ALLOWED_HOSTS", raising=False)
    monkeypatch.setattr(first_start, "listening_on", "127.0.0.1")
    c = browser(create_app(store))
    c.post("/setup", data=FORM)
    assert "Before" in c.get(f"/hunts/{cid}").text and store.list_audit(object_id=cid)[0]["actor"] == "local-analyst" and store.verify_audit()["ok"]


@pytest.mark.parametrize("origin", ["http://127.0.0.1:8787", "http://localhost:8765", "https://127.0.0.1:8765", "http://127.0.0.1"])
def test_a_page_of_another_local_program_cannot_set_volk_up(app, store, origin):
    r = browser(app).post("/setup", data=FORM, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 403 and 'name="code"' in r.text and not users.accounts_in_use(store)


def test_an_older_version_does_not_accept_a_one_time_password(app, store, admin):
    """Versions before this one only look at password_hash and know no expiry."""
    def old_version_accepts(password):
        _, salt, expected = users.get_user(store, "ben")["password_hash"].split("$")
        return users._hash(password, bytes.fromhex(salt)) == expected
    first = admin.post("/api/people", json={"name": "ben"}).json()["one_time_password"]
    assert not old_version_accepts(first)
    ben = browser(app, "ben", first)
    assert ben.post("/api/account/password", json={"new": NEW}).status_code == 200 and old_version_accepts(NEW)
    again = admin.post("/api/people/ben/one-time-password", json={}).json()["one_time_password"]
    assert not old_version_accepts(again) and not old_version_accepts(NEW)
    admin.patch("/api/people/ben", json={"role": "manager"})
    assert users.sign_in(store, "ben", again)["must_change"]


def test_a_session_ends_with_its_one_time_password(app, store, admin):
    ben = browser(app, "ben", admin.post("/api/people", json={"name": "ben"}).json()["one_time_password"])
    with store.connect() as conn:
        conn.execute("UPDATE users SET one_time_until = '2020-01-01T00:00:00+00:00' WHERE name = 'ben'")
    r = ben.post("/api/account/password", json={"new": NEW})
    assert r.status_code == 401 and r.json()["code"] == "sign_in" and not users.sign_in(store, "ben", NEW)
    assert ben.get("/password").headers["location"].startswith("/login")


def test_an_empty_role_is_refused(store, admin):
    users.add_user(store, "ben", PW)
    assert admin.patch("/api/people/ben", json={"role": None}).status_code == 400


def test_a_password_set_in_an_older_version_replaces_the_one_time_password(app, store, admin):
    """Back to the older version, "volk user password ben" there, forward again. That version writes only password_hash and epoch."""
    once = admin.post("/api/people", json={"name": "ben"}).json()["one_time_password"]
    with store.connect() as conn:
        conn.execute("UPDATE users SET password_hash = ?, epoch = 'x' WHERE name = 'ben'", (users._checked(NEW),))
    assert users.sign_in(store, "ben", NEW) and not users.sign_in(store, "ben", once)
    assert not next(p for p in admin.get("/api/people").json()["people"] if p["name"] == "ben")["must_change"]
    assert browser(app, "ben", NEW).get("/").status_code == 200
    admin.patch("/api/people/ben", json={"role": "manager"})
    assert users.sign_in(store, "ben", NEW)


def test_a_wrong_password_keeps_the_typed_name(app, admin):
    r = browser(app).post("/login", data={"username": 'ana"><script>', "password": "wrong"})
    assert r.status_code == 401 and 'value="ana&#34;&gt;&lt;script&gt;"' in r.text and "wrong" not in r.text.split("<form", 1)[1].lower()


def test_an_old_token_has_its_own_code(admin):
    r = admin.post("/api/cases", json={}, headers={"X-CSRF-Token": "old"})
    assert r.status_code == 403 and r.json()["code"] == "csrf"


def test_no_page_or_answer_is_kept_by_the_browser(app, admin):
    """Otherwise the Back button shows the last case to the next person on a shared computer, after signing out."""
    for path in ("/", "/settings", "/api/cases", "/api/people", "/password"):
        assert admin.get(path).headers["cache-control"] == "no-store", path
    out = browser(app)
    assert out.get("/").headers["cache-control"] == "no-store" and out.get("/login").headers["cache-control"] == "no-store" and out.get("/api/cases").headers["cache-control"] == "no-store"
    assert out.get("/static/app.css").headers.get("cache-control") != "no-store"  # holds no data


def test_an_expired_one_time_password_says_so_but_only_to_who_knows_it(app, store, admin):
    once = admin.post("/api/people", json={"name": "ben"}).json()["one_time_password"]
    with store.connect() as conn:
        conn.execute("UPDATE users SET one_time_until = '2020-01-01T00:00:00+00:00' WHERE name = 'ben'")
    page = lambda password: browser(app).post("/login", data={"username": "ben", "password": password})  # noqa: E731
    assert page(once).status_code == 401 and "has expired. Ask an admin for a new one." in page(once).text and "volk_session" not in page(once).cookies
    assert "Wrong name or password." in page("wrong").text and "expired" not in page("wrong").text
    r = admin.post("/api/session", json={"name": "ben", "password": once})
    assert r.status_code == 401 and r.json()["code"] == "expired"
    admin.patch("/api/people/ben", json={"active": False})
    assert "Wrong name or password." in page(once).text
