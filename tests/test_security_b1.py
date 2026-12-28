"""Block B1 regression tests: Host allowlist (421) and Origin checks on state-changing requests."""
from __future__ import annotations

from app.security import allowed_hostnames, host_allowed, normalize_host, origin_allowed


def test_host_parsing_and_allowlist_helpers(monkeypatch):
    assert normalize_host("LocalHost:8765") == "localhost"
    assert normalize_host("[::1]:8765") == "::1"
    assert normalize_host("127.0.0.1:8765") == "127.0.0.1"
    assert normalize_host("evil.com@localhost") is None
    assert normalize_host("localhost/path") is None
    assert normalize_host("host:notaport") is None
    assert normalize_host("") is None
    hosts = allowed_hostnames("192.168.10.5", "")
    assert {"localhost", "127.0.0.1", "::1", "192.168.10.5"} <= hosts
    hosts2 = allowed_hostnames("127.0.0.1", "volk.internal, *.ignored, 10.0.0.8:8765")
    assert "volk.internal" in hosts2 and "10.0.0.8" in hosts2 and "*.ignored" not in hosts2
    assert host_allowed("VOLK.internal:1234", hosts2)
    assert not host_allowed("evil.example", hosts2)
    assert origin_allowed("http://localhost:8765", hosts2)
    assert origin_allowed("https://volk.internal", hosts2)
    assert not origin_allowed("http://localhost.evil.example", hosts2)
    assert not origin_allowed("null", hosts2)
    assert not origin_allowed("http://user@localhost", hosts2)
    assert not origin_allowed("http://localhost/path", hosts2)
    assert not origin_allowed("javascript:alert(1)", hosts2)


def test_unknown_host_rejected_with_421_before_handlers(client, monkeypatch):
    for host in ("evil.example", "localhost.evil.example", "evil.example:8765", "evil.com@localhost", "127.0.0.1.evil.example"):
        for path in ("/healthz", "/", "/api/guard", "/api/does-not-exist", "/static/app.css"):
            r = client.get(path, headers={"Host": host})
            assert r.status_code == 421, (host, path, r.status_code)
            assert "Host not allowed" in r.text
    # Default allowlist hosts succeed.
    for host in ("localhost", "localhost:8765", "127.0.0.1", "127.0.0.1:8765", "[::1]:8765", "testserver"):
        r = client.get("/healthz", headers={"Host": host})
        assert r.status_code == 200, (host, r.status_code)
    # VOLK_ALLOWED_HOSTS adds explicit hostnames (read at request time).
    monkeypatch.setenv("VOLK_ALLOWED_HOSTS", "volk.internal, 10.20.30.40:9999")
    assert client.get("/healthz", headers={"Host": "volk.internal:8765"}).status_code == 200
    assert client.get("/healthz", headers={"Host": "10.20.30.40:8765"}).status_code == 200
    assert client.get("/healthz", headers={"Host": "evil.example"}).status_code == 421
    # Host rejection also happens before auth redirects/401 on protected paths.
    r = client.get("/api/guard", headers={"Host": "evil.example"})
    assert r.status_code == 421


def test_origin_checked_on_every_state_changing_request(csrf_client, demo_app):
    # GET is not state-changing; a foreign Origin on GET is ignored.
    assert csrf_client.get("/api/guard", headers={"Origin": "http://evil.example"}).status_code == 200

    good_origins = ("http://localhost:8765", "http://127.0.0.1:8765", "http://[::1]:8765", "http://testserver")
    bad_origins = ("http://evil.example", "http://localhost.evil.example", "http://user@localhost:8765",
                   "http://localhost:8765/path", "null", "file://localhost")

    def check(method, path, **kw):
        return csrf_client.request(method, path, **kw)

    for origin in good_origins:
        r = check("POST", "/api/policy/check", json={"query": "#event_simpleName=ProcessRollup2 | head(1)"}, headers={"Origin": origin})
        assert r.status_code == 200, (origin, r.status_code, r.text)
    for origin in bad_origins:
        r = check("POST", "/api/policy/check", json={"query": "#event_simpleName=ProcessRollup2 | head(1)"}, headers={"Origin": origin})
        assert r.status_code == 403, (origin, r.status_code)
        assert "Origin not allowed" in r.json()["error"]

    # PATCH and DELETE are checked too, and rejected requests do not mutate data.
    case = [c for c in demo_app.state.store.list_cases(kind="hunt") if not c["data"].get("findings")][0]
    cid = case["id"]
    r = check("PATCH", f"/api/cases/{cid}", json={"title": "Hacked by CSRF"}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403 and demo_app.state.store.get_case(cid)["title"] == case["title"]
    r = check("PATCH", f"/api/cases/{cid}", json={"title": "Legit edit"}, headers={"Origin": "http://localhost:8765"})
    assert r.status_code == 200 and r.json()["case"]["title"] == "Legit edit"
    con = check("POST", f"/api/cases/{cid}/constraints", json={"kind": "deny", "text": "test rule"}, headers={"Origin": "http://localhost:8765"}).json()["constraint"]
    r = check("DELETE", f"/api/cases/{cid}/constraints/{con['id']}", headers={"Origin": "http://evil.example"})
    assert r.status_code == 403 and len(check("GET", f"/api/cases/{cid}/constraints").json()["constraints"]) == 1
    r = check("DELETE", f"/api/cases/{cid}/constraints/{con['id']}", headers={"Origin": "http://localhost:8765"})
    assert r.status_code == 200

    # Missing Origin: browser cross-site fetch hint is rejected; non-browser clients pass if CSRF is valid.
    r = check("POST", "/api/policy/check", json={"query": "x"}, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403 and "Cross-site" in r.json()["error"]
    r = check("POST", "/api/policy/check", json={"query": "x"}, headers={"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 200
    r = check("POST", "/api/policy/check", json={"query": "x"})
    assert r.status_code == 200

    # Non-API form POST (/login) is state-changing and Origin-checked as well.
    r = csrf_client.post("/login", data={"password": "", "next": "/"}, headers={"Origin": "http://evil.example"}, follow_redirects=False)
    assert r.status_code == 403
    r = csrf_client.post("/login", data={"password": "", "next": "/"}, headers={"Origin": "http://localhost:8765"}, follow_redirects=False)
    assert r.status_code == 303
