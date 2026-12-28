"""Block B4 regression tests: TI scope policy (owned domains, private IPs, auto types, URL hygiene)."""
from __future__ import annotations

import base64
import json

import pytest

from app.db import Store
from app.iocs import classify_indicator, defang, extract_iocs, extract_iocs_from_rows
from app.ti import TIError, TIProvider, TIPolicyError
from app.ti_policy import (
    is_owned_domain,
    normalize_owned_domains,
    prepare_indicator,
    sanitize_url,
)
from app.workflow import Workflow


class _Resp:
    def __init__(self, status_code: int = 404):
        self.status_code = status_code
        self.text = ""

    def json(self):
        return {}


def _vt_url_for(indicator: str) -> str:
    ident = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
    return f"https://www.virustotal.com/api/v3/urls/{ident}"


def test_ti_policy_helpers_url_stripping_and_username_false_positives():
    assert normalize_owned_domains(["Corp.Example", "*.Sub.Example", "example.org.", "corp.example"]) == [
        "corp.example", "sub.example", "example.org",
    ]
    assert normalize_owned_domains("A.example, b.example; C.EXAMPLE") == ["a.example", "b.example", "c.example"]
    assert normalize_owned_domains([]) == [] and normalize_owned_domains(None) == []
    with pytest.raises(ValueError):
        normalize_owned_domains(["not a domain!"])
    assert is_owned_domain("corp.example", ["corp.example"])
    assert is_owned_domain("a.b.corp.example", ["corp.example"])
    assert not is_owned_domain("evilcorp.example", ["corp.example"])

    # userinfo, query and fragment are stripped; host/port/path are kept.
    assert sanitize_url("https://user:pass@evil.example:8443/a/b?token=SECRET#frag") == "https://evil.example:8443/a/b"
    assert sanitize_url("hxxps://user@evil[.]example/path?x=1#y") == "https://evil.example/path"
    assert sanitize_url("https://evil.example") == "https://evil.example"
    assert sanitize_url("https://user:pass@evil.example/") == "https://evil.example/"
    assert sanitize_url("file:///etc/passwd") == ""

    safe, kind = prepare_indicator("https://user:pass@evil.example/a?token=SECRET#frag", mode="manual")
    assert (safe, kind) == ("https://evil.example/a", "url")
    assert "SECRET" not in safe and "pass" not in safe and "#" not in safe
    for bad, text in [
        ("10.1.2.3", "private"), ("127.0.0.1", "private"), ("::1", "private"), ("169.254.169.254", "private"),
        ("http://10.1.2.3/reset?token=SECRET", "private"),
        ("corp.example", "owned"), ("sub.corp.example", "owned"),
        ("https://user:pw@sub.corp.example/x?token=SECRET#f", "owned"),
    ]:
        with pytest.raises(TIPolicyError) as err:
            prepare_indicator(bad, owned_domains=["corp.example"], mode="manual")
        assert text in str(err.value).lower(), (bad, str(err.value))
        assert "SECRET" not in str(err.value)
    # Public IP and hashes pass; automatic mode refuses domains/URLs unless opted in.
    assert prepare_indicator("185.220.101.42", mode="auto") == ("185.220.101.42", "ip")
    assert prepare_indicator("a" * 64, mode="auto") == ("a" * 64, "sha256")
    with pytest.raises(TIPolicyError, match="Automatic|ti_auto_domains"):
        prepare_indicator("evil.example", mode="auto")
    assert prepare_indicator("evil.example", mode="auto", allow_auto_domains=True) == ("evil.example", "domain")
    with pytest.raises(TIPolicyError, match="Automatic|ti_auto_domains"):
        prepare_indicator("https://evil.example/x?y=1", mode="auto")
    with pytest.raises(TIPolicyError, match="email"):
        prepare_indicator("analyst@example.org", mode="manual")
    with pytest.raises(TIPolicyError, match="classify"):
        prepare_indicator("j.miller", mode="manual")

    # Usernames such as j.miller are not domains and identity fields never yield domains (even anna.page).
    for name in ("j.miller", "r.osei", "a.novak", "System.Management.Automation"):
        assert classify_indicator(name) is None
        assert extract_iocs(f"user {name} logged on") == []
    row = {"UserName": "j.miller", "AccountName": "anna.page", "Domain": "evil-update.com", "RemoteIP": "185.220.101.42"}
    vals = {i["value"] for i in extract_iocs_from_rows([row])}
    assert vals == {"evil-update.com", "185.220.101.42"}


def test_ti_settings_api_owned_domains_and_auto_opt_in(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    defaults = csrf_client.get("/api/settings").json()
    assert defaults["ti_auto_domains"] is False and defaults["ti_owned_domains"] == [] and defaults["owned_domains"] == []
    r = csrf_client.post("/api/settings", json={
        "ti_auto_domains": True, "ti_owned_domains": ["Corp.Example", "*.Internal.Test", "partner.example."],
    })
    assert r.status_code == 200, r.text
    ch = r.json()["changes"]
    assert ch["ti_auto_domains"] is True
    assert ch["ti_owned_domains"] == ["corp.example", "internal.test", "partner.example"]
    got = csrf_client.get("/api/settings").json()
    assert got["ti_auto_domains"] is True
    assert got["ti_owned_domains"] == ["corp.example", "internal.test", "partner.example"] == got["owned_domains"]
    assert store.get_setting("ti_auto_domains") is True
    assert store.get_setting("ti_owned_domains") == ["corp.example", "internal.test", "partner.example"]
    # PATCH and the owned_domains alias work; string input is split/normalised.
    r = csrf_client.patch("/api/settings", json={"ti_auto_domains": False, "owned_domains": "corp.example, Subs.Example.org"})
    assert r.status_code == 200
    got = csrf_client.get("/api/settings").json()
    assert got["ti_auto_domains"] is False and got["ti_owned_domains"] == ["corp.example", "subs.example.org"]
    # Invalid values are rejected without overwriting valid settings.
    assert csrf_client.post("/api/settings", json={"ti_auto_domains": "yes"}).status_code == 400
    assert csrf_client.post("/api/settings", json={"ti_owned_domains": ["not a domain!"]}).status_code == 400
    assert csrf_client.post("/api/settings", json={"ti_owned_domains": 5}).status_code == 400
    got = csrf_client.get("/api/settings").json()
    assert got["ti_auto_domains"] is False and got["ti_owned_domains"] == ["corp.example", "subs.example.org"]
    # The stored setting is what TIProvider instances receive from Store lookups.
    provider = store.list_ti_providers(include_secret=True)[0]
    assert provider["_owned_domains"] == ["corp.example", "subs.example.org"]
    assert provider["_ti_auto_domains"] is False
    assert store.get_ti_provider(provider["id"], include_secret=True)["_owned_domains"] == ["corp.example", "subs.example.org"]


def test_manual_lookup_refuses_owned_and_private_and_strips_urls(csrf_client, demo_app, monkeypatch):
    store = demo_app.state.store
    assert csrf_client.post("/api/settings", json={"ti_owned_domains": ["corp.example"]}).status_code == 200
    hunt = [c for c in store.list_cases(kind="hunt") if not c["data"].get("findings")][0]
    cid = hunt["id"]

    # Owned domains (including subdomains and URLs) and private/loopback/reserved IPs are never sent, even manually.
    for indicator, needle in [
        ("corp.example", "owned"), ("sub.corp.example", "owned"),
        ("https://user:pass@corp.example/reset?token=SECRET#frag", "owned"),
        ("10.0.0.5", "private"), ("127.0.0.1", "private"), ("::1", "private"), ("169.254.169.254", "private"),
        ("http://192.168.1.5/reset?token=SECRET", "private"),
    ]:
        r = csrf_client.post("/api/intel/lookup", json={"indicator": indicator})
        assert r.status_code == 400, (indicator, r.status_code, r.text)
        err = r.json()["error"].lower()
        assert needle in err and "secret" not in err and "pass" not in err, (indicator, err)
        r = csrf_client.post(f"/api/cases/{cid}/intel", json={"indicator": indicator})
        assert r.status_code == 400, (indicator, r.status_code, r.text)
    # Manual lookup of a non-owned domain / public IP via the demo provider still works.
    assert csrf_client.post("/api/intel/lookup", json={"indicator": "evil-update.com"}).status_code == 200
    assert csrf_client.post("/api/intel/lookup", json={"indicator": "8.8.8.8"}).status_code == 200
    assert csrf_client.post(f"/api/cases/{cid}/intel", json={"indicator": "8.8.4.4"}).status_code == 200

    # URL hygiene on the wire and in stored evidence (real VT provider call captured).
    calls: list[str] = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return _Resp(404)

    monkeypatch.setattr("app.ti.httpx.get", fake_get)
    vt_id = store.add_ti_provider({"name": "VT capture", "kind": "virustotal", "api_key": "k", "enabled": True})
    dirty = "https://user:pass@evil.example:8443/a/b?token=SECRET#frag"
    clean = "https://evil.example:8443/a/b"
    r = csrf_client.post("/api/intel/lookup", json={"indicator": dirty, "provider_id": vt_id})
    assert r.status_code == 200, r.text
    assert calls and calls[-1] == _vt_url_for(clean), calls
    assert "SECRET" not in calls[-1] and "user" not in calls[-1]
    assert "token" not in json.dumps(r.json()) and "SECRET" not in json.dumps(r.json())
    r = csrf_client.post(f"/api/cases/{cid}/intel", json={"indicator": dirty + "&x=2", "provider_id": vt_id})
    assert r.status_code == 200, r.text
    assert calls[-1] == _vt_url_for(clean)
    ev = store.get_evidence(r.json()["evidence_id"])
    assert ev["metadata"]["indicator"] == clean and "SECRET" not in ev["title"] and "user:pass" not in ev["title"]
    intel = [i for i in store.get_case(cid)["data"].get("intel") or [] if i.get("evidence_id") == ev["id"]]
    assert intel and intel[0]["indicator"] == defang(clean) and "SECRET" not in json.dumps(intel[0])
    assert "token" not in json.dumps(intel[0]) and "user" not in intel[0]["indicator"]

    # TIProvider itself enforces the same rules (manual and automatic modes).
    owned_cfg = {"name": "VT", "kind": "virustotal", "api_key": "k", "_owned_domains": ["corp.example"], "_ti_auto_domains": False}
    with pytest.raises(TIPolicyError, match="Owned"):
        TIProvider(owned_cfg, mode="manual").lookup("sub.corp.example")
    with pytest.raises(TIPolicyError, match="Private"):
        TIProvider(owned_cfg, mode="manual").lookup("10.0.0.5")
    with pytest.raises(TIPolicyError, match="Automatic|ti_auto_domains"):
        TIProvider(owned_cfg).lookup("evil.example")
    assert isinstance(TIPolicyError("x"), TIError)
    # A manual TIProvider call strips URL userinfo/query/fragment before calling the API.
    calls.clear()
    TIProvider(owned_cfg, mode="manual").lookup(dirty)
    assert calls[-1] == _vt_url_for(clean)
    # The offline demo provider still accepts domains automatically, but never owned domains or private IPs.
    demo_cfg = {"name": "Demo", "kind": "demo", "_owned_domains": ["corp.example"]}
    assert TIProvider(demo_cfg).lookup("evil-update.com")["provider"] == "Demo"
    with pytest.raises(TIPolicyError, match="Owned"):
        TIProvider(demo_cfg).lookup("sub.corp.example")
    with pytest.raises(TIPolicyError, match="Private"):
        TIProvider(demo_cfg).lookup("10.0.0.5")


def test_workflow_intel_enforces_owned_private_and_auto_policy(tmp_path, monkeypatch):
    calls: list[str] = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return _Resp(404)

    monkeypatch.setattr("app.ti.httpx.get", fake_get)
    store = Store(tmp_path / "b4.db")
    store.set_setting("ti_auto_domains", True)
    store.set_setting("ti_owned_domains", ["owned.example"])
    store.add_ti_provider({"name": "VT", "kind": "virustotal", "api_key": "k", "enabled": True})
    case = store.create_case("hunt", "Auto TI scope", {}, phase="intake")
    run = store.create_run(case["id"], {"id": 1, "name": "x", "kind": "virustotal", "model": "m"})
    state = {"counters": {"intel_lookups": 0}, "warnings": []}
    indicators = [
        {"type": "domain", "value": "owned.example"},
        {"type": "domain", "value": "sub.owned.example"},
        {"type": "url", "value": "https://user:pw@owned.example/a?token=SECRET"},
        {"type": "domain", "value": "public-evil.example"},
        {"type": "url", "value": "https://user:pw@evil-url.example/path?token=SECRET#f"},
        {"type": "ip", "value": "10.1.2.3"},
        {"type": "ip", "value": "185.220.101.42"},
        {"type": "hash", "value": "b" * 64},
        {"type": "domain", "value": "j.miller"},
        {"type": "email", "value": "analyst@mycompany.com"},
    ]
    out = Workflow(store)._run_intel(case, run["id"], indicators, {"max_intel_lookups": 20}, state)
    joined = "\n".join(calls)
    assert "owned.example" not in joined and "private" not in joined
    assert "10.1.2.3" not in joined and "j.miller" not in joined and "mycompany.com" not in joined
    assert "SECRET" not in joined and "token" not in joined and "user:pw" not in joined
    assert calls and all(not c.startswith("https://www.virustotal.com/api/v3/urls/") for c in calls)  # workflow withholds URLs automatically
    assert any("domains/public-evil.example" in c for c in calls)
    assert any("ip_addresses/185.220.101.42" in c for c in calls)
    assert any("files/" + "b" * 64 in c for c in calls)
    # Owned domains that reached the provider layer were refused and logged as warnings, never as evidence.
    assert all("owned.example" not in json.dumps(r) for r in out)
    assert any("Owned domain" in w for w in state["warnings"])
    assert any("not sent" in w for w in state["warnings"])

    # With the opt-in off, automatic enrichment withholds domains too.
    calls.clear()
    store.set_setting("ti_auto_domains", False)
    state2 = {"counters": {"intel_lookups": 0}, "warnings": []}
    out2 = Workflow(store)._run_intel(case, run["id"], [{"type": "domain", "value": "public-evil.example"},
                                                        {"type": "ip", "value": "185.220.101.42"}],
                                      {"max_intel_lookups": 20}, state2)
    assert calls == []  # domain withheld by the opt-in rule; public IP came from the local cache
    assert out2 and out2[0]["indicator_type"] == "ip" and "185" in out2[0]["indicator"]
    assert any("not sent" in w for w in state2["warnings"])
