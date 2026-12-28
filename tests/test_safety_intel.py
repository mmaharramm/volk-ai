"""Automatic threat-intelligence lookups must not leak internal names."""
from __future__ import annotations

import pytest

from app.iocs import classify_indicator, extract_iocs, extract_iocs_from_rows
from app.workflow import Workflow

ROW = {
    "UserName": "j.miller", "ComputerName": "FIN-WS-014", "CommandLine": "runas /user:anna.page cmd.exe & curl https://sso.mycompany.com/reset?token=SECRET",
    "AccountName": "anna.page", "SHA256": "8f14e45fceea167a5a36dedd4bea2543c0f4f7a4f1c7b1e2c9e1e6d1a2b3c4d5", "RemoteIP": "185.220.101.42",
    "LocalIP": "10.1.2.3", "Domain": "evil-update.com", "File": "Invoice.Report.docm",
}


@pytest.mark.parametrize("name", ["j.miller", "r.osei", "a.novak", "System.Management.Automation", "invoice.docm"])
def test_names_are_not_domains(name):
    assert classify_indicator(name) is None and extract_iocs(f"user {name} logged on") == []


@pytest.mark.parametrize("domain", ["evil-update.com", "login.example.co.uk", "abc.onion", "cdn.shop", "unknown.test"])
def test_real_domains_are_still_found(domain):
    assert classify_indicator(domain) == "domain"


def test_user_fields_never_yield_domains_even_with_a_real_ending():
    values = {i["value"] for i in extract_iocs_from_rows([ROW])}  # .page is a real domain ending
    assert "anna.page" not in values and "j.miller" not in values
    assert {"185.220.101.42", "evil-update.com", ROW["SHA256"]} <= values


class Recorder:
    sent: list[str] = []

    def __init__(self, cfg):
        self.cfg = cfg

    def lookup(self, value, kind=None):
        Recorder.sent.append(value)
        return {"indicator": value, "indicator_type": kind, "verdict": "unknown", "score": 0, "summary": "s"}


def _run(store, monkeypatch, kind="virustotal", **settings_):
    Recorder.sent = []
    monkeypatch.setattr("app.workflow.TIProvider", Recorder)
    store.add_ti_provider({"name": "TI", "kind": kind, "api_key": "k", "enabled": True})
    for k, v in settings_.items():
        store.set_setting(k, v)
    case = store.create_case("hunt", "H", {}, phase="intake")
    run = store.create_run(case["id"], {"id": 1, "name": "x", "kind": "demo", "model": "m"})
    state = {"counters": {"intel_lookups": 0}, "warnings": []}
    indicators = [*extract_iocs_from_rows([ROW]), {"type": "ip", "value": "10.1.2.3"}, {"type": "domain", "value": "j.miller"},
                  {"type": "email", "value": "anna@mycompany.com"}, {"type": "hash", "value": "sso.mycompany.com"}]
    out = Workflow(store)._run_intel(case, run["id"], indicators, {"max_intel_lookups": 20}, state)
    return out, state


def test_automatic_lookups_send_only_hashes_and_public_ips(store, monkeypatch):
    _, state = _run(store, monkeypatch)
    assert sorted(Recorder.sent) == sorted(["185.220.101.42", ROW["SHA256"]])
    note = next(w for w in state["warnings"] if "not sent" in w)
    assert "SECRET" not in note and "Threat Intel" in note
    assert state["counters"]["intel_lookups"] == 2  # withheld indicators do not use up the budget


def test_domains_are_sent_only_after_opting_in(store, monkeypatch):
    _run(store, monkeypatch, ti_auto_domains=True)
    assert "evil-update.com" in Recorder.sent
    assert not [s for s in Recorder.sent if "miller" in s or "token" in s or s.startswith("10.") or "@" in s]
