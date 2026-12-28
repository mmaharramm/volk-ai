"""The team's own words and formats: hidden from the AI, refused when they would blind it, and never a surprise."""
from __future__ import annotations

import json
import time
import unicodedata

import pytest

from app import hiding, services, team_secrets
from app.assurance import statement
from app.db import Store
from app.errors import ServiceError
from app.hiding import Hidden, hide, hide_text
from app.workflow import Workflow
from tests.test_safety_answers import ScriptedLLM, all_clear, setup_case
from tests.test_safety_round2 import rows_result
from tests.test_users import fast, signed_in, team  # noqa: F401

T = "[team secret hidden]"


@pytest.fixture(autouse=True)
def no_rules_left_behind():
    yield
    hiding.use_team_rules(None)


def use(*items):
    hiding.use_team_rules(team_secrets.Rules([{"kind": k, "text": t} for k, t in items]))


@pytest.mark.parametrize("kind,text,given,shown", [
    ("word", "ACME-Falcon", "copy acme-falcon.zip", f"copy {T}.zip"), ("word", "Project Falcon", "the Project  Falcon plan", f"the {T} plan"),
    ("word", "ACME", "ACMECORP ACME2 _ACME_", f"ACMECORP ACME2 _{T}_"), ("format", "ACME*", "see ACMECORP now", f"see {T} now"),
    ("format", "ACME-####", "ACME-1234 ACME-12345 ACME-12a4", f"{T} ACME-12345 ACME-12a4"), ("format", "KD?-4711-??", "x KD1-4711-ab.", f"x {T}."),
    ("format", "*-acme-prod", "srv01-acme-prod up", f"{T} up"), ("word", "極秘計画", "これは極秘計画です", f"これは{T}です"),
    ("word", "Übung-Nord", unicodedata.normalize("NFD", "die übung-nord x"), f"die {T} x"), ("word", "a.b.c.d", "aXbXcXd a.b.c.d", f"aXbXcXd {T}"),
])
def test_what_a_pattern_matches(kind, text, given, shown):
    use((kind, text))
    seen = Hidden()
    assert hide_text(given, seen) == shown and seen.kinds == {"team secret": shown.count(T)}
    assert hide_text(shown) == shown


def test_overlapping_patterns_leave_no_rest():
    use(("word", "ACME-Falcon"), ("format", "Falcon-####"), ("format", "ACME*"))
    assert hide_text("x ACME-Falcon-1234 y") == f"x {T} y"


def test_other_rules_come_first_and_placeholders_stay_whole():
    use(("word", "team secret"), ("word", "password"), ("word", "S3cretACME"))
    out = hide_text("password=S3cretACME and a team secret")
    assert out == f"{T}=[password hidden] and a {T}" and hide_text(out) == out


def test_an_attack_stays_visible_and_numbers_are_covered():
    use(("format", "mimi*"), ("format", "4711##"))
    seen = Hidden()
    assert hide({"cmd": "run mimikatz", "customer": 471199, "n": 5, "ok": True}, seen) == {"cmd": "run mimikatz", "customer": T, "n": 5, "ok": True}
    assert seen.kept == 1


@pytest.mark.parametrize("kind,text", [
    ("word", "abc"), ("word", "x" * 101), ("format", "###-####"), ("format", "ACME"), ("format", "A*C*M*E1"), ("format", "ACME**"), ("regex", "ACME.*"), ("word", "DeviceName"), ("word", "process"),
    ("word", "FileName"), ("word", "ComputerName"), ("word", "executable"), ("word", "hidden"), ("word", "powershell"), ("word", "mimikatz"), ("format", "2026-##-##*"), ("format", "HUNT-??????"), ("word", "    "),
    ("word", "event_simpleName"), ("word", "AccountName"), ("format", "*name"),
])
def test_a_pattern_that_would_blind_the_ai_is_refused(store, kind, text):
    with pytest.raises(ServiceError):
        team_secrets.add(store, {"kind": kind, "text": text, "confirm": True}, "ana")
    assert team_secrets.listed(store) == []


def test_the_api_counts_first_and_asks_again(csrf_client, store):
    url = "/api/secret-patterns"
    first = csrf_client.post(f"{url}/check", json={"kind": "format", "text": "ACME-####", "try": "a ACME-1234 b"}).json()
    assert first["hits"] == 0 and first["tried"] == {"hits": 1, "found": ["ACME-1234"]}
    cid = store.create_case("hunt", "H", {"hypothesis": "h", "asset_scope": "ACME-0001"})["id"]
    store.add_evidence(cid, kind="query", title="q", source="S", rows=[{"DeviceName": "ACME-0001", "note": "ACME-0002 ACME-0003"}, {"nested": {"text": "none"}}])
    refused = csrf_client.post(url, json={"kind": "format", "text": "ACME-####"})
    assert refused.status_code == 409 and refused.json()["code"] == "confirm_needed"
    seen = refused.json()["preview"]
    assert (seen["hits"], seen["records"], seen["checked"]) == (3, 1, first["checked"] + 1) and {f["field"]: (f["hits"], f["judged"]) for f in seen["fields"]} == {"note": (2, False), "DeviceName": (1, True)}
    assert "can no longer judge" in refused.json()["error"] and "scope of 1 case" in refused.json()["error"] and "ACME-0001" not in refused.text
    saved = csrf_client.post(url, json={"kind": "format", "text": "ACME-####", "note": "customers", "confirm": True})
    assert saved.status_code == 200 and hide_text("ACME-1234") == T
    assert csrf_client.post(url, json={"kind": "format", "text": "acme-####", "confirm": True}).status_code == 409
    with store.connect() as conn:
        log = " ".join(r[0] for r in conn.execute("SELECT detail_json FROM audit_log WHERE action LIKE 'secret_pattern%'"))
    assert "hits_in_evidence" in log and "ACME" not in log.upper()
    Store(store.path)  # a restart keeps the patterns
    assert hide_text("ACME-1234") == T
    pid = saved.json()["pattern"]["id"]
    assert "receives the values" in csrf_client.delete(f"{url}/{pid}").json()["note"] and hide_text("ACME-1234") == "ACME-1234"
    assert csrf_client.delete(f"{url}/{pid}").status_code == 404 and store.verify_audit()["ok"]


def test_at_most_fifty(store):
    store.set_setting(team_secrets.KEY, [{"id": f"S{i}", "kind": "word", "text": f"Project{i:03d}"} for i in range(50)])
    with pytest.raises(ServiceError, match="50 patterns"):
        team_secrets.add(store, {"kind": "word", "text": "Project-New"}, "ana")


def test_without_evidence_it_says_so(store):
    assert team_secrets.check(store, {"kind": "word", "text": "ACME-Falcon"})["note"].startswith("Not checked against real data")


def test_a_damaged_record_does_not_stop_the_check(store):
    cid = store.create_case("hunt", "H", {"hypothesis": "h"})["id"]
    ev = store.add_evidence(cid, kind="query", title="q", source="S", rows=[{"a": 1}])["id"]
    with store.connect() as conn:
        conn.execute("UPDATE evidence SET rows_json = ? WHERE id = ?", ('[{"a": "ACME-Falcon', ev))
    assert team_secrets.preview(store, team_secrets.clean({"kind": "word", "text": "ACME-Falcon"}))["fields"][0]["field"] == "(damaged record)"


def test_an_old_database_without_patterns_opens(tmp_path):
    use(("word", "ACME-Falcon"))
    Store(tmp_path / "old.db")
    assert hide_text("ACME-Falcon") == "ACME-Falcon"


def test_a_run_hides_them_says_so_and_keeps_the_evidence(store, monkeypatch, csrf_client):
    team_secrets.add(store, {"kind": "word", "text": "ACME-Falcon"}, "ana")
    llm = ScriptedLLM(all_clear)
    case = setup_case(store, monkeypatch, llm, [rows_result([{"DeviceName": "PC-1", "ProcessCommandLine": "copy ACME-Falcon.zip"}])])
    Workflow(store).run_case(case["id"])
    assert not any("acme-falcon" in user.lower() for _, user in llm.prompts) and any(T in user for _, user in llm.prompts)
    now, ev = store.get_case(case["id"]), store.list_evidence(case["id"], include_rows=True)
    assert "ACME-Falcon" in json.dumps(ev[0]["rows"]) and now["data"]["hidden"]["team_rules"] == hiding.team_version() != ""
    said = json.dumps(statement(now, ev))
    assert "because of your team's own patterns" in said and "password" not in json.dumps(hiding.notes(now["data"]["hidden"]))
    typed = csrf_client.post(f"/api/cases/{case['id']}/ask", json={"question": "What is ACME-Falcon?"})
    assert typed.status_code == 409 and "contains something your team hides from the AI: question (team secret)" in typed.json()["error"]
    both = csrf_client.post(f"/api/cases/{case['id']}/ask", json={"question": "What is ACME-Falcon? password=S3cretX"})
    assert "seems to contain a password or key" in both.json()["error"]
    assert services.verify_case_evidence(store, case["id"])["ok"]


def test_a_pattern_added_during_a_run_applies_from_the_next_call(store, monkeypatch):
    llm = ScriptedLLM(all_clear)
    real = llm.complete

    def complete(system, user, **kw):
        out = real(system, user, **kw)
        if user.startswith("TASK: Build"):
            team_secrets.add(store, {"kind": "word", "text": "ACME-Falcon"}, "ana")
        return out
    llm.complete = complete
    case = setup_case(store, monkeypatch, llm, [rows_result([{"DeviceName": "PC-1", "ProcessCommandLine": "copy ACME-Falcon.zip"}])])
    Workflow(store).run_case(case["id"])
    assert not any("ACME-Falcon" in user for _, user in llm.prompts)
    assert store.get_case(case["id"])["data"]["hidden"]["kinds"]["team secret"] >= 1


def test_fifty_patterns_and_hostile_text_stay_fast():
    use(*[("format", f"*a{i:02d}a*b{i:02d}b") for i in range(48)], ("format", "*aaaa*aaab"), ("format", "aaaa*aaaa*b"))
    rows = [{"DeviceName": f"PC-{i}", "ProcessCommandLine": f"cmd /c copy a{i % 48:02d}a x {i} C:\\temp\\file{i}.txt"} for i in range(5000)]
    t = time.monotonic()
    hide(rows)
    normal = time.monotonic() - t
    t = time.monotonic()
    for text in ("a" * 20000, "-aaaa" * 4000, "aaaa " * 4000, "aaaa-aaaa" * 2000):
        hide_text(text)
    print("rows", round(normal, 2), "hostile", round(time.monotonic() - t, 2))
    assert normal < 5 and time.monotonic() - t < 3


def test_a_team_can_keep_them_for_admins(team, store):  # noqa: F811
    store.set_setting("everybody_may", ["skills"])
    ana, adm = signed_in(team, "ana"), signed_in(team, "adm")
    body = {"kind": "word", "text": "ACME-Falcon"}
    assert [ana.get("/api/secret-patterns").status_code, ana.post("/api/secret-patterns/check", json=body).status_code, ana.post("/api/secret-patterns", json=body).status_code, ana.delete("/api/secret-patterns/SEC-1").status_code] == [403] * 4
    assert adm.post("/api/secret-patterns", json=body).status_code == 200
    assert adm.get("/api/secret-patterns").json()["patterns"][0]["by"] == "adm"
    for page in ("/audit", "/settings"):
        assert "ACME-Falcon" not in ana.get(page).text
    assert "ACME-Falcon" not in ana.get("/api/settings").text
