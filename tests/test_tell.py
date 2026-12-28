"""People can tell Volk something directly without an existing case or incident."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app import services, users
from app.main import create_app
from tests.test_users import fast, signed_in, team  # noqa: F401


def test_tell_page_and_dashboard_link(csrf_client):
    page = csrf_client.get("/tell")
    assert page.status_code == 200
    html = page.text
    assert "Tell something" in html and "No incident or case is needed first." in html
    assert 'id="tellForm"' in html and 'name="text"' in html and 'maxlength="4000"' in html
    assert 'name="title"' in html and 'name="asset_scope"' in html
    assert 'id="tellSubmit"' in html and 'Send report' in html and 'type="submit"' in html
    assert 'href="/tell"' in html  # navigation entry
    dash = csrf_client.get("/").text
    assert 'href="/tell"' in dash and "Tell something" in dash


def test_tell_creates_a_hunt_in_intake_with_the_original_report(csrf_client, demo_app):
    store = demo_app.state.store
    text = "A finance laptop showed a PowerShell window after someone opened an invoice attachment.\nIt happened around 09:00 UTC."
    r = csrf_client.post("/api/tell", json={"text": text, "asset_scope": "FIN-WS-1, finance team"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["ok"] and j["redirect"] == f"/hunts/{j['id']}#panel-assessment"
    case = store.get_case(j["id"])
    assert case["kind"] == "hunt" and case["phase"] == "intake" and case["status"] == "open"
    assert case["tags"] == ["report"] and case["owner"] == "local-analyst"
    assert case["title"].startswith("A finance laptop showed a PowerShell window")
    data = case["data"]
    assert data["reported_text"] == text and data["reported_by"] == "local-analyst" and data["reported_at"]
    assert data["trigger_source"] == "Direct report" and data["asset_scope"] == "FIN-WS-1, finance team"
    assert data["hypothesis"] == "" and data["disproving_condition"] == ""
    assert data["priority_score"] == 8 and case["priority_score"] == 8
    assert any(a["action"] == "hunt.reported" and a["object_id"] == j["id"] for a in store.list_audit(limit=20))
    page = csrf_client.get(f"/hunts/{j['id']}").text
    assert 'id="reportedText"' in page and "Reported to Volk" in page
    assert text in page and "Complete the hypothesis statement and disproving condition" in page
    # The original report is searchable in the case list.
    found = csrf_client.get("/api/cases", params={"q": "invoice attachment"}).json()
    assert any(c["id"] == j["id"] for c in found["cases"])


def test_tell_title_validation_and_empty_text(csrf_client):
    for body, words in [
        ({"text": "   "}, "Write what you noticed."),
        ({"text": "x" * 4001}, "4,000 characters"),
        ({"text": "Something happened", "title": "t" * 181}, "maximum 180"),
        ({"text": "Something happened", "asset_scope": "s" * 401}, "maximum 400"),
    ]:
        r = csrf_client.post("/api/tell", json=body)
        assert r.status_code == 400 and words in r.json()["error"], (body, r.text)
    r = csrf_client.post("/api/tell", json={"text": "A suspicious login was seen on a shared workstation.", "title": "Odd login"})
    assert r.status_code == 200
    row = csrf_client.get(f"/api/cases/{r.json()['id']}").json()
    case = row.get("case", row)
    assert case["title"] == "Odd login"


def test_tell_asks_about_a_typed_secret_and_removes_it(csrf_client, demo_app):
    store = demo_app.state.store
    r = csrf_client.post("/api/tell", json={"text": "I saw password=Sup3rSecretX in a note on the shared drive."})
    assert r.status_code == 409 and r.json()["code"] == "secret_in_text"
    r = csrf_client.post("/api/tell", json={"text": "I saw password=Sup3rSecretX in a note on the shared drive.", "secrets": "remove"})
    assert r.status_code == 200, r.text
    case = store.get_case(r.json()["id"])
    assert "Sup3rSecretX" not in case["data"]["reported_text"] and "[password hidden]" in case["data"]["reported_text"]


def test_tell_analyst_can_report_and_finish_the_intake_standard(store, fast):
    from offline.seed import add_stand_ins
    add_stand_ins(store)
    users.add_user(store, "adm", "correct horse battery", "admin")
    users.add_user(store, "ana", "correct horse battery", "analyst")
    ana = signed_in(create_app(store), "ana")
    r = ana.post("/api/tell", json={"text": "Encoded PowerShell appeared after an invoice email on FIN-WS-1."})
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    # While the hypothesis standard is incomplete, the case page says what is missing and cannot advance.
    page = ana.get(f"/hunts/{cid}").text
    assert "Complete the hypothesis statement" in page
    assert ana.post(f"/api/cases/{cid}/phase", json={}).status_code == 400
    # The reporter (or any signed-in account) can fill the standard and keep the original report.
    patched = ana.patch(f"/api/cases/{cid}", json={
        "hypothesis": "An adversary is using encoded PowerShell after an invoice attachment on FIN-WS-1.",
        "disproving_condition": "Every PowerShell command maps to approved IT automation with no external connection.",
        "asset_scope": "FIN-WS-1",
    })
    assert patched.status_code == 200, patched.text
    case = store.get_case(cid)
    assert case["data"]["reported_text"].startswith("Encoded PowerShell appeared")
    assert ana.get(f"/hunts/{cid}").text.count("Complete the hypothesis statement") == 0


def test_tell_requires_sign_in_when_accounts_exist(store):
    app = create_app(store)
    users.add_user(store, "adm", "correct horse battery", "admin")
    anon = TestClient(app, follow_redirects=False)
    assert anon.get("/tell").status_code == 303
    assert anon.post("/api/tell", json={"text": "something"}).status_code == 401
