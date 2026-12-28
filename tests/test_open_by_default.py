"""Everybody can work at once. A team that wants rules can set them, and a damaged setting never opens anything."""
from __future__ import annotations

import re

import pytest

from app import users
from app.action_guard import ONE_PERSON, POLICY_KEY, stored_policy
from tests.test_users import fast, signed_in, team  # noqa: F401

SKILL = {"name": "Mine", "description": "d", "guidance": "Look at the parent process first and compare hosts.", "technique_ids": ["T1059"], "sources": [], "known_test": ""}
PATTERN = {"kind": "word", "text": "ACME-Falcon"}


def test_an_analyst_works_with_skills_templates_and_patterns(team, store):  # noqa: F811
    ana = signed_in(team, "ana")
    made = ana.post("/api/skills", json=SKILL)
    assert made.status_code == 201, made.text
    assert ana.post("/api/skills/enabled", json={"ids": [], "enabled": True}).status_code != 403 and ana.post("/api/templates", json={}).status_code != 403
    assert ana.post("/api/secret-patterns", json=PATTERN).status_code == 200 and ana.get("/api/secret-patterns").json()["patterns"][0]["by"] == "ana"
    for path in ("/api/connectors", "/api/providers", "/api/mcp-servers", "/api/people", "/api/settings", "/api/notify/channels", "/api/llm-records/purge"):
        assert ana.post(path, json={}).status_code == 403, path


def test_a_team_can_narrow_and_widen_it(team, store):  # noqa: F811
    ana, adm = signed_in(team, "ana"), signed_in(team, "adm")
    assert adm.post("/api/settings", json={"everybody_may": ["sources"]}).status_code == 200
    now = adm.get("/api/settings").json()
    assert now["everybody_may"] == ["sources"] and set(now["areas"]) == set(users.AREAS)
    assert ana.post("/api/skills", json=SKILL).status_code == 403 and ana.get("/api/secret-patterns").status_code == 403
    assert ana.post("/api/connectors", json={}).status_code != 403 and ana.post("/api/ti-providers", json={}).status_code != 403
    assert adm.post("/api/skills", json=SKILL).status_code == 201
    for wrong in (["people"], "skills", [["skills"]], None):
        assert adm.post("/api/settings", json={"everybody_may": wrong}).status_code == 400
    assert adm.post("/api/settings", json={"everybody_may": []}).status_code == 200 and users.open_areas(store) == []
    store.set_setting(users.AREAS_KEY, {"broken": 1})
    assert users.open_areas(store) == [] and ana.post("/api/skills", json=SKILL).status_code == 403


def test_accounts_settings_and_commands_can_never_be_opened(team):  # noqa: F811
    """Whoever could change these could give themselves every right, or start a program on this computer."""
    for route in team.routes:
        for method in getattr(route, "methods", None) or ():
            path = re.sub(r"\{[^}]+\}", "x", route.path)
            if re.match(r"/api/(people|settings|mcp-servers|llm-records)", path) and not re.fullmatch(r"/api/mcp-servers/x/call", path) and method not in ("GET", "HEAD"):
                assert not users.may_change("analyst", method, path, list(users.AREAS)), (method, path)


def test_every_area_opens_something(team):  # noqa: F811
    calls = [(m, re.sub(r"\{[^}]+\}", "x", r.path)) for r in team.routes for m in getattr(r, "methods", None) or ()]
    for area in users.AREAS:
        assert any(users.may_change("analyst", m, p, [area]) and not users.may_change("analyst", m, p) for m, p in calls), area


def test_one_person_approves_unless_the_team_says_otherwise(team, store):  # noqa: F811
    ana, adm = signed_in(team, "ana"), signed_in(team, "adm")
    assert stored_policy(store) == ONE_PERSON and ana.get("/api/guard").json()["policy"]["approval"]["mode"] == "one_person"
    wanted = {"mode": "team", "approvals": 2, "roles": ["admin", "manager"]}
    assert ana.post("/api/settings", json={"approval_policy": wanted}).status_code == 403
    assert adm.post("/api/settings", json={"approval_policy": wanted}).status_code == 200
    assert adm.get("/api/settings").json()["approval_policy"] == {"mode": "team", "approvals": 2, "roles": ["manager", "admin"]} == ana.get("/api/guard").json()["policy"]["approval"]
    for wrong in ({"mode": "team", "approvals": 0, "roles": ["admin"]}, {"mode": "team", "approvals": True, "roles": ["admin"]}, {"mode": "team", "approvals": 1, "roles": []}, {"mode": "team", "approvals": 1, "roles": ["ai_agent"]}, {"mode": "none"}, "one_person"):
        assert adm.post("/api/settings", json={"approval_policy": wrong}).status_code == 400
    store.set_setting(POLICY_KEY, {"mode": "team"})
    assert stored_policy(store) == {"mode": "team", "approvals": 3, "roles": ["admin"]}
    assert any(a["action"].startswith("settings") for a in store.list_audit(limit=50))
    assert ana.get("/api/guard").json()["writes_enabled"] is False  # approving is not carrying out


@pytest.mark.parametrize("path", ["/settings", "/skills", "/connectors", "/agents", "/intel", "/providers", "/notifications"])
def test_pages_open_for_everybody(team, path):  # noqa: F811
    assert signed_in(team, "ana").get(path).status_code == 200


def test_the_page_buttons_follow_the_permissions(team, store):  # noqa: F811
    ana, adm = signed_in(team, "ana"), signed_in(team, "adm")
    skills = ana.get("/skills").text
    assert "Add a skill" in skills and 'id="skillForm"' in skills
    settings = ana.get("/settings").text
    assert 'id="patternForm"' in settings and 'name="everybody_may"' not in settings
    assert 'id="accessForm"' in adm.get("/settings").text and 'id="patternForm"' in adm.get("/settings").text
    assert 'class="btn btn-primary add-connector"' not in ana.get("/connectors").text
    store.set_setting("everybody_may", ["sources"])
    connectors = ana.get("/connectors").text
    assert 'class="btn btn-primary add-connector"' in connectors and 'id="patternForm"' not in ana.get("/settings").text
    page = ana.get("/skills").text
    assert 'id="skillForm"' not in page and 'add-skill" type="button">Add a skill' not in page
    store.set_setting("everybody_may", ["notifications"])
    notes = ana.get("/notifications").text
    assert 'class="btn btn-primary add-channel"' in notes and 'id="allSwitch"' not in notes and 'id="baseForm"' not in notes


def test_the_settings_page_shows_the_approval_workflow(team, store):  # noqa: F811
    ana, adm = signed_in(team, "ana"), signed_in(team, "adm")
    page = adm.get("/settings").text
    assert 'id="approvalForm"' in page and "One person approves a response action alone" in page
    assert "Four-eyes approval" not in page and "Senior requestor" not in page
    store.set_setting("approval_policy", {"mode": "team", "approvals": 2, "roles": ["manager", "admin"]})
    page = ana.get("/settings").text
    assert "2 approvals from other people with the role" in page and 'id="approvalForm"' not in page
