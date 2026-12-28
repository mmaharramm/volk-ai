"""Explicit skill choice for a run, including the built-in Exposure & social-engineering defense skill."""
from __future__ import annotations

import pytest

from app import skills
from app.workflow import Workflow


def _default_skill(store, key: str = "exposure-social-engineering-defense"):
    return next(s for s in store.list_skills() if s.get("default_key") == key)


def test_exposure_and_social_engineering_defense_is_in_the_pack(store, demo_app):
    skill = _default_skill(store)
    assert skill["name"] == "Exposure & social-engineering defense"
    assert "T1566" in skill["technique_ids"] and skill["enabled"] is False
    assert "public-source" in skill["guidance"].lower() or "public source" in skill["guidance"].lower()
    assert "never use breached data" in skill["guidance"].lower()
    assert "arcanum" not in skill["guidance"].lower() and "armada" not in skill["guidance"].lower()


def test_explicit_skill_selection_overrides_technique_matching(csrf_client, store):
    skill = _default_skill(store)
    with pytest.raises(skills.SkillError, match="switched off"):
        skills.selection(store, [skill["id"]])
    r = csrf_client.patch(f"/api/skills/{skill['id']}", json={"enabled": True})
    assert r.status_code == 200, r.text
    chosen = skills.choose(store, {"technique_ids": []}, None, selected_ids=[skill["id"]])
    assert [s["id"] for s in chosen["used"]] == [skill["id"]]
    assert "Exposure & social-engineering defense" in chosen["used"][0]["name"]
    assert chosen["without_skill"] == [] and chosen["missing_techniques"] == []
    with pytest.raises(skills.SkillError, match="does not exist"):
        skills.selection(store, ["SKL-NOT-REAL"])
    with pytest.raises(skills.SkillError, match="at most 3"):
        skills.selection(store, ["a", "b", "c", "d"])
    assert skills.selection(store, None) == []


def test_run_api_validates_and_passes_selected_skills(csrf_client, demo_app, monkeypatch):
    store, rm = demo_app.state.store, demo_app.state.run_manager
    case = store.create_case("hunt", "Suspicious executive email", {"hypothesis": "x", "technique_ids": []}, phase="intake")
    skill = _default_skill(store)
    # Disabled skill is refused before a run reservation is made.
    r = csrf_client.post(f"/api/cases/{case['id']}/runs", json={"skill_ids": [skill["id"]]})
    assert r.status_code == 400 and "switched off" in r.json()["error"]
    csrf_client.patch(f"/api/skills/{skill['id']}", json={"enabled": True})
    captured = {}
    monkeypatch.setattr(rm, "start", lambda case_id, **kw: captured.update(kw) or "RUN-TEST")
    r = csrf_client.post(f"/api/cases/{case['id']}/runs", json={"skill_ids": [skill["id"]]})
    assert r.status_code == 202, r.text
    assert captured["skill_ids"] == [skill["id"]]
    # The case dialog presents the enabled skill as an optional checkbox.
    page = csrf_client.get(f"/hunts/{case['id']}").text
    assert 'name="skill_ids"' in page and "Exposure &amp; social-engineering defense" in page


def test_explicit_skill_is_sent_to_the_planner_and_recorded(store, monkeypatch):
    from offline.seed import add_stand_ins
    from app import default_skills
    from app.providers import LLMResponse
    import json

    add_stand_ins(store)
    default_skills.install(store)
    pid = store.add_provider({"name": "M", "kind": "openai", "model": "m", "api_key": "test", "is_default": True, "config": {}})
    skill = _default_skill(store)
    store.save_skill(skill["id"], {k: skill[k] for k in skills.CONTENT}, skill["hash"], "ana", True)
    sent: list[str] = []

    class Model:
        def complete(self, system, user, *, max_tokens=None):
            sent.append(user)
            out = {"plan_summary": "p", "queries": [], "done": True, "outcome_recommendation": "inconclusive",
                   "findings": [], "executive_summary": "x", "technical_summary": "x", "customer_notice": "x",
                   "objections": [], "missing_queries": [], "answer": "x", "citations": []}
            return LLMResponse(text=json.dumps(out), model="m", usage={"input_tokens": 1, "output_tokens": 1})

    monkeypatch.setattr("app.workflow.provider_to_llm", lambda cfg: Model())
    case = store.create_case("hunt", "Email from named person", {"hypothesis": "A named executive asked for a wire transfer.", "technique_ids": []}, phase="intake")
    out = Workflow(store).run_case(case["id"], provider_id=pid, skill_ids=[skill["id"]])
    assert sent and ("EXPOSURE" in sent[0].upper() or "public-source identity check" in sent[0].lower())
    used = out["case"]["data"]["skills"]["used"]
    assert [s["id"] for s in used] == [skill["id"]]
    audit = [e for e in store.list_audit(limit=50) if e["action"] == "workflow.skills.selected"]
    assert audit and audit[0]["detail"]["skill_ids"] == [skill["id"]]
