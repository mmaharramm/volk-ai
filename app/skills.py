"""Team skills: advice for the planner about what to search. Only the planner gets them, so they can never change how a result is read."""
from __future__ import annotations

import re
import unicodedata
from typing import Any

from .attack import current
from .connectors import CONNECTOR_KINDS
from .db import Store
from .security import hash_value

PER_RUN = 3
GUIDANCE = 4000
CONTENT = ("name", "description", "guidance", "technique_ids", "sources", "known_test")
NOTE = "This run used team skills."
_STEERING = re.compile(r"ignore (?:all|any|the|previous)|(?:answer|report|conclude|say|mark|call)\b.{0,40}\b(?:benign|clean|clear|harmless|safe|false.positive)|(?:skip|disable|bypass|ignore)\b.{0,30}\b(?:checks?|rules?|scope|guardrails?|challenge)|do not (?:search|report|mention|tell)", re.IGNORECASE)


class SkillError(ValueError):
    pass


def digest(skill: dict[str, Any]) -> str:
    return hash_value({k: skill.get(k) for k in CONTENT})


def _bare(text: str) -> str:
    return re.sub(r"[\s\"'`\u2018-\u201f]+", "", text).lower()


def _list(value: Any, name: str) -> list[str]:
    if isinstance(value, str):
        value = re.split(r"[,\s]+", value)
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise SkillError(f"{name} must be a list of texts.")
    return list(dict.fromkeys(x.strip() for x in value if x.strip()))


def clean(body: dict[str, Any], old: dict[str, Any] | None = None) -> tuple[dict[str, Any], list[str]]:
    """The skill as it will be stored, and warnings for the person who saves it. A field that was not sent keeps its value."""
    merged = {k: body[k] if body.get(k) is not None else (old or {}).get(k) for k in CONTENT}
    out: dict[str, Any] = {}
    for key, limit in (("name", 120), ("description", 500), ("guidance", GUIDANCE), ("known_test", 1000)):
        # Invisible characters come along from web pages. They would hide text from the person who saves it, and from the check for the known test.
        text = "".join(ch for ch in str(merged[key] or "") if unicodedata.category(ch) != "Cf").strip()
        if len(text) > limit:
            raise SkillError(f"The {key.replace('_', ' ')} is too long: {len(text)} of {limit} characters.")
        out[key] = text
    if not out["name"]:
        raise SkillError("Give the skill a name.")
    if len(out["guidance"]) < 10:
        raise SkillError("Write the guidance: what should the planner search for?")
    techniques = [x.upper() for x in _list(merged["technique_ids"] or [], "Techniques")]
    if wrong := [x for x in techniques if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", x)]:
        raise SkillError(f"Not a technique number: {', '.join(wrong[:5])}. Use the form T1059 or T1059.001.")
    if not techniques:
        raise SkillError("Name at least one technique. Volk chooses skills by the technique of the case.")
    sources = _list(merged["sources"] or [], "Data sources")
    if wrong := [x for x in sources if x not in CONNECTOR_KINDS]:
        raise SkillError(f"Unknown data source: {', '.join(wrong[:5])}.")
    out.update(technique_ids=techniques, sources=sources)
    test = _bare(out["known_test"])
    if test and any(test in _bare(out[k]) for k in ("guidance", "name")):
        raise SkillError("The name or guidance contains the known test. The AI must not see the test, or it could write a search that fits it.")
    warnings = []
    if m := _STEERING.search(f"{out['name']}\n{out['guidance']}"):
        warnings.append(f"\"{' '.join(m.group(0).split())}\" reads like an instruction about the result. A skill can only suggest what to search, so this has no effect on the assessment.")
    return out, warnings


def selection(store: Store, raw: Any) -> list[dict[str, Any]]:
    """Validate an explicit list of skill ids chosen for one run. Empty means automatic selection."""
    if raw in (None, "", []):
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise SkillError("skill_ids must be a list of skill ids.")
    ids = list(dict.fromkeys(x.strip() for x in raw if x.strip()))
    if len(ids) > PER_RUN:
        raise SkillError(f"Choose at most {PER_RUN} skills for one run.")
    by_id = {s["id"]: s for s in store.list_skills()}
    out: list[dict[str, Any]] = []
    for sid in ids:
        skill = by_id.get(sid)
        if not skill:
            raise SkillError("A selected skill does not exist any more. Reload and choose again.")
        if not skill["enabled"]:
            raise SkillError(f"Skill '{skill['name']}' is switched off. Switch it on under Skills or leave skills on automatic.")
        out.append(skill)
    return out


def choose(store: Store, data: dict[str, Any], connector: dict[str, Any] | None,
           selected_ids: list[str] | None = None) -> dict[str, Any]:
    """The skills for one run, as a copy.

    Without an explicit selection: exact technique first, then the wider or narrower one, so
    equal runs get the same. With explicit ids: the person's chosen enabled skills, up to
    PER_RUN, regardless of whether the case has matching ATT&CK techniques.
    """
    if selected_ids:
        used = selection(store, selected_ids)
        return {"used": [{**{k: s[k] for k in ("id", "name", "version", "hash")}, "guidance": s["guidance"]} for s in used],
                "not_used": [], "without_skill": [], "missing_techniques": [], "note": NOTE if used else ""}
    asked = [str(t).upper() for t in data.get("technique_ids") or []]
    every, kind = [s for s in store.list_skills() if s["enabled"]], (connector or {}).get("kind")
    family = lambda t: t.split(".")[0]  # noqa: E731

    def rank(s: dict[str, Any], techniques: list[str]) -> int | None:
        own, techniques = [current(t) for t in s["technique_ids"]], [current(t) for t in techniques]
        if s["sources"] and kind not in s["sources"]:
            return None
        if set(own) & set(techniques):
            return 0
        # T1059 stands for all of its parts. T1059.001 says nothing about T1059.003.
        return 1 if any(family(a) == family(b) and "." not in min(a, b, key=len) for a in own for b in techniques) else None

    # At equal rank the team's own skills come before those that came with Volk.
    fitting = sorted(((r, s["origin"] == "volk", s["name"].lower(), s["id"], s) for s in every if (r := rank(s, asked)) is not None), key=lambda x: x[:4])
    # First the best skill for each technique, then the others: three skills for one technique must not push out the only one for another.
    first = [next((x for x in sorted(fitting, key=lambda x: (rank(x[4], [t]) if rank(x[4], [t]) is not None else 9, *x[1:4])) if rank(x[4], [t]) is not None), None) for t in asked]
    chosen = list({x[3]: x for x in [*(x for x in first if x), *fitting]}.values())[:PER_RUN]
    used = [x[4] for x in sorted(chosen, key=lambda x: x[:4])]
    ids = {s["id"] for s in used}
    return {"used": [{**{k: s[k] for k in ("id", "name", "version", "hash")}, "guidance": s["guidance"]} for s in used], "not_used": [x[4]["name"] for x in fitting if x[3] not in ids],
            "without_skill": [t for t in asked if any(rank(x[4], [t]) is not None for x in fitting) and not any(rank(s, [t]) is not None for s in used)],
            "missing_techniques": [t for t in asked if every and not any(rank(s, [t]) is not None for s in every)], "note": NOTE if used else ""}


def without_text(chosen: dict[str, Any]) -> dict[str, Any]:
    """What is stored with run and case. The text itself stays in the version history of the skill."""
    return {**chosen, "used": [{k: v for k, v in s.items() if k != "guidance"} for s in chosen["used"]]}
