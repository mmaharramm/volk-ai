"""The skills that come with Volk. They start switched off, and a team's own changes always win."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .attack import current, former
from . import skills
from .db import Store

FOLDER = Path(__file__).parent / "default_skills"
AREAS = ("identity", "endpoint", "cloud", "containers", "email", "network")
HINTS = 3


def load(folder: Path | None = None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """The pack by key, and what is wrong with files that were left out."""
    pack: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    folder = folder or FOLDER
    if not folder.is_dir():
        return {}, ["The folder with the default skills is missing."]
    for path in sorted(folder.glob("*.json")):
        try:
            if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", path.stem):
                raise ValueError("the file name must consist of small letters, digits and hyphens")
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("it is not a JSON object")
            if raw.get("area") not in AREAS:
                raise ValueError(f"the area must be one of {', '.join(AREAS)}")
            content, warnings = skills.clean(raw)
            pack[path.stem] = {"content": content, "hash": skills.digest(content), "area": raw["area"], "needs": str(raw.get("needs") or "")[:200], "warnings": warnings}
        except (OSError, ValueError, RecursionError) as exc:
            problems.append(f"{path.name}: {exc}")
    return pack, problems


def install(store: Store) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Bring the pack into the workspace. A damaged pack never stops Volk from starting."""
    pack: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    try:
        pack, problems = load()
        store.sync_default_skills(pack)
    except Exception as exc:  # noqa: BLE001
        problems = [*problems, f"The default skills could not be loaded: {exc}"]
    return pack, problems


def _offer(skill: dict[str, Any], pack: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    new = pack.get(skill.get("default_key") or "")
    return new if new and new["hash"] not in (skill["hash"], skill["default_hash"]) else None


def describe(skill: dict[str, Any], pack: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The skill with what people need to know about its origin."""
    known = pack.get(skill.get("default_key") or "") or {}
    return {**skill, "area": known.get("area", ""), "needs": known.get("needs", ""), "changed_by_team": skill["origin"] == "volk" and skill["hash"] != skill["default_hash"], "new_version": _offer(skill, pack) is not None,
            "old_technique_ids": former(skill["technique_ids"])}


def offered(skill: dict[str, Any], pack: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    new = _offer(skill, pack)
    return {**new["content"], "hash": new["hash"]} if new else None


def hints(store: Store, case: dict[str, Any], pack: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Default skills that are off and fit this case exactly. For the case page only: they say nothing about the quality of the hunt."""
    asked = {current(t) for t in (case.get("data") or {}).get("technique_ids") or []}
    if not asked or case.get("status") == "closed":
        return []
    fit = [s for s in store.list_skills() if s["origin"] == "volk" and not s["enabled"] and asked & {current(t) for t in s["technique_ids"]}]
    return [{"id": s["id"], "name": s["name"], "needs": (pack.get(s["default_key"]) or {}).get("needs", "")} for s in sorted(fit, key=lambda s: s["name"].lower())[:HINTS]]
