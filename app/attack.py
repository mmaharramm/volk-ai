"""Checks ATT&CK technique IDs against a bundled list, so an invented ID never reaches a report."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any


@lru_cache(maxsize=1)
def _catalogue() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "attack_techniques.json").read_text(encoding="utf-8"))


def current(value: Any) -> str:
    """The number MITRE uses today, so T1070.001 in an alert and T1685.005 in a skill are the same. Compare with this; keep what people wrote."""
    moved, tid = _catalogue()["replaced_by"], str(value or "").strip().upper()
    for _ in range(5):  # a number can have been replaced more than once
        if tid not in moved:
            break
        tid = moved[tid]
    return tid


@lru_cache(maxsize=1)
def _former() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for old in sorted(_catalogue()["replaced_by"]):
        out.setdefault(current(old), []).append(old)
    return out


def former(values: Any) -> list[str]:
    """All earlier numbers of these techniques, for a search."""
    return sorted({old for v in values or [] for old in _former().get(current(v), [])})


def check_techniques(values: Any) -> tuple[list[str], list[str]]:
    """Return the valid IDs and the unknown ones. Replaced IDs become their current ID."""
    known = _catalogue()["techniques"]
    valid: list[str] = []
    unknown: list[str] = []
    for value in values or []:
        tid = current(value)
        if not tid:
            continue
        target = valid if tid in known else unknown
        if tid not in target:
            target.append(tid)
    return valid, unknown
