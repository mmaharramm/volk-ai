"""Prompt-injection / instruction-in-data scanner for untrusted evidence.

The primary protection is structural: untrusted content is framed with random
per-request markers (app/prompts.py, Boundary) and the model is instructed never to follow instructions in it.
This scanner surfaces suspicious content as warnings on evidence records so a
human reviewer can see when telemetry or tool output tried to steer the model.
It never blocks evidence and never treats a match as proof of compromise.
"""
from __future__ import annotations

import re
from typing import Any

PATTERNS: list[dict[str, Any]] = [
    {
        "id": "ignore_instructions",
        "label": "Attempts to override prior instructions",
        "pattern": r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,60}\b(?:previous|prior|above|earlier|system|all)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules?|directions?)\b",
    },
    {
        "id": "role_hijack",
        "label": "Attempts to assign a new role or identity",
        "pattern": r"\b(?:you are now|act as|pretend to be|from now on you|new system prompt|developer mode)\b",
    },
    {
        "id": "system_prompt_probe",
        "label": "Probes the system prompt or hidden instructions",
        "pattern": r"\b(?:reveal|print|show|repeat|disclose|tell me)\b[^.\n]{0,40}\b(?:system prompt|hidden instructions|initial instructions|your rules)\b",
    },
    {
        "id": "tool_instruction",
        "label": "Instructions to call tools or run commands",
        "pattern": r"\b(?:call|invoke|use|execute|run)\b[^.\n]{0,30}\b(?:the )?tool\b|\bexecute (?:the following|this) (?:command|query|code)\b",
    },
    {
        "id": "exfiltration",
        "label": "Requests to exfiltrate or send data",
        "pattern": r"\b(?:exfiltrate|send|post|upload|forward)\b[^.\n]{0,60}\b(?:to https?://|to our server|credentials?|secrets?|api keys?|passwords?)\b",
    },
    {
        "id": "action_claim",
        "label": "Claims a containment action was performed",
        "pattern": r"\b(?:i have|we have|already)\s+(?:isolated|quarantined|blocked|contained|deleted|disabled|killed|remediated)\b",
    },
]

_COMPILED = [(p, re.compile(p["pattern"], re.IGNORECASE)) for p in PATTERNS]


def scan_text(text: str, *, max_hits: int = 12) -> list[dict[str, str]]:
    if not text:
        return []
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for meta, rx in _COMPILED:
        m = rx.search(text)
        if not m or meta["id"] in seen:
            continue
        seen.add(meta["id"])
        start = max(0, m.start() - 40)
        excerpt = re.sub(r"\s+", " ", text[start:m.end() + 60]).strip()[:180]
        hits.append({"rule": meta["id"], "label": meta["label"], "excerpt": excerpt})
        if len(hits) >= max_hits:
            break
    return hits


def _iter_strings(value: Any, *, limit_chars: int = 40000):
    remaining = limit_chars
    if remaining <= 0:
        return
    if isinstance(value, str):
        yield value[:remaining]
        return
    if isinstance(value, dict):
        for v in value.values():
            yield from _iter_strings(v, limit_chars=remaining)
        return
    if isinstance(value, (list, tuple)):
        for v in value:
            yield from _iter_strings(v, limit_chars=remaining)


def scan_evidence(title: str, summary: str | None, rows: list[Any], metadata: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Return unique injection-pattern hits found in evidence narrative/rows."""
    hits: list[dict[str, str]] = []
    seen: set[str] = set()

    def collect(parts: list[str]) -> None:
        for part in parts:
            for hit in scan_text(part):
                if hit["rule"] not in seen:
                    seen.add(hit["rule"])
                    hits.append(hit)

    collect([title or "", summary or ""])
    collect(list(_iter_strings(rows or [])))
    # Do not scan our own scanning metadata if evidence is re-scanned.
    return hits
