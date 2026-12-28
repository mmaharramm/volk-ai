"""Words and formats a team does not want to send to the AI: a project name, a customer number, an internal ID.

There is no free regular expression, because one bad pattern can stop every run or hide everything. ``#`` stands for one
digit, ``?`` for one letter or digit, ``*`` for up to 64 characters without a space. Capital letters make no difference.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

from . import hiding, known_columns
from .errors import ServiceError
from .security import new_id, utcnow
from .words import _NO_SPACES, key_words

KEY, MAX = "team_secrets", 50
KINDS = {"word": "Word", "format": "Format"}
_LOOK_AT = 2000  # newest evidence records that are searched before a pattern is saved
_IN_WORD = r"[^\W_]"
_STAR = r"[^\s\"'`<>|&;,]{0,64}"
_BEFORE = re.compile(_STAR + r"\Z")


def _strength(text: str) -> int:
    """How many letters and digits are fixed. One Chinese or Japanese character says as much as two letters."""
    return sum(2 if _NO_SPACES.match(ch) else 1 for ch in text if ch.isalnum())


def compile_one(kind: str, text: str) -> tuple[tuple[str, ...], re.Pattern[str], bool]:
    """A piece every match contains, so that most text is skipped quickly, the pattern, and whether a star stands in front of it.

    The star in front is added after a match. Inside the pattern, crafted log text could make every search slow.
    """
    star_first = kind == "format" and text.startswith("*")
    text = text[1:] if star_first else text
    forms = sorted({unicodedata.normalize(f, text) for f in ("NFC", "NFD")})
    signs = {"#": r"\d", "?": _IN_WORD, "*": _STAR} if kind == "format" else {}
    pieces, rules = set(), []
    for form in forms:
        body = "".join(signs.get(ch) or (r"\s{1,5}" if ch == " " else re.escape(ch)) for ch in form)
        # Next to a letter or digit it is another word. Some languages write no spaces, and a star may end anywhere.
        start = "" if star_first or _NO_SPACES.match(form[0]) else rf"(?<!{_IN_WORD})"
        end = "" if form[-1] == "*" and signs or _NO_SPACES.match(form[-1]) else rf"(?!{_IN_WORD})"
        rules.append(start + body + end)
        pieces.add(max(re.split(r"[#?* ]+" if signs else " +", form), key=len).lower())
    return tuple(sorted(pieces)), re.compile("|".join(rules), re.IGNORECASE), star_first


class Rules:
    def __init__(self, items: list[dict[str, Any]]) -> None:
        self._rules = [compile_one(i["kind"], i["text"]) for i in items]
        plain = sorted((i["kind"], i["text"].lower()) for i in items)
        self.version = hashlib.sha256(json.dumps(plain).encode()).hexdigest()[:12] if items else ""

    def spans(self, text: str) -> list[tuple[int, int]]:
        """Where something matches. Matches that touch each other become one, so no rest stays between them."""
        low = text.lower()
        found = sorted((_BEFORE.search(text, max(0, m.start() - 64), m.start()).start() if star_first else m.start(), m.end())
                       for pieces, rule, star_first in self._rules if any(p in low for p in pieces) for m in rule.finditer(text))
        out: list[tuple[int, int]] = []
        for s, e in found:
            if out and s <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], e))
            else:
                out.append((s, e))
        return out


def load(store: Any) -> None:
    items = store.get_setting(KEY, [])
    hiding.use_team_rules(Rules(items) if items else None)


# ------------------------------------------------------------------ what is refused
def _needed_words() -> set[str]:
    """Names of tables and columns. Without them the AI could not read a single result."""
    names = {n for part in (known_columns.HUNTED, known_columns.WHERE) for group in part.values() for n in group}
    return names | set(("UserName AccountName AccountUpn TargetUserName SubjectUserName Computer HostName DeviceProcessEvents DeviceNetworkEvents DeviceLogonEvents DeviceFileEvents DeviceRegistryEvents "
                    "ProcessRollup2 NetworkConnectIP4 DnsRequest UserLogon user.name host.name source.ip #event_simpleName event_simpleName logs-endpoint.events.process").split())


_SAMPLES = ["EV-A1B2C3D4", "EV-12345678", "EV-ABCDEFAB", "EV-10293847", "FND-A1B2C3D4", "FND-12345678", "HUNT-A1B2C3", "HUNT-123456", "INC-A1B2C3", "INC-123456", "RUN-A1B2C3D4", "RUN-12345678",
            "2026-12-26T10:00:00Z", "2026-12-26 10:00:00", "2025-01-31T23:59:59.123Z", "T1059.001", "T1003", "powershell.exe", "cmd.exe", *hiding._NAMES.values(),
            "suspected", "confirmed", "ruled_out", "inconclusive", "critical", "medium", "threat", "evidence", "finding"]


def clean(body: dict[str, Any]) -> dict[str, str]:
    kind, text = str(body.get("kind") or ""), re.sub(r"\s+", " ", unicodedata.normalize("NFC", str(body.get("text") or ""))).strip()
    if kind not in KINDS:
        raise ServiceError("Choose Word or Format.")
    if len(text) > 100:
        raise ServiceError("A pattern can have 100 characters.")
    fixed = re.sub(r"[#?*]", "", text) if kind == "format" else text
    if _strength(fixed) < 4:
        raise ServiceError("Use at least 4 fixed letters or digits. A shorter pattern would hide too much." + (" #, ? and * do not count." if kind == "format" else ""))
    if kind == "format" and not re.search(r"[#?*]", text):
        raise ServiceError("A format needs #, ? or * for the part that changes. Choose Word for a fixed text.")
    if kind == "format" and (text.count("*") > 2 or "**" in text):
        raise ServiceError("A format can have two * and they cannot stand next to each other.")
    rule = Rules([{"kind": kind, "text": text}])
    if bad := next((s for s in (*_SAMPLES, *sorted(_needed_words())) if rule.spans(s)), ""):
        raise ServiceError(f"This pattern would also hide \"{bad}\", which the AI needs to read the evidence.")
    if hiding._suspicious(text):
        raise ServiceError("This looks like an attack tool or a file path. The AI has to see those.")
    return {"kind": kind, "text": text, "note": " ".join(str(body.get("note") or "").split())[:200]}


# ------------------------------------------------------------------ what it would do
_JUDGED = {"host", "hostname", "computer", "device", "machine", "user", "username", "account", "upn", "ip", "address", "hash", "md5", "sha1", "sha256", "process", "command", "commandline", "cmdline", "image", "parent"}


def _count(value: Any, rule: Rules, field: str, hits: dict[str, int]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            _count(v, rule, f"{field}.{k}" if field else str(k), hits)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _count(v, rule, field, hits)
    elif value is not None and not isinstance(value, bool) and (n := len(rule.spans(str(value)))):
        hits[field] = hits.get(field, 0) + n


def preview(store: Any, item: dict[str, str]) -> dict[str, Any]:
    """What the pattern would hide in the evidence stored so far: field names and numbers, never a value."""
    rule, hits, records = Rules([item]), {}, 0
    with store.connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        for row in conn.execute("SELECT rows_json FROM evidence ORDER BY executed_at DESC, id LIMIT ?", (_LOOK_AT,)):
            before = sum(hits.values())
            try:
                _count(json.loads(row["rows_json"] or "[]"), rule, "", hits)
            except ValueError:  # a damaged record is counted as text, so that it is not simply left out
                _count(row["rows_json"], rule, "(damaged record)", hits)
            records += sum(hits.values()) > before
        scoped = []
        for row in conn.execute("SELECT id, data_json FROM cases"):
            try:
                data = json.loads(row["data_json"] or "{}")
            except ValueError:
                continue
            if any(rule.spans(str(data.get(k) or "")) for k in ("asset_scope", "affected_assets")):
                scoped.append(row["id"])
    fields = [{"field": f, "hits": n, "judged": bool(_JUDGED & set(key_words(f)))} for f, n in sorted(hits.items(), key=lambda x: (-x[1], x[0]))]
    doubts = []
    if blind := [f["field"] for f in fields if f["judged"]]:
        doubts.append(f"The AI can no longer judge these fields where the pattern matches: {', '.join(blind[:8])}{f' and {len(blind) - 8} more' if len(blind) > 8 else ''}.")
    if scoped:
        doubts.append(f"It hides computers that are named in the scope of {len(scoped)} case{'s' if len(scoped) != 1 else ''}.")
    looked = min(total, _LOOK_AT)
    return {"hits": sum(hits.values()), "records": records, "checked": looked, "stored": total, "fields": fields[:50], "doubts": doubts,
            "note": "Not checked against real data, because no evidence is stored yet." if not total else f"Checked the newest {looked} of {total} evidence records." if looked < total else f"Checked all {total} evidence records."}


def check(store: Any, body: dict[str, Any]) -> dict[str, Any]:
    item = clean(body)
    tried = str(body.get("try") or "")[:5000]
    spans = Rules([item]).spans(tried)
    return {**preview(store, item), "text": item["text"], "tried": {"hits": len(spans), "found": [tried[s:e] for s, e in spans[:20]]}}


# ------------------------------------------------------------------ changes
def listed(store: Any) -> list[dict[str, Any]]:
    return store.get_setting(KEY, [])


def add(store: Any, body: dict[str, Any], actor: str) -> dict[str, Any]:
    item = clean(body)
    found = preview(store, item)
    if found["doubts"] and body.get("confirm") is not True:
        raise ServiceError(" ".join(found["doubts"]) + " Confirm this to save the pattern.", 409, "confirm_needed", {"preview": found})
    item = {"id": new_id("SEC", 6), **item, "by": actor, "at": utcnow()}
    with store.transaction():
        items = listed(store)
        if len(items) >= MAX:
            raise ServiceError(f"A team can have {MAX} patterns. Remove one first.")
        if any((i["kind"], i["text"].lower()) == (item["kind"], item["text"].lower()) for i in items):
            raise ServiceError("This pattern exists already.", 409, "exists")
        store.set_setting(KEY, [*items, item])
        # The pattern itself stays out of the audit log: everybody may read the log, and an entry can never be removed.
        store.audit(actor, "secret_pattern.added", "settings", item["id"], {"kind": item["kind"], "hits_in_evidence": found["hits"], "confirmed_doubts": len(found["doubts"])})
    load(store)
    return {"pattern": item, "preview": found}


def remove(store: Any, pattern_id: str, actor: str) -> dict[str, Any]:
    with store.transaction():
        items = listed(store)
        if not any(i["id"] == pattern_id for i in items):
            raise ServiceError("Pattern not found.", 404)
        store.set_setting(KEY, [i for i in items if i["id"] != pattern_id])
        store.audit(actor, "secret_pattern.removed", "settings", pattern_id, {})
    load(store)
    return {"ok": True, "note": "From the next AI call on, the AI provider receives the values this pattern has hidden."}
