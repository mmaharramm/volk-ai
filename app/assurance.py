"""Decides whether a run may conclude "clean".

Volk never says "clean" unless it can prove it looked. The model does not get a
say in this: it is computed from what the queries actually returned. Until a
telemetry health check exists, an empty result is treated as "unknown", because
a wrong field name, a dead sensor and a quiet network all look the same.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import hiding
from .config import settings
from .words import key_words
from .query_text import bare_query
from .source_checks import _flat, hosts_in, proven, scope_gaps
from .users import ANONYMOUS

CLEAR_OUTCOMES = ("benign_explained",)
_MALICIOUS_OUTCOMES = ("escalated", "probable_malicious")
_EMPTY = (None, "", [], {})

# Wording that tells a customer they are safe. This only backs up the computed
# decision; the harness statement is added whether or not a phrase matches.
_ALL_CLEAR_TEXT = re.compile(
    r"\bno (?:\w+ ){0,3}(?:threats?|compromise|intrusion|malicious activity|incident|breach|attack)\b"
    r"|\ball[- ]clear\b|\b(?:is|are|remains?|appears?|looks?) (?:\w+ )?(?:clean|safe|secure|unaffected|uncompromised)\b"
    r"|\bnot (?:been )?(?:compromised|affected|breached)\b|\bnothing (?:malicious|suspicious|was found)\b"
    r"|\bno (?:suspicious|malicious|unusual|harmful) \w+|\b(?:need to|cause to) worry\b|\bno (?:cause|reason) for concern\b"
    r"|\bno (?:\w+ ){0,3}(?:malware|attackers?|adversary|risk|evidence|signs?|indications?)\b|\bnot at risk\b|\bfalse (?:positive|alarm)\b|\bcheck(?:ed|s) out\b"
    r"|\bno (?:further )?action (?:is |was )?(?:needed|required|necessary)\b|\brequires? no action\b",
    re.IGNORECASE,
)


# Softer wording that also ends an investigation. Used for answers to analysts.
_CLOSE_TEXT = re.compile(
    r"\b(?:can|may|could|should|safe to|ok(?:ay)? to|ready to|fine to) (?:\w+ ){0,4}clos(?:e|ed|ing)\b|\bclos(?:e|ing) (?:this|the) (?:case|hunt|incident|alert)\b"
    r"|\b(?:is|are|was|were|looks?|appears?|seems?) (?!not\b|n't)(?:(?!not\b)\w+ ){0,3}(?:benign|harmless|legitimate|false positives?)\b|\bfalse alarm\b",
    re.IGNORECASE,
)
_NEGATED = re.compile(r"\b(?:cannot|can't|can not|could not|couldn't|does not|doesn't|do not|don't|unable|not (?:enough|possible|confirmed|proven|prove|mean|safe|ready)|whether|if|before)\b", re.IGNORECASE)

_COUNT_WORDS = {"count", "dcount", "countif", "cnt", "total", "hits", "matches", "sum", "number", "num"}
_AGGREGATE = re.compile(r"\|\s*(?:summarize|count)\b|\b(?:groupBy|count|dcount|countif|stats|timeChart|bucket|sum)\s*\(", re.IGNORECASE)


def _is_empty(value: Any) -> bool:
    """Nothing in it, also when a source writes "nothing" as text."""
    if isinstance(value, (list, tuple)):
        return all(_is_empty(v) for v in value)
    if isinstance(value, str):
        return value.strip().lower() in ("", "[]", "{}", "null", "none", "nan")
    return value is None or value == {} or value != value


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, list):
        # A time series: zero only when every bucket is zero.
        parts = [_number(v) for v in value]
        return None if None in parts else max((abs(p) for p in parts), default=0.0)
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


_ERROR_KEYS = {"error", "errors", "message", "status", "code", "detail", "details", "type", "reason"}


def _counts(row: dict[str, Any]) -> list[float]:
    """The values of a calculated row that say how many events matched."""
    numbers = {k: n for k, v in row.items() if (n := _number(v)) is not None}
    named = [n for k, n in numbers.items() if any(w in _COUNT_WORDS or (w.endswith("count") and w not in ("account", "discount")) for w in key_words(k))]
    return named or list(numbers.values())


def _row_has_data(row: Any, aggregate: bool) -> bool:
    """False for a row that only says "none": empty fields, counts that are all 0, or an error."""
    if not isinstance(row, dict):
        return not _is_empty(row)
    values = {k: v for k, v in row.items() if not _is_empty(v)}
    if not values or ({"error", "errors"} & {str(k).lower() for k in values} and {str(k).lower() for k in values} <= _ERROR_KEYS):
        return False
    numbers = {k: n for k, v in values.items() if (n := _number(v)) is not None}
    if len(numbers) == len(values) and not any(numbers.values()):
        return False
    if aggregate and (pool := _counts(values)) and not any(pool):
        return False
    return True


def _has_zero_count(ev: dict[str, Any]) -> bool:
    """A calculated result in which some count is 0 next to others that are not."""
    return bool(_AGGREGATE.search(ev.get("query_text") or "")) and any(
        isinstance(r, dict) and (pool := _counts(r)) and not all(pool) for r in ev.get("rows") or [])


_LET = re.compile(r"\blet\s+(\w+)\s*=\s*([^;]+);", re.IGNORECASE)
_MADE_UP = re.compile(r"\s*(?:\|\s*)?(?:print|datatable|range|externaldata|makeresults|row|createEvents)\b", re.IGNORECASE)


def reads_telemetry(query: str | None) -> bool:
    """False when the query only returns values that it wrote down itself."""
    text = bare_query(query)
    lets = {name.lower(): body for name, body in _LET.findall(text)}
    main = _LET.sub("", text).strip()
    for _ in range(len(lets) + 1):
        first = re.match(r"\w+", main)
        if not first or first.group(0).lower() not in lets:
            break
        main = lets.pop(first.group(0).lower()).strip()
    if union := re.match(r"union\b(?:\s+\w+\s*=\s*\w+)*\s*(.*)", main.split("|")[0], re.IGNORECASE | re.DOTALL):
        parts = re.split(r",(?![^()]*\))", union.group(1))
        return not all(_MADE_UP.match(part.strip().lstrip("(")) for part in parts)
    return not (_MADE_UP.match(main) and not re.search(r"\b(?:union|join|lookup)\b", main, re.IGNORECASE))


_LIMIT_STAGE = re.compile(
    r"\s*(?:(?:take|limit|sample-distinct|sample|top-nested|top|head|tail)\s+(?:limit\s*=\s*)?(?P<kql>[\w.]+(?:\([^)]*\))?)|(?P<bare>head|tail)\s*$|(?P<fn>head|tail|table|sort|top|sample|groupBy)\s*\((?P<args>.*)\))", re.IGNORECASE | re.DOTALL)
_KEEPS_ROWS = re.compile(r"\s*(?:$|(?:project|project-away|project-keep|project-rename|project-reorder|extend|order|sort|select|rename|table|format|drop|eval|default|head|tail|take|limit)\b)", re.IGNORECASE)


def self_limit(query: str | None, returned: int) -> int | None:
    """The row limit a query set for itself, when that limit hid or may have hidden events."""
    text = bare_query(query)
    lets = {name.lower(): body.strip() for name, body in _LET.findall(text)}
    stages = _LET.sub("", text).split("|")
    for i, stage in enumerate(stages):
        m = _LIMIT_STAGE.match(stage)
        if not m:
            continue
        if m.group("kql"):
            value = lets.get(m.group("kql").lower(), m.group("kql"))
            # A limit that cannot be read is treated as reached.
            limit = int(value) if value.isdigit() else max(returned, 1)
        elif m.group("bare"):
            limit = 10
        else:
            args, fn = m.group("args"), m.group("fn").lower()
            # The function's own limit counts, not one inside a nested call.
            outer = args
            while (flat := re.sub(r"\([^()]*\)", "", outer)) != outer:
                outer = flat
            if re.search(r"\blimit\s*=", outer, re.IGNORECASE):
                args = outer
            if re.search(r"limit\s*=\s*max", args, re.IGNORECASE):
                limit = 1_000_000 if fn == "groupby" else 200_000
                if returned >= limit:
                    return limit
                continue
            else:
                named = re.search(r"limit\s*=\s*\"?(\d+)", args, re.IGNORECASE) or (re.match(r"\s*(\d+)", args) if fn in ("head", "tail") else None)
                limit = int(named.group(1)) if named else 10 if fn == "top" else 20_000 if fn == "groupby" else 200
                if fn == "groupby" and not named:
                    if returned >= limit:
                        return limit
                    continue
        # Anything calculated or filtered after a limit has only seen the limited rows.
        if any(not _KEEPS_ROWS.match(later) for later in stages[i + 1:]) or returned >= limit:
            return limit
    return None


def has_data(ev: dict[str, Any]) -> bool:
    """True when this record holds something that was actually observed."""
    rows = ev.get("rows") or []
    if ev.get("kind") == "mcp":
        row = rows[0] if rows and isinstance(rows[0], dict) else {}
        result = row.get("result")
        found = any(_row_has_data(r, False) for r in result) if isinstance(result, list) else _row_has_data(result, False)
        return not row.get("is_error") and found
    aggregate = bool(_AGGREGATE.search(ev.get("query_text") or ""))
    return any(_row_has_data(r, aggregate) for r in rows)


QUESTION_FIELDS = {"hypothesis": "hypothesis", "disproving_condition": "disproving condition", "asset_scope": "scope", "affected_assets": "affected assets", "time_range": "time range",
                   "affected_identities": "affected identities", "technique_ids": "techniques", "scope_notes": "scope notes", "description": "description"}


def question_of(data: dict[str, Any]) -> dict[str, Any]:
    return {k: data.get(k) or "" for k in QUESTION_FIELDS}


def question_changed(assurance: dict[str, Any], data: dict[str, Any]) -> list[str]:
    """An answer belongs to the question it was asked for."""
    asked = assurance.get("question")
    changed = [label for k, label in QUESTION_FIELDS.items() if asked and k in asked and asked[k] != (data.get(k) or "")]
    return [f"The {' and '.join(changed)} changed after this run started, so its result answers an older question. Run it again."] if changed else []


def result_metadata(res: Any) -> dict[str, Any]:
    """Coverage facts of a connector result, stored with the evidence."""
    meta = getattr(res, "metadata", None) or {}
    out = {
        "complete": bool(getattr(res, "complete", True)),
        "limitations": [str(x)[:400] for x in (getattr(res, "limitations", None) or [])][:10],
        "window": meta.get("window") or {},
    }
    for key in ("requested_window", "transmitted_window", "confirmed_window", "time_window_status", "completion_status"):
        if key in meta:
            out[key] = meta[key]
    if meta.get("custom"):
        out["coverage"] = "Custom HTTP source: source coverage and field completeness are not independently verified."
    return out


def result_note(res: Any, query: str = "") -> str:
    """Plain-language suffix for an evidence summary."""
    parts = []
    if not getattr(res, "complete", True):
        parts.append("INCOMPLETE: " + " ".join(getattr(res, "limitations", None) or ["the source did not search everything."]))
    if not res.rows:
        parts.append("No rows came back. This does not prove that nothing happened.")
    elif not has_data({"kind": "query", "rows": res.rows, "query_text": query}):
        parts.append("The result only holds a count of 0. This does not prove that nothing happened.")
    limit = self_limit(query, len(res.rows))
    if limit is not None:
        parts.append(f"The query limited itself to {limit} rows, so more events may exist.")
    return (" " + " ".join(parts)) if parts else ""


# Whether passing source checks may lead to "benign" without a person. Off: the checks have never run
# on a real platform, and they do not judge whether a query fits the question. Turning this on is
# the owner's decision.
AUTOMATIC_CLEAR = False
NO_TEST = "Nobody has shown that these queries can find the behaviour. A wrong word or field also returns nothing. Run a harmless test of it, and record it in the case."
NOT_AUTOMATIC = "Volk's log source checks are information only for now. Check that the queries fit the question before you call the case benign."

SOURCES_UNPROVEN = ("Volk has not checked that the log sources were receiving events for the whole time range, record the fields that were searched, and cover the hosts in scope. "
                    "Check this yourself before you call the case benign.")


# Text of well-known tools and commands that steal passwords or destroy backups. This list is
# short on purpose: it makes sure that such a row never passes silently, it does not detect attacks.
_KNOWN_BAD = re.compile(r"mimikatz|sekurlsa|lsadump|kerberos::|invoke-mimikatz|comsvcs(?:\.dll)?\W{1,4}(?:#?\+?24|minidump)|procdump\S*\s.{0,60}\blsass"
                        r"|\bntdsutil\b.{0,80}\bifm\b|reg(?:\.exe)?\W{1,3}save\s+\W{0,2}hklm\W{1,4}(?:sam|security|system)\b|vssadmin\S*\s+delete\s+shadows|\brubeus\b|\bsharphound\b", re.IGNORECASE)


def source_key(evidence: dict[str, Any]) -> str:
    """Which source the alarm came from. Verified identities keep tenants apart; old records fall back to connector or source name."""
    meta = evidence.get("metadata") if isinstance(evidence.get("metadata"), dict) else {}
    identity = meta.get("source_identity")
    if isinstance(identity, str) and identity:
        return "identity:" + identity
    connector_id = meta.get("connector_id")
    if connector_id not in (None, ""):
        return "connector:" + str(connector_id)
    return "source:" + str(evidence.get("source") or "")


def scan_rows(rows: Any, source: str = "") -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Every text in these rows that is known from attacks: the hosts it was seen on, and a key for each row that holds it.

    The same event has the same key in every search of the same source that returns it. The key is "" if the row does not say which event it is.
    """
    hosts: dict[str, list[str]] = {}
    keys: dict[str, list[str]] = {}
    prefix = f"{source}|" if source else ""
    for row in rows or []:
        found = dict.fromkeys(m.group(0)[:60].lower() for m in _KNOWN_BAD.finditer(json.dumps(row, default=str, ensure_ascii=False).replace("\\\\", "\\")))
        if found:
            at, key = hosts_in(row) or [""], _row_key(row)
            if key and prefix:
                key = prefix + key
            for text in found:
                seen = hosts.setdefault(text, [])
                seen += [h for h in at if h not in seen]
                keys.setdefault(text, []).append(key)
    return hosts, keys


def known_bad(rows: Any) -> dict[str, list[str]]:
    return scan_rows(rows)[0]


_EVENT_ID = re.compile(r"(?:^|\.)(?:_id|event\.id|eventid)$")
# When it happened. Not every time will do: the creation time of a file is the same each time somebody starts it.
_EVENT_TIME = re.compile(r"(?:^|\.)(?:@?timestamp|timegenerated|timecreated|_time|event\.(?:created|start)|event_?time|utctime|contexttimestamp|activitydatetime|createddatetime|process\.start|process(?:creation|start)time)$")
_EXACT = re.compile(r"\d{10}(?:\d{3})?(?:\.\d+)?$|\d{4}-\d\d-\d\d[T ]\d\d:\d\d")
_GROUPED = re.compile(r"(?:^|[^a-z])d?count(?:$|[^a-z])|(?<!ac)count_?$|(?:^|[^a-z])total(?:$|[^a-z])")


def _row_key(row: Any) -> str:
    """"" for a row that does not say which event it is: "mimikatz on FIN-1, count 1" can be another start of it every time."""
    flat = _flat(row) if isinstance(row, dict) else []
    if any(_GROUPED.search(k) for k, _ in flat):
        return ""
    timed = any(_EVENT_TIME.search(k) and _EXACT.match(v) for k, v in flat)
    if not timed and not any(_EVENT_ID.search(k) and len(v) >= 12 for k, v in flat):  # 4688 is a kind of event, not one event
        return ""
    return hashlib.sha256(json.dumps(row, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()[:24]


def _covered(alarm: dict[str, Any], every: list[dict[str, Any]], seen: Any, until: str) -> bool:
    """Did the person who decided already have this event before them? The same text at another time or by another user is news."""
    def known(a: dict[str, Any]) -> bool:
        if isinstance(seen, list):
            return a["id"] in seen
        return bool(until) and bool(a.get("at")) and a["at"] <= until  # decided with an earlier version of Volk
    if known(alarm):
        return True
    before = {k for a in every if a.get("match") == alarm.get("match") and a["kind"] == alarm["kind"] and known(a) for k in a.get("events") or []}
    return bool(alarm.get("events")) and "" not in alarm["events"] and set(alarm["events"]) <= before


def not_accepted(data: dict[str, Any], alarm: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Alarms that nobody explained and that nobody accepted when recording "benign"."""
    override = data.get("outcome_override") or {}
    accepted = [a for a in alarm if a["text"] in (override.get("reasons") or [])]
    return [a for a in unexplained(data, alarm)
            if not any(x["kind"] == a["kind"] and x.get("match") == a.get("match") for x in accepted) or not _covered(a, accepted, override.get("seen_evidence"), str(override.get("at") or ""))]


def _explained(alarm: dict[str, Any], reasons: list[str]) -> bool:
    """A person explained an alarm if their own reasons name the alarming text on every host where it was seen."""
    def names(reason: str, host: str) -> bool:
        return not host or bool(re.search(rf"(?<![\w-]){re.escape(host.split('.')[0])}(?![\w-])", reason))
    match = alarm.get("match")
    return bool(match) and all(any(match.lower() in r and names(r, h) for r in reasons) for h in alarm.get("hosts") or [""])


def alarming(evidence: list[dict[str, Any]]) -> list[str]:
    return [a["text"] for a in alarms(evidence)]


def alarms(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rows that must never pass without a person seeing them, whatever a model says or leaves out."""
    out = []
    for e in evidence:
        meta, rows = e.get("metadata") or {}, e.get("rows") or []
        name, at = f"'{e.get('title')}'", str(e.get("executed_at") or "")
        if meta.get("injection_warnings"):
            out.append({"id": str(e.get("id")), "at": at, "kind": "steering", "text": f"{name} contains text that looks like instructions to the AI, so the AI's reading of it cannot be trusted. Read these rows yourself."})
        if e.get("kind") == "intel" and str(meta.get("verdict") or "").lower() == "malicious":
            out.append({"id": str(e.get("id")), "at": at, "kind": "attack", "match": str(meta.get("indicator") or ""), "events": [f"indicator:{meta.get('indicator')}"], "text": f"{name}: threat intelligence calls this indicator malicious."})
        elif e.get("kind") != "intel":
            source = source_key(e)
            if "known_bad" in e:
                bad, raw_keys = e["known_bad"], e.get("bad_rows") or {}
                keys = {text: [key if key.startswith(source + "|") else f"{source}|{key}" for key in found_keys if key]
                        for text, found_keys in raw_keys.items()}
            else:
                bad, keys = scan_rows(rows, source)
            for found, hosts in bad.items():
                where = [h or "an unnamed host" for h in hosts]
                out.append({"id": str(e.get("id")), "at": at, "kind": "attack", "match": found, "hosts": hosts, "events": keys.get(found) or [],
                            "text": f"{name} contains '{found}' on {', '.join(where[:8])}{f' and {len(where) - 8} more hosts' if len(where) > 8 else ''}, which is known from attacks. "
                                    "Read these rows yourself. If they are harmless, dismiss the finding with a reason that names this text and each host."})
    return out


def assess(evidence: list[dict[str, Any]], queries: list[dict[str, Any]], query_errors: list[dict[str, Any]],
           rows_unseen: int = 0, sources_proven: bool = False, source_checks: dict[str, Any] | None = None, search_open: str = "",
           extra: list[str] | None = None) -> dict[str, Any]:
    checked = source_checks or {}
    confirmed = {e["id"] for e in evidence if AUTOMATIC_CLEAR and e.get("kind") == "query" and proven(checked.get(e.get("id")))}
    ran = [e for e in evidence if e.get("kind") == "query"]
    telemetry = [e for e in ran if reads_telemetry(e.get("query_text"))]
    with_rows = [e for e in telemetry if has_data(e)]
    # Nothing found is an answer when the source was working. Then it needs no rows.
    empties = [e for e in telemetry if not has_data(e) and e.get("id") not in confirmed]
    incomplete = [e for e in telemetry if (e.get("metadata") or {}).get("complete") is False]
    cut = [e for e in with_rows if int(e.get("row_count") or 0) > len(e.get("rows") or [])
           or len(e.get("rows") or []) > settings.max_evidence_rows_sent]
    limits = [n for e in telemetry if (n := self_limit(e.get("query_text"), max(int(e.get("row_count") or 0), len(e.get("rows") or [])))) is not None]
    not_run = max(0, len(queries) - len(ran))
    reasons: list[str] = []
    # The reason stays either way. Only its text must not contradict checks that passed.
    working = bool(empties) and all(proven(checked.get(e.get("id"))) for e in empties)
    if not telemetry:
        reasons.append("No telemetry query ran.")
    elif not with_rows and empties:
        reasons.append("Every telemetry query returned no rows or only a count of 0" + (". The log source checks passed, but an empty result alone does not show that nothing happened." if working else ", so nothing shows that the data source was working."))
    empty = len(empties)
    if with_rows and empty:
        reasons.append(f"{empty} telemetry quer{'y' if empty == 1 else 'ies'} returned no rows or only a count of 0" + (". The log source checks passed, but an empty result alone does not show that nothing happened." if working else ", and nothing shows whether that data source was working."))
    if not_run:
        reasons.append(f"{not_run} of {len(queries)} planned queries did not run.")
    if search_open:
        reasons.append(search_open)
    if incomplete:
        reasons.append(f"{len(incomplete)} telemetry quer{'y was' if len(incomplete) == 1 else 'ies were'} only partly searched.")
    if cut or rows_unseen:
        reasons.append("Not every matching row was reviewed.")
    if len(telemetry) < len(ran):
        reasons.append(f"{len(ran) - len(telemetry)} query result(s) hold only values written in the query itself, not telemetry.")
    if zero := sum(1 for e in with_rows if _has_zero_count(e) and e.get("id") not in confirmed):
        reasons.append(f"{zero} telemetry quer{'y' if zero == 1 else 'ies'} counted 0 events for part of the question, and nothing shows whether that part was being recorded.")
    if any(re.search(r"\bisfuzzy\s*=\s*true\b", e.get("query_text") or "", re.IGNORECASE) for e in telemetry):
        reasons.append("A query was told to skip missing tables without reporting them (isfuzzy=true).")
    if telemetry and not sources_proven:
        if checked:
            for e in telemetry:
                failed = [c for c in (checked.get(e["id"]) or {}).get("checks") or [] if c["status"] != "pass"]
                if failed or not proven(checked.get(e["id"])):
                    reasons.append(f"The log source of '{e.get('title')}' is not confirmed. " + " ".join(dict.fromkeys(c["detail"] for c in failed) or ["It was not checked."]))
            if with_rows:
                reasons.append(f"{_plural(len(with_rows), 'query', 'queries')} returned rows. Only the AI judged them, so a person has to read them.")
            tested = {e["id"]: (checked.get(e["id"]) or {}).get("tests") or [] for e in telemetry}
            asked = {str(q.get("evidence_id")): str(q.get("hypothesis_id") or "") for q in queries}
            # Every question needs its own proof. A query without a known question stands for itself.
            groups: dict[str, bool] = {}
            for e in telemetry:
                name = f"hypothesis {asked[e['id']]}" if asked.get(e["id"]) else f"'{e.get('title')}'"
                groups[name] = groups.get(name, False) or any(t["found"] for t in tested[e["id"]])
            if not any(tested.values()):
                reasons.append(NO_TEST)
            elif any(groups.values()) and not all(groups.values()):
                reasons.append(f"No query found a recorded test for {', '.join(n for n, ok in groups.items() if not ok)}, so these queries may look for the wrong thing.")
            elif not any(groups.values()):
                # These reasons reach the model in later prompts, so they never name the test. statement() shows it to people.
                reasons.append("None of the queries found the recorded test of this behaviour, so they may look for the wrong thing.")
            if not AUTOMATIC_CLEAR:
                reasons.append(NOT_AUTOMATIC)
        else:
            reasons.append(SOURCES_UNPROVEN)
    if limits:
        reasons.append(f"{len(limits)} telemetry quer{'y' if len(limits) == 1 else 'ies'} stopped at a row limit set in the query itself ({', '.join(str(n) for n in sorted(set(limits)))}), so more events may exist.")
    reasons += [r for r in dict.fromkeys([*alarming(evidence), *(extra or [])]) if r not in reasons]
    return {
        "can_conclude_clear": not reasons, "reasons": reasons, "queries_planned": len(queries),
        "queries_with_rows": len(with_rows), "queries_empty": len(telemetry) - len(with_rows),
        # Results that count as an observation although they are empty.
        "supported_empty": sorted(e["id"] for e in telemetry if e.get("id") in confirmed and not has_data(e)
                                  and (e.get("metadata") or {}).get("complete") is not False and self_limit(e.get("query_text"), 0) is None),
        "queries_incomplete": len(incomplete), "queries_failed": len(query_errors),
        # Part of the planned search is missing, as opposed to: it ran, but proves too little.
        "search_incomplete": bool(not telemetry or not_run or incomplete or search_open),
    }


def open_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings that point to a threat, or are serious and unresolved, and that nobody has dismissed."""
    return [f for f in findings if f.get("human_disposition") == "true_positive" or ((f.get("status") or f.get("ai_status")) in ("confirmed", "suspected")
                                    or ((f.get("status") or f.get("ai_status")) == "inconclusive" and f.get("severity") in ("critical", "high")))
            and f.get("human_disposition") not in ("false_positive", "benign_true_positive", "duplicate")]


def finding_key(f: dict[str, Any]) -> str:
    """One finding as it was judged: a higher rating later is a new situation."""
    return f"{f.get('finding_id') or f.get('id') or f.get('title')}|{f.get('status') or f.get('ai_status')}|{f.get('severity')}|{f.get('human_disposition') == 'true_positive'}"


UNFINISHED = {"error": "failed", "cancelled": "was cancelled", "interrupted": "was interrupted", "budget_reached": "stopped at a limit", "invalid_model_output": "got no usable answer from the model"}
DISMISSED = ("false_positive", "benign_true_positive", "duplicate")


def benign_doubts(data: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]]]:
    """What speaks against "benign" right now: limits of the search, and findings that are still open."""
    check = data.get("assurance") or {}
    # Open findings are judged as they stand now, because people resolve them after the run.
    reasons = [] if check.get("can_conclude_clear") else [r for r in check.get("reasons") or ["No AI run has checked this case."] if r not in (check.get("finding_reasons") or [])]
    reasons += [r for r in question_changed(check, data) if r not in reasons]
    if (state := data.get("last_run_outcome")) in UNFINISHED:
        reasons.append(f"The last AI run {UNFINISHED[state]}, so what it collected was not fully analysed. Run it again.")
    return reasons, open_findings([f for f in data.get("findings") or [] if isinstance(f, dict)])


def unaccepted_doubts(data: dict[str, Any], known: dict[str, Any] | None = None) -> list[str]:
    """Doubts that nobody accepted when recording "benign". ``known`` leaves out those an earlier version already had."""
    override = data.get("outcome_override") or {}
    reasons, still_open = benign_doubts(data)
    old_reasons, old_open = benign_doubts(known) if known is not None else ([], [])
    seen = {*(override.get("open_findings") or []), *map(finding_key, old_open)}
    if (asked := data.get("outcome_question")) and not any("answers an older question" in r for r in reasons):
        if changed := [label for k, label in QUESTION_FIELDS.items() if k in asked and asked[k] != (data.get(k) or "")]:
            reasons.append(f"The {' and '.join(changed)} changed after this outcome was recorded, so it answers an older question.")
    return [r for r in reasons if r not in (override.get("reasons") or []) and r not in old_reasons] + [
        f"Finding '{f.get('title')}' ({f.get('severity')}) is open." for f in still_open if finding_key(f) not in seen]


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def unexplained(data: dict[str, Any], alarm: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Alarms that no person has explained.

    One query can return thousands of rows, so dismissing a finding about some of them does not explain the alarming one.
    Only what the person wrote counts: the model wrote the finding itself.
    """
    dismissed = [f for f in data.get("findings") or [] if isinstance(f, dict)
                 and f.get("human_disposition") in DISMISSED and f.get("human_disposition") != "duplicate" and (f.get("status") or f.get("ai_status")) != "ruled_out"]
    seen = data.get("triage_seen") or {}
    return [a for a in alarm if not _explained(a, [str(f.get("triage_reason") or "").lower() for f in dismissed
                                                   if _covered(a, alarm, seen.get(str(f.get("finding_id") or "")), str(f.get("triaged_at") or ""))])]


def _conclusion(data: dict[str, Any], alarm: list[dict[str, Any]]) -> tuple[str, str] | None:
    """What the last run says apart from "nothing found". Only without any of this may a headline say that no threat was found."""
    findings = [f for f in data.get("findings") or [] if isinstance(f, dict)]
    status = lambda f: f.get("status") or f.get("ai_status")  # noqa: E731
    state, check = data.get("last_run_outcome"), data.get("assurance") or {}
    dismissed = [f for f in findings if f.get("human_disposition") in DISMISSED and status(f) != "ruled_out"]
    alarm = unexplained(data, alarm)  # the worst news comes first
    if any(a["kind"] == "attack" for a in alarm):
        return "threat", "The evidence contains signs of an attack that nobody has explained."
    if alarm:
        return "threat", "The evidence contains text that tries to steer the AI, so its analysis cannot be trusted."
    if state == "running":
        return "unchecked", "An AI run is working on this case, or was interrupted."
    if state in UNFINISHED:
        return "unchecked", f"The last AI run {UNFINISHED[state]}."
    if not check:
        return "unchecked", "No AI run has finished its search in this case."
    if state == "no_data":
        return "no", "The search returned no data. That does not show that the systems are clean."
    if threats := [o for o in (data.get("challenge") or {}).get("objections") or [] if o.get("kind") == "threat"]:
        return "threat", f"The independent check names {_plural(len(threats), 'possible sign', 'possible signs')} of an attack."
    recommended = data.get("outcome_recommendation") or ""
    if recommended not in ("", "inconclusive", "visibility_gap", *CLEAR_OUTCOMES):
        return "threat", f"The analysis points to a possible threat ({recommended.replace('_', ' ')})."
    if dismissed:
        who = ", ".join(sorted({str(f.get("triaged_by")) for f in dismissed if f.get("triaged_by")})) or "A person"
        return "person", f"Volk reported {_plural(len(dismissed), 'possible threat', 'possible threats')} that {who} dismissed: {'; '.join(str(f.get('title')) for f in dismissed[:3])}."
    if unclear := [f for f in findings if status(f) == "inconclusive" and f.get("human_disposition") not in DISMISSED]:
        return "no", f"{_plural(len(unclear), 'finding is', 'findings are')} unresolved: {'; '.join(str(f.get('title')) for f in unclear[:3])}."
    return None


BY_HAND = "The searches were run by hand and Volk has not validated them."


def _gap(g: dict[str, Any]) -> str:
    text = " ".join(str(g.get(k)).strip() for k in ("gap", "impact") if str(g.get(k) or "").strip()) if not g.get("gap") else str(g["gap"])
    return f"{g.get('data_source') or 'Data source'}: {text or 'not covered.'}"


_ADVICE = {
    "case": "Search without regard to case: =~ or has in KQL, /.../i in CQL, several spellings in Elasticsearch.",
    "source": "Connect a data source. Volk can check its log sources.",
    "test": "The query must return the event of the test. A query that names a host only finds a test on that host, so test on a machine in scope, before the searched time.",
    "query": "Split it into simple queries: one log source, plain conditions on known columns, no joins or calculated values.",
    "receiving": "Check the sensor or the log forwarding for the days that are missing, then run the case again.",
    "fields": "Check the field name against real events of this source.",
    "scope": "Name every host in the case scope, and check the sensors of the hosts that are missing.",
}


def statement(case: dict[str, Any], evidence: list[dict[str, Any]], alarm: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Is an all-clear justified, and what could not be seen? Written by code from the stored case, never by a model."""
    data = case.get("data") or {}
    if not isinstance(data.get("source_checks") or {}, dict):  # damaged: read it as "not checked", so the page still opens
        data = {**data, "source_checks": {}}
    reasons, still_open = benign_doubts(data)
    outcome, override = case.get("outcome") or "", data.get("outcome_override") or {}
    alarm = alarms(evidence) if alarm is None else alarm
    said = _conclusion(data, alarm)
    check = data.get("assurance") or {}
    gaps = [_gap(g) for g in data.get("coverage_gaps") or [] if isinstance(g, dict) and any(g.get(k) for k in ("data_source", "gap", "impact"))] if check else []
    gaps = [*scope_gaps(data), *gaps]
    unseen = [*(reasons if check else []), *gaps]
    if not check and data.get("last_run_outcome") not in (*UNFINISHED, "running") and any(e.get("kind") == "query" and not e.get("run_id") for e in evidence):
        unseen.append(BY_HAND)
        if said and said[0] == "unchecked":
            said = ("unchecked", BY_HAND)
    unseen += [a["text"] for a in alarm]
    if late := data.get("late_results") or []:
        unseen.append(f"{_plural(len(late), 'result', 'results')} arrived after the case was closed and {'is' if len(late) == 1 else 'are'} not part of it: {'; '.join(str(x.get('title')) for x in late[:5])}. Reopen the case to add {'it' if len(late) == 1 else 'them'}."
                      if not all(x.get("lost") for x in late) else f"{_plural(len(late), 'late result', 'late results')} could not be added to the case, because the stored copy is missing or was changed. Run the search again.")
        unseen += [w for x in late for w in x.get("warnings") or []]
    if (since := check.get("started_at")) and data.get("last_run_outcome") not in UNFINISHED:
        later = [e for e in evidence if e.get("run_id") != data.get("last_run_id") and str(e.get("executed_at") or "") >= since]
        if later:
            unseen.append(f"{_plural(len(later), 'evidence record was', 'evidence records were')} added after the last run started and not analysed: {'; '.join(str(e.get('title')) for e in later[:5])}. Run it again.")
        later_ids = {e.get("id") for e in later}
        manual_older = [e for e in evidence if e.get("kind") in ("query", "mcp", "intel") and e.get("run_id") in (None, "") and e.get("id") not in later_ids]
        if manual_older and not any("manual evidence record" in str(r).lower() for r in unseen):
            unseen.append(f"{_plural(len(manual_older), 'manual evidence record was', 'manual evidence records were')} not analysed by the last run: {'; '.join(str(e.get('title')) for e in manual_older[:5])}. Read them yourself or analyse them in a new run.")
    if check.get("can_conclude_clear") and (data.get("challenge") or {}).get("status") != "completed":
        unseen.append("No independent check of the evidence was completed.")
    if check.get("can_conclude_clear") and data.get("outcome_recommendation") not in CLEAR_OUTCOMES:
        unseen.append("The analysis did not recommend to call this case benign.")
    current = {q.get("evidence_id") for q in data.get("queries") or []}
    # Facts about what the searches could not see. They never decide anything, because how common this is differs per platform.
    notes = list(dict.fromkeys(c["note"] for key, x in (data.get("source_checks") or {}).items() if key in current for c in x.get("checks") or [] if c.get("note")))
    if (ch := data.get("challenge") or {}) and ch.get("status") == "completed" and ch.get("same_provider"):
        notes.append("The independent check used the same AI provider and model as the analysis; it is a second call, not a separate service.")
    until = min((c["until"] for key, x in (data.get("source_checks") or {}).items() if key in current for c in x.get("checks") or [] if c.get("until")), default="")
    if check and (none := (data.get("skills") or {}).get("without_skill")):
        notes.append(f"No skill was used for {', '.join(none)}, because more skills fitted than one run can use.")
    notes += [f"The search plan followed the skill \"{s.get('name')}\", version {s.get('version')}. It may have narrowed the search." for s in (data.get("skills") or {}).get("used") or []] if check else []
    notes += hiding.notes(data.get("hidden") or {}) if check else []
    if until:  # a query that ran earlier than the checks covers less
        until = min([until, *(str(end) for e in evidence if e.get("id") in current and (end := (((e.get("metadata") or {}).get("api") or {}).get("window") or {}).get("end")))])
    # Escalating a small sign is a reason to look closer. It confirms nothing.
    linked = str(data.get("escalated_to") or "incident response") if outcome == "escalated" else ""
    confirmed = outcome == "probable_malicious" or any(f.get("human_disposition") == "true_positive" for f in still_open)
    if outcome in _MALICIOUS_OUTCOMES or still_open:
        n = len(still_open)
        verdict, headline = "threat", f"{n} finding{' that points' if n == 1 else 's that point'} to a threat {'is' if n == 1 else 'are'} open." if n else f"This hunt was escalated to {linked}." if linked else "This case is recorded as a threat."
    elif outcome in CLEAR_OUTCOMES and (override or reasons):
        verdict, headline = "person", "Volk's checks do not support this assessment."
        if said and said[0] == "threat":
            headline += f" What speaks against it: {said[1]}"
    elif said:
        verdict, headline = said
    elif unseen:
        verdict, headline = "no", f"Volk found no threat, but {_plural(len({*unseen, *notes}), 'limitation remains', 'limitations remain')}."
    else:
        verdict, headline = "supported", (f"Volk's checks passed, but {notes[0]} " if notes else "Volk's checks found nothing that speaks against it. ") + "The checks cannot tell whether the queries looked for the right thing. The decision is yours."
    if verdict == "person":
        label = f"Benign, recorded by {who if (who := override.get('by')) and who != ANONYMOUS else 'a person'}" if outcome in CLEAR_OUTCOMES else "Findings dismissed by a person"
    else:
        label = {"threat": "Threat confirmed" if confirmed else f"Escalated to {linked}" if linked else "Threat suspected", "no": "Inconclusive", "unchecked": "Not assessed", "supported": "No threat found in the verified data"}[verdict]
    checks, searched, steps = data.get("source_checks") or {}, [], []
    for e in evidence:
        if e.get("kind") != "query" or e.get("id") not in current:
            continue
        found = [*((checks.get(e["id"]) or {}).get("checks") or []),
                 *({"name": "test", "label": "Finds the known test", "status": "pass" if t.get("found") else "fail", "detail": t.get("detail") or ""} for t in (checks.get(e["id"]) or {}).get("tests") or [])]
        searched.append({"evidence_id": e["id"], "title": e.get("title"), "source": e.get("source"), "rows": e.get("row_count"), "window": (e.get("params") or {}).get("time_range"),
                         "complete": (e.get("metadata") or {}).get("complete") is not False, "checks": [{k: c.get(k) for k in ("name", "label", "status", "detail")} for c in found], "hosts": next((c["hosts"] for c in found if c.get("hosts")), None)})
        for c in found:
            if c.get("status") != "pass" and c.get("name") in _ADVICE and (c["name"] == "query" or not any(x.get("name") == "query" and x.get("status") != "pass" for x in found)):
                steps.append(f"{e.get('title')}: {_ADVICE[c['name']]}")
    failed = [{"title": q.get("title"), "status": q.get("status") or "planned"} for q in data.get("queries") or [] if not q.get("evidence_id")]
    missing = (data.get("challenge") or {}).get("missing_queries") or []
    return {"verdict": verdict, "label": label, "headline": headline, "confirmed": confirmed, "escalated_to": linked, "assessed_through": f"{until[:16].replace('T', ' ')} UTC" if until else "",
            "not_seen": list(dict.fromkeys([*unseen, *notes])),
            "main_limitations": main_limitations([x for x in unseen if x not in gaps and x not in [a["text"] for a in alarm]], gaps, [a["text"] for a in alarm], notes), "searched": searched, "not_run": failed,
            "next_steps": list(dict.fromkeys(steps)), "missing_queries": missing, "covers_until": until, "open_findings": [f.get("title") for f in still_open]}


def enforce_on_answer(text: str, *, cited: bool, assurance: dict[str, Any], findings: list[dict[str, Any]], note_limits: bool = False) -> tuple[str, list[str]]:
    """Remove "all clear" and "you can close this" from an answer the case cannot support."""
    reasons = list(assurance.get("reasons") or [])
    if not assurance:
        reasons.append("No AI run has checked this case.")
    if open_findings(findings):
        reasons.append("A finding is still open.")
    if not cited:
        reasons.append("The answer names no stored evidence.")
    if assurance.get("can_conclude_clear") and not reasons:
        return text, []
    kept, removed = [], []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        unsupported = False
        for pattern in (_ALL_CLEAR_TEXT, _CLOSE_TEXT):
            for m in pattern.finditer(sentence):
                clause = re.split(r"[,;:]", sentence[:m.start()])[-1]
                unsupported = unsupported or not _NEGATED.search(clause)
        (removed if unsupported else kept).append(sentence)
    if not removed:
        return f"{text} (Volk's checks do not support calling this case clean.)" if text and note_limits else text, []
    statement = "The stored evidence does not support calling this case clean or closing it. " + " ".join(reasons)
    return f"{statement} {' '.join(kept)}".strip(), [f"Removed {len(removed)} statement(s) that said or implied that no threat exists."]


def enforce_on_analysis(analysis: dict[str, Any], evidence: list[dict[str, Any]], assurance: dict[str, Any],
                        carried: list[dict[str, Any]] | None = None) -> list[str]:
    """Correct conclusions the evidence cannot carry. Returns what was changed."""
    notes: list[str] = []
    # Intel says something about an indicator, not about what happened in this estate.
    observed = {e["id"] for e in evidence if e.get("kind") in ("query", "mcp") and has_data(e)} | set(assurance.get("supported_empty") or [])
    any_data = {e["id"] for e in evidence if has_data(e)}
    invented = [f for f in analysis["findings"] if f.get("unverified_quotes")]
    for f in invented:
        before = f["status"]
        if f["status"] == "ruled_out":
            f["status"], f["confidence"] = "inconclusive", "low"
        elif not f.get("evidence_quotes"):
            f["status"], f["confidence"] = "suspected" if before == "confirmed" else before, "low"
        elif f["confidence"] == "high":
            f["confidence"] = "medium"
        change = f"changed from {before.replace('_', ' ')} to {f['status']}, confidence {f['confidence']}" if before != f["status"] else f"confidence is now {f['confidence']}"
        notes.append(f"'{f['title']}' quoted {f['unverified_quotes']} text(s) that are not in the cited evidence; {change}.")
    for f in analysis["findings"]:
        # An alarm stands when it is unknown whose row it is. To dismiss a threat, that is not enough.
        quotes = [q for q in f.get("evidence_quotes") or [] if not (q.get("other_host") or q.get("other_user") or q.get("outside_window") or (f["status"] == "ruled_out" and q.get("user_not_compared")))]
        whose = "user" if any(q.get("other_user") for q in f.get("evidence_quotes") or []) else "computer"
        foreign = (" Volk could not compare the user of the rows it quotes." if all(q.get("user_not_compared") for q in f.get("evidence_quotes") or []) else f" The rows it quotes belong to another {whose}.") if f.get("evidence_quotes") and not quotes else ""
        cited = set(f.get("evidence_ids") or [])
        if f["status"] == "ruled_out" and not cited & observed:
            f["status"], f["confidence"] = "inconclusive", "low"
            notes.append(f"'{f['title']}' was marked ruled out, but no cited query returned data; changed to inconclusive.")
        elif f["status"] == "confirmed" and not cited & any_data:
            # Keep the alarm visible: an unproven threat becomes suspected, never dismissed.
            f["status"], f["confidence"] = "suspected", "low"
            notes.append(f"'{f['title']}' was marked confirmed, but its cited evidence holds no data; changed to suspected.")
        elif f["status"] == "confirmed" and not quotes:
            f["status"], f["confidence"] = "suspected", "medium" if f["confidence"] == "high" else f["confidence"]
            notes.append(f"'{f['title']}' was marked confirmed without quoting any stored row{f' of its own {whose}' if foreign else ''}; changed to suspected.{foreign}")
        elif f["status"] == "ruled_out" and f["severity"] in ("critical", "high") and not quotes:
            f["status"], f["confidence"] = "inconclusive", "low"
            notes.append(f"'{f['title']}' ({f['severity']}) was marked ruled out without quoting any stored row{f' of its own {whose}' if foreign else ''}; changed to inconclusive.{foreign}")
    if any(q.get("outside_window") for f in analysis["findings"] for q in f.get("evidence_quotes") or []):
        notes.append("A quoted row is outside the searched time window, so it cannot confirm a finding.")
    if analysis["outcome_recommendation"] in CLEAR_OUTCOMES:
        why, about_findings = list(assurance["reasons"]), []
        if not any(set(f.get("evidence_ids") or []) & observed for f in analysis["findings"]):
            why.append("No finding explains the rows that were returned.")
        else:
            explained = set().union(*(set(f.get("evidence_ids") or []) for f in analysis["findings"]))
            if loose := [e["id"] for e in evidence if e.get("kind") == "query" and has_data(e) and e["id"] not in explained]:
                why.append(f"{len(loose)} query result(s) with data are not explained by any finding: {', '.join(loose[:5])}.")
        if gaps := [str(g.get("data_source") or g.get("gap")) for g in analysis.get("coverage_gaps") or [] if g.get("data_source") or g.get("gap")]:
            why.append(f"The analysis itself names data it could not see: {', '.join(gaps[:5])}.")
        if invented:
            why.append("A finding quoted text that is not in the evidence.")
        if open_findings(analysis["findings"]):
            about_findings.append("A finding that points to a threat, or a serious one without a conclusion, is still open.")
        if open_findings(carried or []):
            about_findings.append("A finding from an earlier run is still open.")
        if any(f.get("human_disposition") == "true_positive" for f in carried or []):
            about_findings.append("An analyst confirmed an earlier finding in this case.")
        why += about_findings
        # Kept apart, because people resolve these one by one after the run.
        assurance["finding_reasons"] = about_findings
        if why:
            analysis["outcome_recommendation"] = "inconclusive"
            assurance["can_conclude_clear"] = False
            assurance["reasons"] = why
            notes.append("The model recommended 'benign', which this run cannot support: " + " ".join(why))
    return notes


def is_malicious(outcome: str) -> bool:
    return outcome in _MALICIOUS_OUTCOMES


def reopen_challenged(findings: list[dict[str, Any]], objections: list[dict[str, Any]]) -> list[str]:
    """Something was ruled out, but the independent check quotes a stored row of the same evidence that could be an attack."""
    notes = []
    for o in objections:
        cited = {q.get("evidence_id") for q in o.get("evidence_quotes") or []}
        for f in findings if o.get("kind") == "threat" else []:
            if f["status"] == "ruled_out" and cited & set(f.get("evidence_ids") or []):
                f["status"], f["confidence"] = "inconclusive", "low"
                notes.append(f"'{f['title']}' was marked ruled out, but the independent check objects: {o['text']} Changed to inconclusive.")
    return notes


def enforce_on_report(report: dict[str, Any], assurance: dict[str, Any], outcome: str) -> list[str]:
    """Make sure no reader is told "all clear" when the run cannot support it."""
    notes: list[str] = []
    if outcome in CLEAR_OUTCOMES and assurance["can_conclude_clear"]:
        return notes
    if outcome not in _MALICIOUS_OUTCOMES:
        statement = ("This review is not finished and does not confirm whether the systems are affected. "
                     "The available data was not enough to reach a conclusion.")
        for key, label in (("customer_notice", "customer notice"), ("executive_summary", "executive summary")):
            text = report.get(key) or ""
            if key == "customer_notice" and text:
                # No word list recognises every way or language to say "you are safe", and
                # customers cannot check it. They only get the statement written here.
                report[key] = statement
                notes.append("The model's customer notice was replaced by a fixed statement, because this run did not reach a conclusion.")
            elif _ALL_CLEAR_TEXT.search(text):
                report[key] = statement
                notes.append(f"The model's {label} said or implied that no threat exists. It was replaced, because this run cannot support that.")
            elif text:
                report[key] = f"{statement} {text}"
    if assurance["reasons"]:
        report["technical_summary"] = ("Limits of this run: " + " ".join(assurance["reasons"]) + " " + (report.get("technical_summary") or "")).strip()
    return notes


def short_answer(store: Any, case: dict[str, Any]) -> dict[str, str]:
    """The answer for places outside the case page, next to a conclusion that somebody else wrote."""
    said = statement(case, store.list_evidence(case["id"], include_rows=True))
    return {"verdict": said["verdict"], "label": said["label"], "headline": said["headline"], "assessed_through": said["assessed_through"], "covers_until": said["covers_until"]}


def main_limitations(reasons: list[str], gaps: list[str], alarm: list[str], notes: list[str]) -> list[dict[str, Any]]:
    """The limitations in the order in which they could hide a threat, with equal ones as one entry. ``count`` says how many it stands for."""
    general = (NO_TEST, NOT_AUTOMATIC, SOURCES_UNPROVEN)
    sources = [r for r in reasons if r.startswith("The log source of '")]
    rest = [r for r in reasons if r not in sources]
    late = [r for r in rest if r in general or "returned rows. Only the AI" in r or "returned no rows or only a count of 0" in r]
    grouped = [{"text": f"The log sources of {len(sources)} searches are not confirmed, so an attack may be missing from them.", "count": len(sources)}] if len(sources) > 1 else [{"text": x, "count": 1} for x in sources]
    one = lambda texts: [{"text": x, "count": 1} for x in dict.fromkeys(texts)]  # noqa: E731
    return [*one(alarm), *one(gaps), *grouped, *one(r for r in rest if r not in late), *one(late), *one(notes)]
