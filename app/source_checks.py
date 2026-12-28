"""Could the query and its log source have shown the thing we looked for?

An empty result only means something if Volk understands the whole query, the source was
sending events for the whole window, it records the fields the query filters on, and it
covers every host in scope. The connector asks the platform for those facts; this module
turns them into pass, fail or unknown. Whatever cannot be established is "unknown", and
unknown never supports "clear".
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from statistics import median
from typing import Any

from .query_shape import events_near, narrow_value, read, Shape

NAMES = {"source": "Log source can be checked", "case": "Upper and lower case hide nothing", "query": "Volk understands the whole query", "receiving": "Source was receiving events", "fields": "Filtered fields hold data",
         "scope": "Hosts in scope appear in the source", "complete": "Search was complete"}
MAX_HOSTS = 200
QUIET_DAY = 0.05  # a day with less than this share of the usual volume is not counted as covered
TEST_SLACK = timedelta(minutes=10)  # how exactly a person has to know when a test ran
MAX_TEST_EVENTS = 3  # one command can leave a few events, for example cmd.exe and the program it starts
ALIVE = 900  # seconds; every host must have sent an event this close to the end. An all-clear covers only the time before.
LONG = 2  # empty hours in a row; so a pause of up to almost three hours can pass, and is then only shown
USUAL = 0.75  # a silent hour stands out when the host sent events at that hour on at least this share of the other days
LAST_EVENT = 3600  # seconds; a source whose latest event is older may have stopped
# Sources in which every event is a process start, and the field that should hold its command line.
COMMAND_LINE = {"ProcessRollup2": "CommandLine", "DeviceProcessEvents": "ProcessCommandLine"}
FEW = 5  # with fewer events per period, a gap would not stand out
_FILLER = re.compile(r"\b(?:the|only|hosts?|servers?|workstations?|endpoints?|devices?|machines?|laptops?|computers?)\b", re.IGNORECASE)
_NOT_HOST = re.compile(r"^(?:windows|win|server|office|m365|o365|ubuntu|rhel|centos|debian|macos|t\d{4}|ta\d{4}|v)[\d.]*$", re.IGNORECASE)


def scope_gaps(data: dict[str, Any]) -> list[str]:
    """Hosts in scope that no check looks at. The assessment says this always, also when no check ran."""
    out = [f"An older version of Volk cut the list of {what} to 30 names, so some may be missing from this case. Enter the full list again." for field, what in (("affected_assets", "affected assets"), ("affected_identities", "affected identities"))
           if len(data.get(field) or []) == 30 and field not in (data.get("uncut_lists") or [])]
    if (total := len(_named_scope(data)[0])) > MAX_HOSTS:
        left = total - MAX_HOSTS
        out.insert(0, f"{left} of the {total} hosts in scope {'is' if left == 1 else 'are'} not checked. Volk checks at most {MAX_HOSTS} per case, so split it or use a pattern such as FIN-WS-*.")
    return out


def scope_of(data: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The hosts and patterns (``FIN-WS-*``) in scope, and every part of the scope that Volk cannot look up."""
    hosts, unread = _named_scope(data)
    if len(hosts) > MAX_HOSTS:
        unread.append(f"{len(hosts) - MAX_HOSTS} more hosts than Volk checks at once")
    return hosts[:MAX_HOSTS], list(dict.fromkeys(unread))


def _named_scope(data: dict[str, Any]) -> tuple[list[str], list[str]]:
    hosts: list[str] = []
    unread: list[str] = []
    for value in data.get("affected_assets") or []:
        value = str(value).strip()
        if re.fullmatch(r"(?=.*[A-Za-z])[\w.\-]+\*?", value):
            hosts.append(value)
        elif value:
            unread.append(value)
    for part in re.split(r"[,;\n()/&]|\band\b", str(data.get("asset_scope") or ""), flags=re.IGNORECASE):
        part = part.strip().rstrip(".").strip()
        if not part:
            continue
        name = _FILLER.sub(" ", part).strip().rstrip(":").strip()
        plain = re.fullmatch(r"(?=.*[A-Za-z])\w[\w.\-]*\*?", name) and not _NOT_HOST.match(name) and ".." not in name
        if plain and (re.search(r"[\d\-.]", name) or name.endswith("*")) and len(name.rstrip("*")) > 1:
            hosts.append(name)
        else:
            unread.append(part)
    for field, what in (("affected_assets", "affected assets"), ("affected_identities", "affected identities")):
        if len(data.get(field) or []) == 30 and field not in (data.get("uncut_lists") or []):
            unread.append(f"possibly more {what} (an older version of Volk cut this list to 30 names; enter the full list again)")
    if users := [str(x) for x in data.get("affected_identities") or [] if str(x).strip()]:
        unread.append(f"users: {', '.join(users[:5])}")
    if str(data.get("scope_notes") or "").strip():
        unread.append("the scope notes (free text)")
    return list(dict.fromkeys(x.lower() for x in hosts)), unread


def hosts_outside_scope(data: dict[str, Any], hosts: list[str]) -> list[str]:
    """Names in the other case texts that look like hosts and that the scope leaves out."""
    text = " ".join(str(data.get(k) or "") for k in ("hypothesis", "description", "summary", "alert_source", "disproving_condition", "scope_notes"))
    named = {m.group(0) for m in re.finditer(r"\b(?!(?:CVE|KB|EV|HUNT|IR|RUN|FND|SHA|UTF|ISO|GPT|MS|TA)-)[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-[A-Z]*\d+\b", text)}
    rules = [re.compile(host_regex(h), re.IGNORECASE) for h in hosts]
    return sorted(n for n in named if not any(r.search(n) for r in rules))


def host_regex(pattern: str) -> str:
    """Matches a short name also when the source stores the full DNS name."""
    if pattern.endswith("*"):
        return "^" + re.escape(pattern[:-1])
    return "^" + re.escape(pattern) + r"($|\.)"


DAY = 86400


def slot_seconds(window: timedelta) -> int:
    """How finely to look for gaps: per day from a week on, otherwise in at least 12 parts where possible."""
    if window >= timedelta(days=7):
        return DAY
    return max((s for s in (300, 900, 1800, 3600, 7200, 21600) if window.total_seconds() / s >= 12), default=300)


def by_hour(window: timedelta) -> bool:
    """Whether to look at single hours of each host as well. Shorter searches already use periods of two hours or less."""
    return window >= timedelta(days=2)


def slot_unit(seconds: int) -> str:
    return "day" if seconds == DAY else f"{seconds // 3600}-hour period" if seconds >= 3600 else f"{seconds // 60}-minute period"


def slot_key(when: datetime, seconds: int) -> str:
    start = datetime.fromtimestamp(int(when.timestamp()) // seconds * seconds, timezone.utc)
    return start.strftime("%Y-%m-%d" if seconds == DAY else "%Y-%m-%d %H:%M")


def required_slots(window: timedelta, end: datetime, seconds: int) -> set[str]:
    """The UTC days or shorter periods of which the window covers at least a quarter. Events must exist in each of them."""
    first, last, out = (end - window).timestamp(), end.timestamp(), set()
    at = first // seconds * seconds
    while at < last:
        if min(at + seconds, last) - max(at, first) >= seconds / 4:
            out.add(slot_key(datetime.fromtimestamp(at, timezone.utc), seconds))
        at += seconds
    return out


def _check(name: str, status: str, detail: str) -> dict[str, str]:
    return {"name": name, "label": NAMES[name], "status": status, "detail": detail}


def _some(items: list[str]) -> str:
    return ", ".join(items[:8]) + (f" and {len(items) - 8} more" if len(items) > 8 else "")


def unknown(why: str, *names: str) -> list[dict[str, str]]:
    return [_check(n, "unknown", why) for n in names or ("query", "receiving", "fields", "scope")]


def _ago(seconds: float) -> str:
    return f"{seconds / 3600:.0f} hours" if seconds >= 7200 else f"{max(seconds, 0) / 60:.0f} minutes"


def _receiving(facts: list[dict[str, Any]]) -> dict[str, str]:
    failed, quiet, good = [], [], []
    for f in facts:
        unit = f.get("unit", "day")
        if not f["expected"]:
            return _check("receiving", "unknown", "The time range is too short to see whether the source had gaps.")
        covered = {d: n for d, n in f["daily"].items() if d in f["expected"] and n}
        if not any(f["daily"].values()):
            failed.append(f"{f['source']} sent no events at all in this window")
        elif len(covered) < len(f["expected"]):
            failed.append(f"{f['source']} sent events in only {len(covered)} of {len(f['expected'])} {unit}s")
        elif f.get("last_age") is None:
            quiet.append(f"{f['source']} did not say when its latest event was")
        elif f["last_age"] > LAST_EVENT:
            quiet.append(f"the latest event of {f['source']} is {_ago(f['last_age'])} older than the end of the search, so it may have stopped")
        elif median(covered.values()) < FEW:
            quiet.append(f"{f['source']} sent so few events (usually {median(covered.values()):g} per {unit}) that lost events would not stand out")
        elif len(covered) >= 3 and min(covered.values()) < QUIET_DAY * median(covered.values()):
            quiet.append(f"{f['source']} sent far fewer events than usual in at least one {unit} ({min(covered.values()):,}, usually about {int(median(covered.values())):,})")
        else:
            good.append(f"{f['source']}: {sum(f['daily'].values()):,} events, in every {unit}, the latest {_ago(f['last_age'])} before the end")
    return _check("receiving", "fail" if failed else "unknown" if quiet else "pass", "; ".join(failed or quiet or good) + ".")


def _hidden_starts(facts: list[dict[str, Any]], negated: list[str]) -> str:
    """How many process starts have no command line. This decides nothing: how common it is differs per platform."""
    out = []
    for f in facts:
        name, total = COMMAND_LINE.get(f["source"], ""), sum(f["daily"].values())
        if name not in negated and (without := total - f["fields"].get(name, total)) > 0:
            out.append(f"{without:,} of {total:,} process starts in {f['source']} (all hosts together) have no {name}. A condition on that field cannot match them.")
    return " ".join(out)


def _fields(facts: list[dict[str, Any]], negated: list[str] = []) -> dict[str, str]:  # noqa: B006 - never changed
    out = _field_status(facts)
    if note := _hidden_starts(facts, negated):
        out["note"], out["detail"] = note, f"{out['detail']} {note}"
    return out


def _field_status(facts: list[dict[str, Any]]) -> dict[str, str]:
    empty, partly = [], []
    for f in facts:
        for name, count in f["fields"].items():
            without = [h for h, x in f["seen"].items() if not x["fields"].get(name)]
            if not count or (f["seen"] and len(without) == len(f["seen"])):
                empty.append(f"{name} in {f['source']}")
            elif without:
                partly.append(f"{name} in {f['source']} for {_some(sorted(without))}")
    if empty:
        return _check("fields", "fail", f"No event holds a value for: {_some(empty)}. The name may be wrong, or the source does not record it.")
    if unsearchable := sorted({n for f in facts for n in f.get("ignored") or []}):
        return _check("fields", "unknown", f"Some values are too long for the index and cannot be found by a search: {_some(unsearchable)}.")
    if partly:
        return _check("fields", "unknown", f"Some hosts never send a value for: {_some(partly)}.")
    names = list(dict.fromkeys(n for f in facts for n in f["fields"]))
    return _check("fields", "pass", f"Hold data: {', '.join(names)}." if names else "The query filters on no field that has to hold data.")


def _pauses(f: dict[str, Any], host: str) -> tuple[list[str], list[str]]:
    """Hours in which this host sent nothing although it usually does at that time of day: long ones, and the rest.

    A pause is long when at least ``LONG`` hours are empty and the host was active right before and after. Single empty hours
    and silence next to the time when the host is usually off are normal for office computers, so they are only shown.
    """
    first, last = f["hours"]
    active = set(f["seen"][host].get("hours") or [])
    runs: list[list[int]] = []
    for h in range(first, last):
        others = [x for x in range(first + (h - first) % 24, last, 24) if x != h]
        if h not in active and others and sum(x in active for x in others) >= USUAL * len(others):
            if runs and runs[-1][1] == h:
                runs[-1][1] = h + 1
            else:
                runs.append([h, h + 1])
    at = lambda h: datetime.fromtimestamp(h * 3600, timezone.utc)  # noqa: E731
    out: tuple[list[str], list[str]] = ([], [])
    for a, b in runs:
        inside = (a == first or a - 1 in active) and (b == last or b in active)
        out[0 if b - a >= LONG and inside else 1].append(f"{host} in {f['source']} from {at(a):%d %b %H:%M} to {at(b):%d %b %H:%M} UTC")
    return out


def _scope(facts: list[dict[str, Any]], hosts: list[str], unread: list[str], control: bool) -> dict[str, str]:
    if not hosts:
        return _check("scope", "unknown", "The case names no hosts that can be looked up. Add host names or a pattern such as FIN-WS-* to the scope." + (f" Not understood: {_some(unread)}." if unread else ""))
    if blind := [f["source"] for f in facts if not f["records_hosts"]]:
        return _check("scope", "unknown", f"These sources do not record host names: {', '.join(blind)}.")
    if any(not f["expected"] for f in facts):
        return _check("scope", "unknown", "The time range is too short to see whether the hosts sent events all the time.")
    unit = facts[0].get("unit", "day")
    missing, partly, seen = [], [], []
    for f in facts:
        for h in hosts:
            rule = re.compile(host_regex(h), re.IGNORECASE)
            mine = [name for name in f["seen"] if rule.search(name)]
            if h.endswith("*"):
                known = [name for name in f["known"] if rule.search(name)]
                gone = sorted({x.lower() for x in known} - {x.lower() for x in mine})
                missing += [f"{x} in {f['source']}" for x in gone] or ([] if mine else [f"{h} in {f['source']}"])
            elif not mine:
                missing.append(f"{h} in {f['source']}")
            short = [f"{x} ({f['seen'][x]['days']} of {len(f['expected'])} {f.get('unit', 'day')}s)" for x in mine if f["seen"][x]["days"] < len(f["expected"])]
            partly += short
            seen += [x for x in mine if x not in seen]
    if missing:
        return _check("scope", "fail", f"No events{' that this query could match' if control else ''} from: {_some(missing)}." + (" The query itself limits which hosts it looks at." if control else ""))
    if partly:
        return _check("scope", "unknown", f"Some hosts did not send events in every {unit}: {_some(list(dict.fromkeys(partly)))}. They may have been switched off, or their sensor stopped.")
    # Without a later event, a stopped sensor looks the same as a quiet host.
    silent = [f"{x} in {f['source']} ({'time unknown' if (age := f['seen'][x].get('last_age')) is None else 'last event ' + _ago(age) + ' before the end'})"
              for f in facts for x in sorted(f["seen"]) if f["seen"][x].get("last_age") is None or f["seen"][x]["last_age"] > ALIVE]
    if silent:
        return _check("scope", "unknown", f"Some hosts sent nothing in the last {ALIVE // 60} minutes of the search: {_some(silent)}. A stopped sensor would look the same, and what happened since then is not visible.")
    hourly = [f for f in facts if f.get("hours")]
    if untold := sorted({x for f in hourly for x in f["seen"] if not f["seen"][x].get("hours")}):
        return _check("scope", "unknown", f"The platform did not say in which hours these hosts sent events: {_some(untold)}.")
    found = [_pauses(f, x) for f in hourly for x in sorted(f["seen"])]
    if pauses := [p for long, _ in found for p in long]:
        return _check("scope", "unknown", f"Some hosts sent nothing for hours in which they usually do: {_some(pauses)}. They may have been switched off, or their sensor stopped.")
    if unread:
        return _check("scope", "unknown", f"Volk cannot look up this part of the scope: {_some(unread)}. List host names or patterns such as FIN-WS-*.")
    out = _check("scope", "pass", f"Events in every {unit} and in the last {ALIVE // 60} minutes from: {_some(sorted(seen))}.")
    if short := [p for _, rest in found for p in rest]:
        out["note"] = f"Short or usual-looking silence, not counted as a gap: {_some(short)}."
        out["detail"] += f" {out['note']}"
    if all(f.get("end") for f in facts):
        out["until"] = datetime.fromtimestamp(min(f["end"] for f in facts) - ALIVE, timezone.utc).isoformat()
    return out


def _host_counts(facts: list[dict[str, Any]], hosts: list[str]) -> dict[str, int] | None:
    """How many computers in scope sent events until the end, in every source of the query. None when their number is not known.

    "Known" is not an inventory: behind a pattern, a computer that never sent anything is missing here.
    """
    if not hosts or any(not f["records_hosts"] or not f["expected"] for f in facts):
        return None
    expected: set[str] = set()
    for h in hosts:
        rule = re.compile(host_regex(h), re.IGNORECASE)
        mine = {x.lower() for f in facts for x in [*f["seen"], *(f["known"] if h.endswith("*") else [])] if rule.search(x)}
        if h.endswith("*") and not mine:
            return None
        expected |= mine or {h.lower()}
    alive = [{x.lower() for x, v in f["seen"].items() if v.get("last_age") is not None and v["last_age"] <= ALIVE} for f in facts]
    return {"reporting": len(expected.intersection(*alive)), "known": len(expected)}


def evaluate(facts: list[dict[str, Any]], shape: Shape, hosts: list[str], unread: list[str]) -> list[dict[str, str]]:
    """Judge what the platform reported about each source.

    A fact is ``{"source", "daily": {day: events}, "expected": [days], "unit": "day", "last_age": seconds, "fields": {name: events},
    "records_hosts": bool, "end": the end of the search as a Unix time,
    "seen": {host: {"days": number, "last_age": seconds, "hours": [hours], "fields": {name: events}}}, "known": [hosts]}``.
    ``hours`` of a fact are the first hour of the search and the one after the last, counted from 1970; None for short searches.
    ``seen`` comes from the control query: the same query without the hunted conditions, so only
    its conditions on hosts are left. ``known`` lists matching hosts that the platform saw in any source.
    """
    if not facts:
        return unknown(shape.why or "Volk could not tell which log source this query reads.")
    if shape.why:
        return [*unknown(shape.why, "query"), _receiving(facts), *unknown("Not checked, because Volk does not understand the whole query.", "fields", "scope")]
    case = []
    if getattr(shape, "any_case", ""):
        missed = [f.get("missed_case") for f in facts]
        if None in missed:
            case = [_check("case", "unknown", "Volk could not tell whether events in other upper and lower case were missed.")]
        elif sum(missed):
            case = [_check("case", "fail", f"{sum(missed):,} more event{'s' if sum(missed) > 1 else ''} match{'' if sum(missed) > 1 else 'es'} when upper and lower case are ignored. This query did not show them.")]
    scope = _scope(facts, hosts, unread, bool(shape.control))
    if counts := _host_counts(facts, hosts):
        scope["hosts"] = counts
    return [*case, _check("query", "pass", "One known source and conditions that Volk can read. Volk does not judge whether the values exist or fit the question."),
            _receiving(facts), _fields(facts, getattr(shape, "negated", [])), scope]


def check_query_source(conn: Any, query: str, *, time_range: str, hosts: list[str], unread: list[str] | None = None,
                       names: list[str] | None = None, domains: list[str] | None = None) -> dict[str, Any]:
    """Ask the platform about the source of one query. A failure to find out is "unknown"."""
    if not getattr(conn, "shape_language", ""):
        return {"checks": unknown(getattr(conn, "no_checks", "This connector cannot check its log sources."), "source"), "probes": []}
    probes: list[str] = []
    try:
        shape = read(query, conn.shape_language)
        in_scope = {h.lower().split(".")[0] for h in hosts}
        shape.why = shape.why or narrow_value(query, [n for n in names or [] if str(n).lower().split(".")[0] not in in_scope], shape.fields, domains)
        facts = conn.source_facts(shape, time_range=time_range, hosts=[] if shape.why else hosts, probes=probes) if shape.sources else []
        return {"checks": evaluate(facts, shape, hosts, unread or []), "probes": probes}
    except Exception as exc:  # noqa: BLE001 - whatever goes wrong, nothing was confirmed
        return {"checks": unknown(f"The check itself failed: {str(exc)[:200]}"), "probes": probes}


_HOST_FIELD = re.compile(r"(?:device_?name|computer_?name|host_?name|computer|host|host\.name|host\.hostname|agent\.hostname|winlog\.computer_name)$", re.IGNORECASE)


def hosts_in(row: Any) -> list[str]:
    if not isinstance(row, dict):
        return []
    flat = {**row, **{f"{k}.{x}": y for k, v in row.items() if isinstance(v, dict) for x, y in v.items()}}
    named = [x for k, v in flat.items() if _HOST_FIELD.match(str(k)) and not isinstance(v, dict) for x in (v if isinstance(v, list) else str(v or "").split("\n"))]
    return list(dict.fromkeys(str(x).strip().lower() for x in named if str(x or "").strip()))


_USER_FIELD = re.compile(r"(?:.*account_?(?:name|upn)|.*user_?name|user_?principal_?name|user|upn|account|user_?id|(?:.*\.)?user\.(?:(?:target|effective|changes)\.)?(?:name|email)"
                         r"|(?:.*\.)?related\.user|(?:.*\.)?useridentity\.arn|(?:.*\.)?actor\.alternate_?id)$", re.IGNORECASE)
_NUMBER_FIELD = re.compile(r"(?:account|user_?id)$", re.IGNORECASE)  # can hold the number of a cloud account or a Linux user, which names nobody
_NO_PERSON = {"", "-", "system", "local service", "network service", "localsystem", "netzwerkdienst", "lokaler dienst", "root", "n/a", "unknown"}
# "NT AUTHORITY" as Windows writes it in other languages. A company domain such as CONTOSO-NT is none of them.
_SERVICE_DOMAINS = {"nt authority", "nt-autorität", "autorite nt", "autorité nt", "autoridade nt", "zarządzanie nt", "nt instans", "nt-myndighet", "nt service"}


def user_key(name: Any) -> str:
    """CORP\\bob, corp/bob, bob (CORP), bob@corp.com and bob are read as the same person. "" for accounts that belong to nobody, such as SYSTEM."""
    whole = re.sub(r"\s*\([^()]*\)$", "", str(name or "").strip().casefold())
    if whole.startswith("arn:"):
        whole = whole.rsplit(":", 1)[-1]
    parts = re.split(r"[\\/]", whole)
    short = parts[-1].split("@")[0].strip()
    return "" if short in _NO_PERSON or short.endswith("$") or (len(parts) > 1 and parts[0].strip() in _SERVICE_DOMAINS) else short


def _is_account_name(key: str) -> bool:
    """A SID, an object ID and a display name such as "Bob Smith" can stand for anybody."""
    return not re.search(r"\s", key) and not re.fullmatch(r"s-1-[\d-]+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", key)


def full_user(name: Any, beside: Any = "") -> tuple[str, str]:
    """The person as in ``user_key``, and the domain if one is named: in the name itself or in the field beside it."""
    whole = str(name or "").strip().casefold()
    parts = re.split(r"[\\/]", whole)
    if whole.startswith("arn:"):
        domain = ""
    elif in_brackets := re.search(r"\(([^()]*)\)$", whole):
        domain = in_brackets.group(1)
    else:
        domain = parts[0] if len(parts) > 1 else whole.partition("@")[2] or (str(beside or "").casefold() if isinstance(beside, str) else "")
    domain = domain.strip().rstrip(".")
    return user_key(name), "" if domain in ("-", "workgroup", "n/a", "unknown") else domain


def show_user(user: tuple[str, str]) -> str:
    name, domain = user
    return name if not domain else f"{name}@{domain}" if "." in domain else f"{domain}\\{name}"


def _compare_domains(a: str, b: str) -> str:
    if not a or not b or a == b:
        return "same"
    if ("." in a) != ("." in b):
        return "unknown"  # CORP can be the short name of corp.com, or of something else
    related = "." in a and (a.endswith("." + b) or b.endswith("." + a) or a.split(".")[0] == b.split(".")[0])
    return "unknown" if related else "other"


def compare_users(finding: set[tuple[str, str]], row: set[tuple[str, str]]) -> str:
    """"same" also when one side names nobody, "other", or "unknown" when the two kinds of name cannot be compared.

    alice of one company is not alice of another, so the domain counts as soon as both sides name one.
    """
    names = {u for u, _ in finding}, {u for u, _ in row}
    if not all(names):
        return "same"
    verdicts = set()
    for name in names[0] & names[1]:
        ours, theirs = ({d for u, d in side if u == name and d} for side in (finding, row))
        found = {_compare_domains(a, b) for a in ours for b in theirs} or {"same"}
        verdicts.add("same" if "same" in found else "other" if "other" in found else "unknown")
    if verdicts:
        return "same" if "same" in verdicts else "unknown" if "unknown" in verdicts else "other"
    return "other" if any(map(_is_account_name, names[0])) and any(map(_is_account_name, names[1])) else "unknown"


def users_in(row: Any) -> set[str]:
    return {name for name, _ in full_users_in(row)}


def _beside(fields: dict[str, Any], key: str) -> Any:
    """Windows and Elastic keep the domain in its own field: AccountName and AccountDomain, user.name and user.domain."""
    base = re.sub(r"(?:user_?)?name$", "", key.lower())
    if base == key.lower():
        return ""
    for k, v in fields.items():
        if str(k).lower() in (f"{base}domain", f"{base}domainname", f"{base}domain_name"):
            return v
    return ""


def full_users_in(row: Any) -> set[tuple[str, str]]:
    """Every user a row names, at any depth: Elastic returns Windows events as winlog -> event_data -> TargetUserName."""
    found: set[tuple[str, str]] = set()
    todo: list[tuple[str, Any, Any]] = [("", row, "")] if isinstance(row, dict) else []
    while todo:  # no recursion, so a very deep row is no error
        path, value, beside = todo.pop()
        if isinstance(value, dict):
            # The last three names are enough for every field the pattern knows, and keep the path short.
            for k, v in value.items():
                where = f"{'.'.join(path.split('.')[-2:])}.{k}" if path else str(k)
                todo.append((where, v, _beside(value, str(k)) if not isinstance(v, dict) and _USER_FIELD.match(where) else ""))
        elif isinstance(value, list):
            todo += [(path, v, beside) for v in value]
        elif value and _USER_FIELD.match(path):
            found |= {u for x in str(value).split("\n") if (u := full_user(x, beside))[0] and not (_NUMBER_FIELD.match(path) and u[0].isdigit())}
    return found


def _times_in(row: dict[str, Any]) -> list[datetime]:
    out = []
    for key, value in row.items():
        if "time" not in str(key).lower():
            continue
        try:
            if re.fullmatch(r"\d{13}", str(value)):
                out.append(datetime.fromtimestamp(int(value) / 1000, timezone.utc))
            else:
                when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                out.append(when if when.tzinfo else when.replace(tzinfo=timezone.utc))
        except (ValueError, OverflowError):
            continue
    return out


def _flat(row: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for key, value in row.items():
        name = f"{prefix}{key}".lower()
        out += _flat(value, f"{name}.") if isinstance(value, dict) else [(name, str(x)) for x in (value if isinstance(value, list) else [value])]
    return out


def find_test(conn: Any, query: str, test: dict[str, Any], *, window: timedelta,
              searched_from: datetime | None = None, searched_to: datetime | None = None) -> dict[str, Any]:
    """Does this query, unchanged, find a harmless test that a person ran? Only the searched time is longer."""
    name = f"the test on {test.get('host')} at {str(test.get('at'))[:16].replace('T', ' ')} UTC"
    try:
        text = str(test.get("text") or "").lower().replace("\\\\", "\\")
        if not text:
            return {"found": False, "detail": f"Nobody recorded which text the event of {name} contains. Record the test again.", "queries_run": 0}
        at = datetime.fromisoformat(str(test["at"]).replace("Z", "+00:00"))
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        # Use the window the query actually searched when it is known, not a fresh window from "now".
        if searched_from is not None and searched_to is not None:
            inside = (searched_from - TEST_SLACK) <= at <= (searched_to + TEST_SLACK)
        else:
            inside = (now - at) <= window
        if inside:
            return {"found": False, "detail": f"{name[0].upper() + name[1:]} is inside the searched time, so it cannot be told apart from the hunt itself.", "queries_run": 0}
        age = now - at
        # The newest rows come first, so a query with many hits may not reach the test. That counts as not found.
        queries_run = 1
        res = conn.run_query(query, time_range=f"{int(age.total_seconds() // 3600) + 2}h", limit=1000)
        host = str(test["host"]).lower().split(".")[0]
        # The text must be in a field that this query hunts in. In any other field it says nothing about the query.
        shape = read(query, conn.shape_language)
        hunted = {f.lower() for f in shape.fields}

        def holding(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [row for row in rows if any(h.split(".")[0] == host for h in hosts_in(row)) and any(abs(t - at) <= TEST_SLACK for t in _times_in(row))
                and any(k in hunted and text in v.lower().replace("\\\\", "\\") for k, v in _flat(row))]
        hits = holding(res.rows)
        near: list[dict[str, Any]] = []
        if hits:
            # Count independently of the query: "powershell" may fit one row of the query and fifty others on that host.
            start, end = ((at + d).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") for d in (-TEST_SLACK, TEST_SLACK + timedelta(seconds=1)))
            around = conn.run_query(events_near(shape, host, text, start, end), time_range=f"{int(age.total_seconds() // 3600) + 2}h", limit=2000, metadata={"source_check": True})
            near = holding(around.rows)
            if around.truncated or not around.complete or len(near) < len(hits):
                return {"found": False, "detail": f"Volk could not count how many events of {name} contain the recorded text.", "queries_run": queries_run + 1}
        if len(near) > MAX_TEST_EVENTS:
            return {"found": False, "detail": f"{len(near)} events of {name} contain the recorded text, so it does not point to one event. Record a longer part of the event.", "queries_run": queries_run + 1}
        if hits:
            shown = list(dict.fromkeys(v[:300] for row in hits for k, v in _flat(row) if k in hunted and text in v.lower().replace("\\\\", "\\")))
            return {"found": True, "detail": f"The query found {name}. Check that this is the tested behaviour: {' | '.join(shown)}", "queries_run": queries_run + 1}
        return {"found": False, "detail": f"The query did not return the event of {name}{', but it did not return all rows either' if res.truncated or not res.complete else ''}.", "queries_run": queries_run}
    except Exception as exc:  # noqa: BLE001 - whatever goes wrong, nothing was shown
        return {"found": False, "detail": f"Looking for {name} failed: {str(exc)[:200]}", "queries_run": queries_run if 'queries_run' in locals() else 1}


def proven(entry: dict[str, Any] | None) -> bool:
    checks = {c.get("name"): c.get("status") for c in (entry or {}).get("checks") or []}
    # "case" is only listed when something is wrong.
    return checks.get("case", "pass") == "pass" and all(checks.get(n) == "pass" for n in NAMES if n not in ("complete", "case", "source"))
