"""An empty result supports "clear" only if the query and its log source could have shown the answer."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from app import assurance, source_checks as sc
from app.connectors import CrowdStrikeNGSIEMConnector, DefenderConnector, ElasticConnector, QueryResult
from app.query_shape import read
from app.workflow import Workflow
from tests.test_safety_answers import ScriptedLLM, all_clear, setup_case

CS, MS, ES = "https://cs.test", "https://ms.test", "https://es.test"
D, P, W = "DeviceProcessEvents", "#event_simpleName=ProcessRollup2", "event.dataset:win.sysmon"


def status(entry):
    return " ".join(c["status"] for c in entry["checks"])


def detail(entry):
    return " ".join(c["detail"] for c in entry["checks"])


# ------------------------------------------------ reading queries
@pytest.mark.parametrize("language,query,sources,fields,control", [
    ("kql", f'{D} | where Timestamp > ago(7d) | where FileName =~ "a.exe" and ProcessCommandLine has_any ("x", "y") | summarize c=count() by FileName | sort by c', [D], ["FileName", "ProcessCommandLine"], []),
    ("kql", f"{D} | filter FileName == 'a' and (FolderPath has 'x' or SHA1 != 2) // where MD5 == 1\n| project FileName;", [D], ["FileName", "FolderPath", "SHA1"], []),
    ("kql", f"{D} | where DeviceName startswith 'dc' | where FileName has 'a' and FileName !has 'b'", [D], ["FileName"], ["DeviceName startswith 'dc'"]),
    ("kql", f"{D} | where FolderPath == @'C:\\' and SHA256 == 'x'", [D], ["FolderPath", "SHA256"], []),
    ("cql", f'{P} | HttpUrl="http://a.b" DomainName=x', ["ProcessRollup2"], ["HttpUrl", "DomainName"], []), ("cql", f'{P} | DomainName like "x" | groupBy([CommandLine], function=count())', ["ProcessRollup2"], ["DomainName", "CommandLine"], []),
    ("cql", '(#event_simpleName=A or #event_simpleName=B) ComputerName=DC* | in(field="FileName", values=["a", "b"])', ["A", "B"], ["FileName"], ["ComputerName=DC*"]), ("cql", "#event_simpleName=/^(Aa|Bb)$/ FileName=/xx|yy/i", ["Aa", "Bb"], ["FileName"], []),
    ("lucene", f'{W} AND process.name:(x OR y) AND NOT url.path:"a b"', ["win.sysmon"], ["process.name", "url.path"], []), ("lucene", f"{W} AND host.name:dc* AND event.category:process AND url.full:b", ["win.sysmon"], ["url.full"], ["host.name:dc*", "event.category:process"]),
])
def test_simple_queries_are_read(language, query, sources, fields, control):
    got = read(query, language)
    assert (got.why, got.sources, got.fields, got.control) == ("", sources, fields, control)


NOT_READ = [("kql", q) for q in (
    f"{D} | where false", f"{D} | where 1 == 2", f"{D} | where FileName == 'a' and FileName == 'b'", f"{D} | where FileName == 'a' | where FileName != 'a'", f"{D} | where FileName == 'a' or FileName == 'b' | where FileName == 'c'", f"{D} | where (FileName == 'a' or FolderPath == 'b') and (FileName == 'c' or FolderPath == 'd')",
    f"{D} | where AccountName == 'nobody'", f"{D} | where hourofday(Timestamp) == 3", f"{D} | where Timestamp < ago(3d)", f"{D} | where DeviceName == 'a' or FileName == 'b'", f"{D} | where not(FileName == 'a' and FolderPath == 'b')", f"{D} | where FileName == ''",
    f"let ids = toscalar(DeadTable | summarize make_set(Id)); {D} | where FileName in (ids)", f"let ids = materialize(DeadTable | project Id); {D} | where FileName in (ids)", f"{D} | where FileName in (DeadTable)", f"{D} | where FileName in ((DeadTable | project Id))",
    f"union {D}, (DeviceFileEvents | where FileName == 'x'), DeadTable", f"{D} | union DeadTable", f"{D} | join kind=inner (DeadTable) on Id", f"{D} | where column_ifexists('Nope','') == 'x'", f"{D} | where parse_json(AdditionalFields).Nope == 'x'", f"{D} | where AdditionalFields.Nope == 'x'", f"{D} | where AdditionalFields['b'] == 'x'",
    f"{D} | summarize c=countif(Nope == 'x') by H | where c > 0", f"{D} | search Nope:'x'", f"{D} | extend x = 1 | where x == 2", f"{D} | parse kind=strict F with a", f"{D} | evaluate bag_unpack(A)", "search 'x'", f"{D} | sample 0", "print 1",
    f"{D} | summarize c = countif(FileName == 'x')", f"{D} | summarize s = make_set_if(FileName, FolderPath == 'x')", f"{D} | extend x = 1", f"{D} | where tolower(FileName) == 'CMD.EXE'", f"{D} | where toupper(FileName) has_cs 'cmd'",
    f"{D} | where FileName matches regex '(a^)'", f"{D} | where not(FileName matches regex '.*')", f"{D} | where FileName matches regex 'power.hell' and FileName !contains 'powershell'", f"{D} | where IPAddress == '10.9.9.9'", f"{D} | where Actor == 'x'", f"{D} | where Unlisted == 'x'",
    f"{D} | summarize count() | summarize count()")]
NOT_READ += [("cql", q) for q in (
    f"{P} | #event_simpleName=DnsRequest", "#event_simpleName=Process* | FileName=x", "#event_simpleName=A or FileName=b", "not #event_simpleName=A", "#event_simpleName=/Proc/", '#event_simpleName=A | join({#event_simpleName=B}, field=x)', 'FileName="#event_simpleName"',
    'in(field="#event_simpleName", values=["A","B*"])', f"{P} FileName=x or FilePath=y", "mimikatz", f"{P} | mimikatz", f"{P} | x := 1 | x=2", f"{P} | count() | _count > 1", f"{P} | groupBy(FileName) FileName=x", f"{P} | case {{ FileName=x | G:=1 }}", f"{P} | test(a==b)", f"{P} | UserName=x", f"{P} | FileName!=*", f"{P} | FileName=a | FileName=b", f"{P} | $saved()", f"{P} | FileName=/a^/", f"{P} | FileName!=/.*/", f"{P} | event_simpleName=DnsRequest", f"{P} | SourceIp=1", f"{P} | groupBy([FileName], function=[{{FilePath=x}}])", f"{P} | count() | count()")]
NOT_READ += [("lucene", q) for q in (
    f"{W} OR process.name:b", "NOT event.module:zeek", "event.dataset:win*", "process.name:x", f"{W} AND process.name:b OR url.full:d", f"{W} AND process.name:b url.full:d", f"{W} AND -process.name:b", f"{W} AND process.name:b AND process.name:c", f"{W} AND user.name:x", f"{W} AND mimikatz", f"{W} AND a*:b", f"{W} AND @timestamp:[now-1h TO now]", f"{W} and process.name:b", f"{W} AND NOT process.name:/.*/", f"{W} AND process.pid:[9 TO 1]", f"{W} AND process.pid:{{9 TO 9}}", f"{W} AND source.ip:1", f"{W} AND client.ip:1", f"{W} AND okta.actor.alternate_id:x", "")]


@pytest.mark.parametrize("language,query", NOT_READ)
def test_everything_else_is_refused(language, query):
    assert read(query, language).why


@pytest.mark.parametrize("where", ["FileName == 'a' and FileName == 'b'", "FileName == 'a' | where FileName != 'a'", "FileName == 'a' or FileName == 'b' | where FileName == 'c'",
                                   "(FileName == 'a' or FolderPath == 'b') and (FileName == 'c' or FolderPath == 'd')", "FileName startswith 'a' and FileName startswith 'b'", "FileSize > 5 and FileSize < 3", "FileName has 'abc' and FileName !has 'b'"])
def test_conditions_that_exclude_each_other(where):
    assert "never be true together" in read(f"{D} | where {where}", "kql").why


def test_common_patterns_and_output_steps_are_accepted():
    for language, query in (("cql", P + r" | ImageFileName=/\\(cmd|powershell)\.exe$/i"), ("cql", P + r" | CommandLine=/(-enc|encodedcommand)/i"), ("kql", D + r" | where FileName matches regex @'(?i)^power.*\.exe$'"),
                            ("kql", f"{D} | where FileSize == 4 | summarize n=count(), arg_max(Timestamp, *) by FolderPath, bin(Timestamp, 1h) | sort by n desc | take 5"), ("lucene", f"{W} AND process.args_count:[1 TO 9]"),
                            ("cql", f"{P} | groupBy([ComputerName], function=[count(as=N), collect([CommandLine])], limit=max) | sort(N, order=desc, limit=10)")):
        assert read(query, language).why == ""


def test_what_an_event_must_hold():
    """Two columns can both hold data, but never in the same event."""
    needs = read(f"{D} | where FileName has 'a' and (SHA1 == 'b' or MD5 == 'c') and FolderPath !has 'd'", "kql").needs
    assert list(needs) == ["FileName", "SHA1", "MD5", "FolderPath", "the filtered fields together in one event"]
    filled = {c: f'tostring(column_ifexists("{c}", "")) !in ("", "-", "N/A")' for c in needs}
    assert list(needs.values())[-1] == f"({filled['FileName']} and ({filled['SHA1']} or {filled['MD5']}))"
    assert list(read(f"{W} AND process.name:x AND url.full:y", "lucene").needs.values())[-1] == '((_exists_:process.name AND NOT process.name:("" OR "-" OR "N/A")) AND (_exists_:url.full AND NOT url.full:("" OR "-" OR "N/A")))'
    assert read(f"{P} | count(field=DomainName)", "cql").needs == {"DomainName": '(DomainName=* and DomainName!="" and DomainName!="-" and DomainName!="N/A")'}


def test_users_notes_and_other_hosts_in_the_case():
    hosts, unread = sc.scope_of({"asset_scope": "DC-01", "affected_identities": ["ceo@corp"], "scope_notes": "Also DC-02"})
    assert hosts == ["dc-01"] and unread == ["users: ceo@corp", "the scope notes (free text)"]
    assert sc.scope_of({"asset_scope": "DC-01..DC-09"}) == ([], ["DC-01..DC-09"])
    assert sc.hosts_outside_scope({"hypothesis": "DC-02 was accessed from HR-7 via CVE-2024-1 (T1059, SHA-256)", "description": "See dc-01 and DC-01"}, ["dc-01"]) == ["DC-02", "HR-7"]


@pytest.mark.parametrize("text,hosts,unread", [
    ("DC-01 and mailserver", ["dc-01"], ["mailserver"]), ("DC-01 and all finance laptops", ["dc-01"], ["all finance laptops"]), ("DC-01, 10.0.0.5", ["dc-01"], ["10.0.0.5"]), ("exclude DC-01, all other hosts", [], ["exclude DC-01", "all other hosts"]),
    ("servers DC-01 and dc02.corp.local.", ["dc-01", "dc02.corp.local"], []), ("Finance (FIN-WS-*)", ["fin-ws-*"], ["Finance"]), ("FIN-WS-01 to FIN-WS-20", [], ["FIN-WS-01 to FIN-WS-20"]), ("all Windows10 PCs", [], ["all Windows10 PCs"]),
])
def test_no_part_of_the_scope_is_dropped(text, hosts, unread):
    assert sc.scope_of({"asset_scope": text}) == (hosts, unread)


def test_many_hosts_and_odd_assets_are_not_dropped():
    assert len(sc.scope_of({"affected_assets": [f"H{i}" for i in range(40)]})[0]) == 40
    hosts, unread = sc.scope_of({"affected_assets": [*(f"H{i}" for i in range(250)), "HQ Mail Server"]})
    assert len(hosts) == 200 and unread == ["HQ Mail Server", "50 more hosts than Volk checks at once"]


# ------------------------------------------------ a small platform, asked in three languages
class Platform:
    """Hosts with the days on which they sent events. ``look`` drops hosts whose name the query excludes."""

    def __init__(self, hosts=None, *, filled=True, daily=None, others=(), stopped=0, missed=0, silent=None, awake=None):
        self.missed = missed  # events per day that only match in another letter case
        self.stopped = stopped  # hours since the latest event
        self.awake = awake or (lambda hours_ago, clock: True)  # did the hosts send something in that hour?
        self.silent = silent or {}  # host: minutes since its latest event; None: the platform does not say
        self.hosts = {"DC-01": 9} if hosts is None else hosts
        self.filled, self.daily, self.others, self.sent = filled, daily, others, []

    def hours(self):
        now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        return [t for i in range(24 * 9) if self.awake(i, (t := now - timedelta(hours=i)).hour)]

    def last(self, host=None):
        quiet = self.silent.get(host, 0)
        return None if quiet is None else datetime.now(timezone.utc) - timedelta(hours=self.stopped, minutes=quiet)

    def seen(self, query):
        limit = re.search(r"(?i)printer-9|(?:!=\s*|not[ (]+host\.name:)['\"]?dc-01", query)
        return {} if limit else self.hosts

    def value(self, host=None):
        return 5 if self.filled is True or (self.filled and host in self.filled) else 0


EMPTY = {f"f{i}": {"doc_count": 0} for i in range(1, 9)}
DATES = [(datetime.now(timezone.utc) - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(9)]


def defender(p):
    respx.post(f"{MS}/t/oauth2/v2.0/token").mock(return_value=httpx.Response(200, json={"access_token": "t"}))

    def answer(request):
        q = json.loads(request.content)["Query"]
        p.sent.append(q)
        if q.startswith("DeviceInfo"):
            rows = [{"VolkHost": h.lower(), "Events": 1} for h in [*p.hosts, *p.others]]
        elif q.endswith("by VolkDay"):
            rows = [{"VolkDay": i, "Events": n, "HostRows": n, "VolkLast": p.last().isoformat(), "VolkStrict": 0, "VolkLoose": p.missed, "f0": p.value() or len(p.filled or ())} for i, n in enumerate(p.daily or [100] * 7)]
        else:
            rows = [{"VolkHost": h.lower(), "VolkDays": list(range(min(d, 7))), "VolkHours": json.dumps([int(t.timestamp()) // 3600 for t in p.hours()]), "VolkLast": (t := p.last(h)) and t.isoformat(), "f0": p.value(h)} for h, d in p.seen(q).items()]
        return httpx.Response(200, json={"results": rows})
    respx.post(f"{MS}/v1.0/security/runHuntingQuery").mock(side_effect=answer)
    return DefenderConnector({"kind": "defender", "config": {"authority_host": MS, "graph_base_url": f"{MS}/v1.0"}, "secret": {"tenant_id": "t", "client_id": "c", "client_secret": "s"}})


def crowdstrike(p):
    respx.post(f"{CS}/oauth2/token").mock(return_value=httpx.Response(200, json={"access_token": "t"}))

    def start(request):
        p.sent.append(json.loads(request.content)["queryString"])
        return httpx.Response(200, json={"id": str(len(p.sent) - 1)})

    def poll(request):
        q, tag = p.sent[int(request.url.path.rsplit("/", 1)[1])], {"#event_simpleName": "ProcessRollup2"}
        if "VolkDay]," in q and "ComputerName]," not in q:
            events = [{**tag, "VolkDay": DATES[i], "Events": str(n), "HostRows": str(n), "VolkLast": str(int(p.last().timestamp() * 1000)), "VolkStrict": "0", "VolkLoose": str(p.missed), "f0": str(p.value() or len(p.filled or ()))} for i, n in enumerate(p.daily or [100] * 8)]
        elif "#event_simpleName" in q:
            events = [{**tag, "ComputerName": h, "VolkDay": "\n".join(DATES[:d]), "VolkHour": "\n".join(t.strftime("%Y-%m-%d %H:00") for t in p.hours()), "VolkLast": (t := p.last(h)) and str(int(t.timestamp() * 1000)), "f0": str(p.value(h))} for h, d in p.seen(q).items()]
        else:
            events = [{"ComputerName": h} for h in [*p.hosts, *p.others]]
        return httpx.Response(200, json={"done": True, "events": events, "metaData": {"isAggregate": True, "processedEvents": 5}})
    respx.post(f"{CS}/humio/api/v1/repositories/search-all/queryjobs").mock(side_effect=start)
    respx.get(url__regex=rf"{CS}/humio/api/v1/repositories/search-all/queryjobs/\d+").mock(side_effect=poll)
    return CrowdStrikeNGSIEMConnector({"kind": "crowdstrike_ngsiem", "config": {"base_url": CS}, "secret": {"client_id": "a", "client_secret": "b"}})


def elastic(p, *, failed_shards=0, more_hosts=0):
    def days(n, count):
        midnight = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        return {"days": {"buckets": [{"key": int((midnight - timedelta(days=i)).timestamp() * 1000), "doc_count": count[i] if isinstance(count, list) else count} for i in range(n)]}, "named": {"doc_count": 40}, "last": {"value": p.last().timestamp() * 1000}}

    def answer(request):
        body = json.loads(request.content)
        q = body["query"]["bool"]["must"][0]["query_string"]["query"]
        p.sent.append(q)
        if "hosts" in body["aggs"]:
            names = {h: 9 for h in [*p.hosts, *p.others]} if q == "*" else p.seen(q)
            found = {"hosts": {"sum_other_doc_count": more_hosts, "buckets": [{"key": h, **days(d, 5), "hours": {"buckets": [{"key": int(t.timestamp()) * 1000, "doc_count": 3} for t in p.hours()]}, "last": {"value": (t := p.last(h)) and t.timestamp() * 1000}, "f0": {"doc_count": p.value(h)}, **EMPTY} for h, d in names.items()]}}
        else:
            found = {**days(len(p.daily or [1] * 8), p.daily or 100), "f0": {"doc_count": p.value() or len(p.filled or ())}, **EMPTY}
        if "[xX]" in json.dumps(body["aggs"]):  # the same search without regard to case
            if p.missed is None:
                return httpx.Response(400, json={"error": "The length of regex exceeds the allowed maximum"})
            found |= {"f0": {"doc_count": 0}, "f1": {"doc_count": p.missed}}
        return httpx.Response(200, json={"_shards": {"total": 3, "successful": 3 - failed_shards, "failed": failed_shards}, "hits": {"total": {"value": 40}, "hits": []}, "aggregations": found})
    respx.post(f"{ES}/logs-*/_search").mock(side_effect=answer)
    return ElasticConnector({"kind": "elastic", "config": {"base_url": ES}, "secret": {}})


VENDORS = [(defender, D + " | where FileName == 'x'{}", " and DeviceName {} '{}'", ("==", "!=")), (crowdstrike, P + " | FileName=x{}", " | ComputerName{}{}", ("=", "!=")),
           (elastic, W + " AND process.name:x{}", " AND {}host.name:{}", ("", "NOT "))]


@respx.mock
@pytest.mark.parametrize("vendor,query,_,__", VENDORS)
@pytest.mark.parametrize("platform,hosts,want,why", [
    ({}, ["dc-01"], "pass pass pass pass", "every day"), ({"daily": [0] * 7}, ["dc-01"], "pass fail pass unknown", "no events at all"), ({"daily": [100] * 3}, ["dc-01"], "pass fail pass pass", "only"),
    ({"daily": [100, 100, 100, 1, 100, 100, 100, 100]}, ["dc-01"], "pass unknown pass pass", "far fewer"), ({"filled": False}, ["dc-01"], "pass pass fail pass", "No event holds"), ({"stopped": 5}, ["dc-01"], "pass unknown pass unknown", "may have stopped"), ({"daily": [1] * 8}, ["dc-01"], "pass unknown pass pass", "so few events"),
    ({"hosts": {"DC-01": 9, "DC-02": 9}, "filled": ("DC-02",)}, ["dc-01", "dc-02"], "pass pass unknown pass", "Some hosts never"), ({"hosts": {"DC-01": 1, "DC-02": 9}}, ["dc-01", "dc-02"], "pass pass pass unknown", "every day"),
    ({"hosts": {}}, ["dc-01"], "pass pass pass fail", "No events"), ({"others": ("DC-07",)}, ["dc-*"], "pass pass pass fail", "dc-07"), ({}, ["dc-*"], "pass pass pass pass", "every day"), ({}, [], "pass pass pass unknown", "names no hosts"),
])
def test_checks_on_each_platform(vendor, query, _, __, platform, hosts, want, why):
    if vendor is elastic and platform.get("daily") == [0] * 7:
        want = "pass fail pass pass"
    p = Platform(**platform)
    out = sc.check_query_source(vendor(p), query.format(""), time_range="7d", hosts=hosts)
    assert status(out) == want, detail(out)
    assert why.lower() in detail(out).lower() and len(p.sent) <= 4 and len(out["probes"]) == len(p.sent)


@respx.mock
@pytest.mark.parametrize("vendor,query,host,ops", VENDORS)
def test_host_filter_must_let_every_host_in_scope_through(vendor, query, host, ops):
    for op, name, want in ((ops[0], "DC-01", "pass"), (ops[0], "PRINTER-9", "fail"), (ops[1], "dc-01", "fail")):
        out = sc.check_query_source(vendor(Platform()), query.format(host.format(op, name)), time_range="7d", hosts=["dc-01"])
        assert status(out).split()[-1] == want, detail(out)


@respx.mock
@pytest.mark.parametrize("vendor,query,_,__", VENDORS)
def test_fields_that_never_hold_data_together_fail(vendor, query, _, __):
    p = Platform()
    second = {defender: " and SHA1 == 'y'", crowdstrike: " | FilePath=y", elastic: " AND url.full:y"}[vendor]
    out = sc.check_query_source(vendor(p), query.format(second), time_range="7d", hosts=["dc-01"], domains=["corp.example"])  # the fakes report only the first count
    assert "together in one event" in detail(out) and status(out).split()[2] == "fail"


@respx.mock
def test_second_source_condition_is_part_of_the_control_query():
    p = Platform()
    sc.check_query_source(elastic(p), f"{W} AND event.module:linux AND process.name:x", time_range="7d", hosts=["dc-01"])
    assert p.sent[-1] == 'event.dataset:"win.sysmon" AND event.module:linux'


@respx.mock
@pytest.mark.parametrize("vendor,query,_,__", VENDORS)
def test_scope_that_cannot_be_looked_up_is_unknown(vendor, query, _, __):
    out = sc.check_query_source(vendor(Platform()), query.format(""), time_range="7d", hosts=["dc-01"], unread=["mailserver"])
    assert status(out) == "pass pass pass unknown" and "mailserver" in detail(out)


@respx.mock
def test_query_that_is_not_understood_still_shows_whether_the_source_works():
    out = sc.check_query_source(defender(Platform()), f"{D} | where false", time_range="7d", hosts=["dc-01"])
    assert status(out) == "unknown pass unknown unknown" and not sc.proven(out)


@respx.mock
def test_failed_check_is_unknown_never_pass():
    respx.post(f"{MS}/t/oauth2/v2.0/token").mock(return_value=httpx.Response(403, json={"error": "no"}))
    conn = DefenderConnector({"kind": "defender", "config": {"authority_host": MS, "graph_base_url": f"{MS}/v1.0"}, "secret": {"tenant_id": "t", "client_id": "c", "client_secret": "s"}})
    for c in (conn, object(), elastic(Platform(), failed_shards=1), elastic(Platform(), more_hosts=3)):
        assert not sc.proven(sc.check_query_source(c, f"{W} AND process.name:b" if isinstance(c, ElasticConnector) else f"{D} | where FileName == 1", time_range="7d", hosts=["dc01"]))


@respx.mock
def test_one_table_is_asked_once():
    p = Platform()
    conn = defender(p)
    for _ in range(3):
        sc.check_query_source(conn, f"{D} | where FileName == 'x'", time_range="7d", hosts=["dc-01"])
    assert len(p.sent) == 2


def test_elastic_time_filter_in_the_query_is_a_limit():
    with respx.mock:
        respx.post(f"{ES}/logs-*/_search").mock(return_value=httpx.Response(200, json={"_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 0}, "hits": []}}))
        conn = ElasticConnector({"kind": "elastic", "config": {"base_url": ES}, "secret": {}})
        assert not conn.run_query("@timestamp:[now-1h TO now] AND a:b").complete and conn.run_query("a:b").complete


# ------------------------------------------------ whole run
@pytest.fixture()
def automatic(monkeypatch):
    monkeypatch.setattr(assurance, "AUTOMATIC_CLEAR", True)


def test_passing_checks_do_not_clear_a_case_by_themselves(store, monkeypatch):
    for rows in ((), ({"DeviceName": "DC-01"},)):
        data = run(store, monkeypatch, FACT, rows=rows)["case"]["data"]
        assert data.get("outcome_recommendation") != "benign_explained" and assurance.NOT_AUTOMATIC in data["assurance"]["reasons"]


def run(store, monkeypatch, facts, *, rows=(), scope="DC-01", query="DeviceProcessEvents | where FileName == '{i}'", complete=True):
    result = QueryResult(rows=list(rows), row_count=len(rows), complete=complete, limitations=[] if complete else ["Partly searched."])
    case = setup_case(store, monkeypatch, ScriptedLLM(all_clear, query=query), [result])
    store.update_case(case["id"], data_patch={"asset_scope": scope, "known_positives": [{"host": "TEST-01", "at": "2026-01-01T00:00:00Z"}]})
    import app.workflow as wf
    monkeypatch.setattr(sc, "find_test", lambda *a, **k: {"found": True, "detail": ""})
    made = wf.build_connector
    def build(cfg):
        conn = made(cfg)
        conn.shape_language = "kql"
        conn.source_facts = lambda shape, **_: [facts] if facts else (_ for _ in ()).throw(RuntimeError("down"))
        return conn
    monkeypatch.setattr(wf, "build_connector", build)
    return Workflow(store).run_case(case["id"])


WEEK = [f"d{i}" for i in range(7)]
FACT = {"source": "DeviceProcessEvents", "missed_case": 0, "last_age": 60, "daily": dict.fromkeys(WEEK, 100), "expected": WEEK, "fields": {"FileName": 700}, "records_hosts": True, "known": [],
        "end": 1_800_000_000, "seen": {"DC-01": {"days": 7, "last_age": 60, "fields": {"FileName": 700}}}}


def test_empty_result_from_a_proven_source_can_be_benign(automatic, store, monkeypatch):
    out = run(store, monkeypatch, FACT)
    data = out["case"]["data"]
    assert out["run_outcome"] == "complete" and data["outcome_recommendation"] == "benign_explained", data["assurance"]["reasons"]
    assert [c["status"] for x in data["source_checks"].values() for c in x["checks"]] == ["pass"] * 4


@pytest.mark.parametrize("facts,options,why", [
    ({**FACT, "daily": {}}, {}, "no events at all"), ({**FACT, "daily": dict.fromkeys(WEEK[:5], 9)}, {}, "only 5 of 7"), ({**FACT, "fields": {"FileName": 0}}, {}, "No event holds"),
    ({**FACT, "seen": {}}, {}, "No events from"), (FACT, {"scope": "DC-01 and mailserver"}, "mailserver"), (FACT, {"query": "DeviceProcessEvents | where FileName == '{i}' | where false"}, "does not understand"), (FACT, {"scope": "all servers"}, "names no hosts"), (None, {}, "check itself failed"),
    (FACT, {"complete": False}, "partly searched"), (FACT, {"query": "DeviceProcessEvents | take 0 | where FileName == '{i}'"}, "row limit"),
])
def test_one_missing_proof_blocks_benign(automatic, store, monkeypatch, facts, options, why):
    for rows in ((), ({"DeviceName": "DC-01"},)):
        data = run(store, monkeypatch, facts, rows=rows, **options)["case"]["data"]
        assert data.get("outcome_recommendation") != "benign_explained" and why in " ".join(data["assurance"]["reasons"])


def test_every_query_needs_a_check(automatic):
    rows = [{"id": "EV-1", "kind": "query", "title": "A", "query_text": "T | where a == 1", "rows": [], "row_count": 0, "metadata": {}}, {"id": "EV-2", "kind": "query", "title": "B", "query_text": "T | where a == 2", "rows": [], "row_count": 0, "metadata": {}}]
    good = {"checks": [{"name": n, "status": "pass", "detail": ""} for n in ("query", "receiving", "fields", "scope")], "tests": [{"found": True, "detail": ""}]}
    assert not assurance.assess(rows, rows, [], source_checks={"EV-1": good})["can_conclude_clear"]
    assert assurance.assess(rows, rows, [], source_checks={"EV-1": good, "EV-2": good})["can_conclude_clear"]


@pytest.mark.parametrize("condition", [
    r"FolderPath startswith 'C:\\Users\\alice'", "RemoteIP == '10.1.2.3'", "RemoteIP startswith '192.168.'", "RegistryKey has 'S-1-5-21-1-2-3-1001'", "ProcessCommandLine has 'alice'", "ProcessCommandLine has 'dc-02'",
    "SenderFromAddress == 'alice@corp.example'", "ProcessCommandLine matches regex @'10\\.1\\.2\\.3'", "ProcessId == 5", "ObjectName == 'x'", "AdditionalFields has 'x'",
])
def test_values_and_columns_that_point_to_one_machine_or_person_are_unknown(condition):
    from app.query_shape import narrow_value
    query, names = f"{D} | where {condition}", ["CORP\\alice", "dc-02.corp.example", "alice@corp.example"]
    assert read(query, "kql").why or narrow_value(query, names)


@pytest.mark.parametrize("condition", ["RemoteIP == '203.0.113.7'", r"FolderPath startswith 'C:\\Users\\Public'", "ProcessCommandLine has 'powershell'", "FileName == 'psexec.exe'", "SenderFromAddress == 'bad@evil.example'", "RemoteIP == '110.1.2.3'", "FileName == 'system.exe'", "ProcessVersionInfoProductVersion == '10.0.19041'"])
def test_ordinary_values_are_accepted(condition):
    from app.query_shape import narrow_value
    query = f"{D} | where {condition}"
    assert read(query, "kql").why == "" and narrow_value(query, ["CORP\\alice", "dc-02.corp.example", "NT AUTHORITY\\SYSTEM"], read(query, "kql").fields, ["corp.example"]) == ""


def test_query_lab_says_when_a_search_was_not_complete(csrf_client, demo_app, monkeypatch):
    from app.connectors import QueryResult
    from offline import MockConnector
    cid = demo_app.state.store.list_connectors()[0]["id"]
    ask = lambda: csrf_client.post("/api/query", json={"connector_id": cid, "query": "#event_simpleName=ProcessRollup2 | FileName=x", "time_range": "24h"}).json()["note"]  # noqa: E731
    monkeypatch.setattr(MockConnector, "run_query", lambda self, q, **k: QueryResult(rows=[{"a": 1}], row_count=1, complete=False, limitations=["2 of 5 shards failed."]))
    assert "INCOMPLETE: 2 of 5 shards failed." in ask()
    monkeypatch.setattr(MockConnector, "run_query", lambda self, q, **k: QueryResult(rows=[], row_count=0))
    assert "does not prove" in ask()


@pytest.mark.parametrize("condition,domains,ok", [
    ("RemoteUrl has 'evil.example'", [], False), ("RemoteUrl has 'evil.example'", ["corp.example"], True), ("RemoteUrl has 'dc02.corp.example'", ["corp.example"], False),
    ("SenderFromAddress == 'carol@corp.example'", ["corp.example"], False), ("SenderFromDomain == 'notcorp.example'", ["corp.example"], True), ("RemoteIP == '100.64.0.7'", [], False), ("RemoteIP == '::1'", [], False),
])
def test_domains_need_to_know_which_ones_are_internal(condition, domains, ok):
    from app.query_shape import narrow_value
    query = f"{D} | where {condition}"
    assert (narrow_value(query, [], read(query, "kql").fields, domains) == "") is ok


@pytest.mark.parametrize("pattern,ok", [("/^mshta.exe$/", False), ("/(?i)MSHTA.exe/", False), ("/mshta@/", False), (r"/mshta\.exe/", True), ("/.*(mshta|wscript).*/", True)])
def test_lucene_regular_expressions_have_no_anchors(pattern, ok):
    why = read(f"{W} AND process.name:{pattern}", "lucene").why
    assert (why == "") is ok and (ok or "always covers the whole value" in why)


def test_values_that_elasticsearch_did_not_index():
    fact = {**FACT, "ignored": ["process.command_line"]}
    shape = type("S", (), {"why": "", "control": [], "sources": ["s"]})()
    got = {c["name"]: c for c in sc.evaluate([fact], shape, ["dc-01"], [])}
    assert got["fields"]["status"] == "unknown" and "too long" in got["fields"]["detail"]


# ------------------------------------------------ a known test must be found
class Replies:
    shape_language = "kql"

    def __init__(self, rows, **kw):
        self.around = kw.pop("around", None)
        self.rows, self.kw, self.asked = rows, kw, []

    def run_query(self, query, *, time_range, limit, metadata=None):
        self.asked.append((query, time_range))
        if metadata and self.around is not None:
            return QueryResult(rows=self.around, row_count=len(self.around))
        return QueryResult(rows=self.rows, row_count=len(self.rows), **self.kw)


AT = datetime.now(timezone.utc) - timedelta(days=12)
TEST = {"host": "TEST-01", "at": AT.isoformat(), "text": "Volk-Test 48"}


@pytest.mark.parametrize("rows,days,found", [
    ([{"Timestamp": AT.isoformat(), "DeviceName": "test-01.corp.local"}], 7, True), ([{"@timestamp": str(int(AT.timestamp() * 1000)), "ComputerName": "TEST-01"}], 7, True),
    ([{"@timestamp": AT.isoformat(), "host": {"name": "TEST-01"}}], 7, True), ([], 7, False), ([{"Timestamp": AT.isoformat(), "DeviceName": "TEST-011"}], 7, False),
    ([{"Timestamp": (AT + timedelta(minutes=15)).isoformat(), "DeviceName": "TEST-01"}], 7, False), ([{"DeviceName": "TEST-01", "n": 4}], 7, False), ([{"Timestamp": AT.isoformat(), "DeviceName": "TEST-01"}], 30, False),
])
def test_a_query_must_find_the_test_at_its_time_and_host(rows, days, found):
    q = D + " | where ProcessCommandLine has 'x'"
    assert not sc.find_test(Replies(rows), q, TEST, window=timedelta(days=days))["found"]  # another event of that host and time
    conn = Replies([{**r, "ProcessCommandLine": "cmd /c echo volk-test 48213"} for r in rows])
    elsewhere = Replies([{**r, "InitiatingProcessCommandLine": "cmd /c echo volk-test 48213", "ProcessCommandLine": "whoami"} for r in rows])
    many = Replies([{**r, "ProcessCommandLine": "cmd /c echo volk-test 48213"} for r in rows * 4])
    assert not any(sc.find_test(c, q, TEST, window=timedelta(days=days))["found"] for c in (elsewhere, many))
    assert sc.find_test(conn, q, TEST, window=timedelta(days=days))["found"] is found
    assert days == 30 and not conn.asked or conn.asked[0][0] == q and conn.asked[0][1] in ("289h", "290h")


@pytest.mark.parametrize("tests,rows,why", [
    (None, 0, "Nobody has shown"), ([{"found": False, "detail": "The query did not return the test."}], 0, "None of the queries found"), ([{"found": True, "detail": ""}], 0, ""), ([{"found": True, "detail": ""}], 1, "a person has to read them"),
])
def test_no_benign_without_a_found_test_or_with_rows_only_the_ai_read(automatic, tests, rows, why):
    ev = [{"id": "EV-1", "kind": "query", "title": "A", "query_text": "T | where a == 1", "rows": [{"a": 1}] * rows, "row_count": rows, "metadata": {}}]
    checks = {"EV-1": {"checks": [{"name": n, "status": "pass", "detail": ""} for n in ("query", "receiving", "fields", "scope")], **({"tests": tests} if tests else {})}}
    got = assurance.assess(ev, ev, [], source_checks=checks)
    assert got["can_conclude_clear"] is (not why) and why in " ".join(got["reasons"])


def test_recording_a_test(csrf_client, demo_app):
    store = demo_app.state.store
    c = store.create_case("hunt", "T", {"hypothesis": "x"}, phase="intake")
    url = f"/api/cases/{c['id']}/tests"
    for bad in ({"host": "10.0.0.1", "at": AT.isoformat()}, {"host": "A-1", "at": "yesterday"}, {"host": "A-1", "at": "2099-01-01T00:00"}, {"host": "A-1", "at": "2001-01-01"}, {"host": "A-1", "at": AT.isoformat(), "text": "cmd"}, {"host": "A-1", "at": AT.isoformat(), "confirmed": False}, {"host": "TEST-01", "at": AT.isoformat(), "text": "test-01"}):
        assert csrf_client.post(url, json={"text": "echo volk-test", "confirmed": True, **bad}).status_code == 400
    assert csrf_client.post(url, json={"host": "TEST-01", "at": AT.strftime("%Y-%m-%dT%H:%M"), "text": "echo volk-test", "confirmed": True}).status_code == 200
    from app.prompts import build_plan_prompt
    case = store.get_case(c["id"])
    assert case["data"]["known_positives"][0]["host"] == "TEST-01"
    assert "TEST-01" not in build_plan_prompt(case, kind="hunt", connector=None, allowed_mcp_tools=[], prompt_extra="")


def test_no_prompt_ever_names_the_known_test(store, monkeypatch):
    """A model that knew the test could write a query that fits the test instead of the question."""
    import app.workflow as wf
    from app import services
    seen, real = [], wf.Workflow._complete_with_failover
    monkeypatch.setattr(wf.Workflow, "_complete_with_failover", lambda self, p, system, user, **k: seen.append(system + user) or real(self, p, system, user, **k))
    looked, find = [], sc.find_test
    case = run(store, monkeypatch, FACT)["case"]
    monkeypatch.setattr(sc, "find_test", lambda *a, **k: looked.append(1) or find(*a, **k))
    store.update_case(case["id"], data_patch={"known_positives": [{"host": "SECRET-77", "at": "2026-01-02T03:04:00Z", "text": "marker-xyz", "by": "kim"}]})
    data = wf.Workflow(store).run_case(case["id"])["case"]["data"]
    wf.Workflow(store).run_case(case["id"])
    assert looked and "None of the queries found" in " ".join(data["assurance"]["reasons"])
    from app.prompts import build_ask_prompt
    now = store.get_case(case["id"])
    text = "\n".join([*seen, build_ask_prompt(now, question="q", evidence=store.list_evidence(case["id"], include_rows=True))])
    assert len(seen) >= 6 and not [w for w in ("SECRET-77", "2026-01-02", "marker-xyz") if w.lower() in text.lower()]
    # People still see it.
    shown = assurance.statement(now, store.list_evidence(case["id"]))["searched"]
    assert any(c["name"] == "test" and "SECRET-77" in c["detail"] for q in shown for c in q["checks"])


@pytest.mark.parametrize("language,query,any_case", [
    ("kql", f"{D} | where FileName == 'a.exe' and ProcessCommandLine has 'X'", "FileName =~ 'a.exe' and ProcessCommandLine has 'X'"), ("kql", f"{D} | where FileName in ('a', 'b')", "FileName in~ ('a', 'b')"),
    ("kql", f"{D} | where FileName matches regex @'pow.*'", "FileName matches regex @'(?i)pow.*'"), ("kql", f"{D} | where FileName =~ 'a.exe'", ""), ("kql", f"{D} | where FileSize == 5", ""), ("kql", f"{D} | where FileName has_cs 'ab'", "FileName has 'ab'"),
    ("cql", f"{P} FileName=x*", 'wildcard(field="FileName", pattern="x*", ignoreCase=true)'), ("cql", f"{P} FileName=/ab/", "FileName=/ab/i"), ("cql", f"{P} FileName=/ab/i", ""),
    ("cql", f'{P} CommandLine like "ab"', 'wildcard(field="CommandLine", pattern="*ab*", ignoreCase=true)'), ("cql", f'{P} in(field="FileName", values=["a"], ignoreCase=true)', ""), ("cql", f'{P} in(field="FileName", values=["a"])', 'in(field="FileName", values=["a"], ignoreCase=true)'),
    ("lucene", f"{W} AND process.name:a.b*", r"process.name:(/[aA]\.[bB].*/)"), ("lucene", f'{W} AND process.name:("a" OR b1)', "process.name:(/[aA]/ OR /[bB]1/)"), ("lucene", f"{W} AND event.code:1", ""), ("lucene", rf"{W} AND process.name:/ab\.c.*/", r"process.name:(/[aA][bB]\.[cC].*/)"),
])
def test_the_same_search_without_regard_to_case(language, query, any_case):
    shape = read(query, language)
    assert shape.why == "" and shape.any_case == any_case


@respx.mock
@pytest.mark.parametrize("vendor,query", [(defender, D + " | where FileName == 'x'"), (crowdstrike, P + " | FileName=x")])
def test_events_in_another_letter_case_are_reported(vendor, query):
    out = sc.check_query_source(vendor(Platform(missed=1)), query, time_range="7d", hosts=["dc-01"])
    assert out["checks"][0]["name"] == "case" and out["checks"][0]["status"] == "fail" and "more events match" in out["checks"][0]["detail"] and not sc.proven(out)


@respx.mock
def test_a_refused_case_check_leaves_the_other_checks_alone():
    out = sc.check_query_source(elastic(Platform(missed=None)), W + " AND process.name:x", time_range="7d", hosts=["dc-01"])
    assert [c["status"] for c in out["checks"]] == ["unknown", "pass", "pass", "pass", "pass"] and not sc.proven(out)
    out = sc.check_query_source(elastic(Platform(missed=2)), W + " AND process.name:x", time_range="7d", hosts=["dc-01"])
    assert "2 more events match" in out["checks"][0]["detail"]


@respx.mock
def test_a_wider_search_that_finds_less_is_unknown():
    out = sc.check_query_source(defender(Platform(missed=-1)), D + " | where FileName == 'x'", time_range="7d", hosts=["dc-01"])
    assert (out["checks"][0]["name"], out["checks"][0]["status"]) == ("case", "unknown") and not sc.proven(out)


def test_every_hypothesis_needs_its_own_found_test(automatic):
    rows = [{"id": f"EV-{i}", "evidence_id": f"EV-{i}", "hypothesis_id": h, "kind": "query", "title": "A", "query_text": "T | where a == 1", "rows": [], "row_count": 0, "metadata": {}} for i, h in enumerate(("H1", "H1", "H2"))]
    good = [{"name": n, "status": "pass", "detail": ""} for n in ("query", "receiving", "fields", "scope")]
    def assess(*found):
        return assurance.assess(rows, rows, [], source_checks={f"EV-{i}": {"checks": good, "tests": [{"found": x, "detail": ""}]} for i, x in enumerate(found)})
    assert assess(True, False, True)["can_conclude_clear"]
    assert "hypothesis H2" in " ".join(assess(True, True, False)["reasons"])


def test_a_hypothesis_without_a_query_is_not_searched(automatic, store, monkeypatch):
    import app.workflow as wf
    real = wf.Workflow._normalise_plan if hasattr(wf.Workflow, "_normalise_plan") else None
    assert real, "the plan reader was renamed"
    def two(self, *a, **k):
        plan = real(self, *a, **k) if not isinstance(wf.Workflow.__dict__["_normalise_plan"], staticmethod) else real(*a, **k)
        return {**plan, "hypotheses": [*plan["hypotheses"], {"id": "H2", "statement": "Other way"}]}
    monkeypatch.setattr(wf.Workflow, "_normalise_plan", two)
    data = run(store, monkeypatch, FACT)["case"]["data"]
    assert data["outcome_recommendation"] != "benign_explained" and "No query ran for hypothesis H2" in " ".join(data["assurance"]["reasons"])


@pytest.mark.parametrize("language,query,part", [("kql", f"{D} | where DeviceName == 'FIN-1' and FileName =~ 'a'", "DeviceName =~ 'FIN-1'"), ("lucene", f"{W} AND host.name:F1 AND process.name:a", "host.name:(/[fF]1/)")])
def test_host_names_in_another_letter_case_count_as_missed(language, query, part):
    assert part in read(query, language).any_case


def test_a_text_that_fits_many_other_events_on_that_host_is_refused():
    row = lambda c: {"Timestamp": AT.isoformat(), "DeviceName": "TEST-01", "ProcessCommandLine": c}  # noqa: E731
    test, q = {**TEST, "text": "powershell"}, D + " | where ProcessCommandLine has 'whoami'"
    hit = row("powershell -c whoami /all")
    others = [row(f"PowerShell -c task{i}") for i in range(5)]
    look = lambda around: sc.find_test(Replies([hit], around=around), q, test, window=timedelta(days=7))  # noqa: E731
    assert look([hit])["found"]
    assert not look([hit, *others])["found"] and "6 events" in look([hit, *others])["detail"]
    assert not look([])["found"]  # the count missed the event that the query found, so the count is wrong


def test_the_count_around_a_test_in_each_language():
    from app.query_shape import events_near
    near = lambda q, lang: events_near(read(q, lang), "test-01.corp", r'C:\\x "echo volk"', "2026-01-01T00:00:00Z", "2026-01-01T00:20:00Z")  # noqa: E731
    assert 'ProcessCommandLine contains "echo volk"' in near(D + " | where ProcessCommandLine has 'x'", "kql") and 'DeviceName startswith "test-01."' in near(D + " | where ProcessCommandLine has 'x'", "kql")
    assert "@timestamp >= 1767225600000" in near(P + " CommandLine=/ab/i", "cql") and 'pattern="*echo volk*", ignoreCase=true' in near(P + " CommandLine=/ab/i", "cql")
    lucene = near(W + " AND process.command_line:*x*", "lucene")
    assert '@timestamp:["2026-01-01T00:00:00Z" TO "2026-01-01T00:20:00Z"]' in lucene
    assert "host.name:(/[tT][eE][sS][tT]\\-01/ OR /[tT][eE][sS][tT]\\-01\\..*/)" in lucene
    assert "process.command_line:/.*[eE][cC][hH][oO]\\ [vV][oO][lL][kK].*/" in lucene


def test_the_event_that_counted_as_proof_never_reaches_a_prompt(store, monkeypatch):
    import app.workflow as wf
    seen, real = [], wf.Workflow._complete_with_failover
    monkeypatch.setattr(wf.Workflow, "_complete_with_failover", lambda self, p, system, user, **k: seen.append(system + user) or real(self, p, system, user, **k))
    case = run(store, monkeypatch, FACT)["case"]
    monkeypatch.setattr(sc, "find_test", lambda *a, **k: {"found": True, "detail": "The query found it: SECRET-EVENT"})
    for _ in range(2):
        wf.Workflow(store).run_case(case["id"])
    from app.prompts import build_ask_prompt
    now = store.get_case(case["id"])
    assert "SECRET-EVENT" not in "\n".join([*seen, build_ask_prompt(now, question="q", evidence=store.list_evidence(case["id"], include_rows=True))])
    assert "SECRET-EVENT" in str(assurance.statement(now, store.list_evidence(case["id"]))["searched"])


def test_a_test_stops_counting_when_the_hypothesis_changes(automatic, store, monkeypatch):
    import app.workflow as wf
    case = run(store, monkeypatch, FACT)["case"]
    good = {"host": "TEST-01", "at": "2026-01-01T00:00:00Z", "text": "echo volk-test", "hypothesis": case["data"]["hypothesis"]}
    for item, clear in ((good, True), ({**good, "hypothesis": "Something else"}, False)):
        store.update_case(case["id"], data_patch={"known_positives": [item]})
        assert wf.Workflow(store).run_case(case["id"])["case"]["data"]["assurance"]["can_conclude_clear"] is clear


def test_demo_data_says_so_once_and_never_counts_as_checked(csrf_client, demo_app):
    from app.connectors import build_connector
    conn = build_connector({"kind": "mock", "name": "Demo"})
    out = sc.check_query_source(conn, "EntraIdSignInEvents | where UserPrincipalName =~ 'a'", time_range="7d", hosts=[])
    assert [c["name"] for c in out["checks"]] == ["source"] and "made-up test data" in out["checks"][0]["detail"]
    assert not sc.proven(out)
    case = next(c for c in demo_app.state.store.list_cases() if c["kind"] == "hunt")
    csrf_client.post(f"/api/cases/{case['id']}/run", json={})
    page = csrf_client.get(f"/hunts/{case['id']}").text
    assert "made-up test data" in page and "does not understand this part" not in page and "Split it into simple queries" not in page


def _starts(query, language="cql", source="ProcessRollup2", **changes):
    shape = read(query, language)
    fact = {"source": source, "daily": {"1": 500, "2": 500}, "expected": ["1", "2"], "unit": "day", "last_age": 5, "fields": {n: 988 for n in shape.fields}, "records_hosts": True, "seen": {}, "known": [], **changes}
    checks = sc.evaluate([fact], shape, [], [])
    return checks, next(c for c in checks if c["name"] == "fields")


def test_process_starts_without_a_command_line_are_named_but_decide_nothing():
    query = "#event_simpleName=ProcessRollup2 CommandLine=/abc/i | table([ComputerName])"
    checks, fields = _starts(query)
    note = "12 of 1,000 process starts in ProcessRollup2 (all hosts together) have no CommandLine. A condition on that field cannot match them."
    assert fields["status"] == "pass" and fields["note"] == note
    case = {"data": {"queries": [{"evidence_id": "EV-1"}], "source_checks": {"EV-1": {"checks": checks}}}}
    assert note in assurance.statement(case, [])["not_seen"]
    # Excluding known noise as well changes nothing.
    both = 'DeviceProcessEvents | where ProcessCommandLine has "abc" and ProcessCommandLine !contains "backup" | project DeviceName'
    assert "12 of 1,000" in _starts(both, "kql", "DeviceProcessEvents")[1]["note"]
    # The count is not lost when a host never sends the field.
    _, fields = _starts(query, seen={"a": {"days": 2, "fields": {"CommandLine": 5}}, "b": {"days": 2, "fields": {"CommandLine": 0}}})
    assert fields["status"] == "unknown" and fields["note"] == note


@pytest.mark.parametrize("query,language,source", [
    ("#event_simpleName=ProcessRollup2 CommandLine!=/abc/i | table([ComputerName])", "cql", "ProcessRollup2"),       # may match an event without the field
    ("#event_simpleName=ProcessRollup2 ParentBaseFileName=/abc/i | table([ComputerName])", "cql", "ProcessRollup2"),  # an optional field
    ("#event_simpleName=DnsRequest DomainName=/abc/i | table([ComputerName])", "cql", "DnsRequest"),
    ('DeviceProcessEvents | where not(ProcessCommandLine has "abc") | project DeviceName', "kql", "DeviceProcessEvents"),
])
def test_no_count_where_it_would_be_untrue_or_noise(query, language, source):
    assert "note" not in _starts(query, language, source)[1]


def test_the_headline_names_what_could_not_be_searched():
    note = "999 of 1,000 process starts have no CommandLine."
    check = {"name": "fields", "label": "x", "status": "pass", "detail": note, "note": note}
    data = {"queries": [{"evidence_id": "EV-1"}], "source_checks": {"EV-1": {"checks": [check]}}, "assurance": {"can_conclude_clear": True, "reasons": []},
            "challenge": {"status": "completed"}, "outcome_recommendation": "benign_explained", "last_run_outcome": "completed"}
    said = assurance.statement({"data": data}, [])
    assert said["verdict"] == "supported" and note in said["headline"] and "nothing that speaks against" not in said["headline"]


@respx.mock
@pytest.mark.parametrize("build,query,_a,_b", VENDORS)
@pytest.mark.parametrize("silent,status", [(5, "pass"), (90, "unknown"), (None, "unknown")])
def test_a_host_that_went_silent_is_not_covered_although_the_source_still_works(build, query, _a, _b, silent, status):
    """An attacker who stops the sensor of one host leaves the source as a whole working."""
    found = sc.check_query_source(build(Platform({"DC-01": 9, "DC-02": 9}, silent={"DC-02": silent})), query.format(""), time_range="7d", hosts=["dc-01", "dc-02"])
    checks = {c["name"]: c for c in found["checks"]}
    assert checks["receiving"]["status"] == "pass" and checks["scope"]["status"] == status, checks["scope"]
    if status == "unknown":
        assert "dc-02" in checks["scope"]["detail"].lower() and "dc-01" not in checks["scope"]["detail"].lower()
    else:
        assert checks["scope"]["until"]


def test_an_all_clear_names_the_time_it_covers():
    check = {"name": "scope", "label": "x", "status": "pass", "detail": "d"}
    data = {"queries": [{"evidence_id": "EV-1"}, {"evidence_id": "EV-2"}], "assurance": {"can_conclude_clear": True, "reasons": []}, "challenge": {"status": "completed"},
            "source_checks": {"EV-1": {"checks": [{**check, "until": "2026-12-26T09:45:00+00:00"}]}, "EV-2": {"checks": [{**check, "until": "2026-12-26T09:15:00+00:00"}]}},
            "outcome_recommendation": "benign_explained", "last_run_outcome": "completed"}
    said = assurance.statement({"data": data}, [])
    assert said["verdict"] == "supported" and said["assessed_through"] == "2026-12-26 09:15 UTC"


NOW_HOUR = datetime.now(timezone.utc).hour


@respx.mock
@pytest.mark.parametrize("build,query,_a,_b", VENDORS)
@pytest.mark.parametrize("awake,status", [
    (lambda ago, clock: not 60 <= ago < 69, "unknown"),               # logging paused for nine hours and came back
    (lambda ago, clock: not 60 <= ago < 82, "unknown"),               # 22 hours
    (lambda ago, clock: not 60 <= ago < 62, "unknown"),               # two hours
    (lambda ago, clock: (clock - NOW_HOUR) % 24 < 2 or (clock - NOW_HOUR) % 24 > 12, "pass"),  # a laptop that is off for eleven hours every night
    (lambda ago, clock: ago != 60, "pass"),                            # one empty hour is shown, but does not decide
    (lambda ago, clock: (clock - NOW_HOUR) % 24 not in range(3, 13) and ago not in (59 - (59 % 24) + 13 + 24, 59 - (59 % 24) + 14 + 24), "pass"),  # an office computer that started late one day
    (lambda ago, clock: True, "pass"),                                 # a server; a restart of ten minutes does not empty an hour
])
def test_a_pause_in_the_middle_is_named(build, query, _a, _b, awake, status):
    found = sc.check_query_source(build(Platform(awake=awake)), query.format(""), time_range="7d", hosts=["dc-01"])
    checks = {c["name"]: c for c in found["checks"]}
    assert checks["receiving"]["status"] == "pass" and checks["scope"]["status"] == status, checks["scope"]
    if status == "unknown":
        start = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=60)
        assert "dc-01" in checks["scope"]["detail"].lower() and f"{start + timedelta(hours=1):%H:%M}" in checks["scope"]["detail"], checks["scope"]


@respx.mock
def test_hours_that_the_platform_does_not_report_are_unknown():
    p = Platform()
    p.hours = lambda: []
    scope = [c for c in sc.check_query_source(crowdstrike(p), P + " | FileName=x", time_range="7d", hosts=["dc-01"])["checks"] if c["name"] == "scope"][0]
    assert scope["status"] == "unknown"


def test_the_covered_time_ends_with_the_earliest_query():
    check = {"name": "scope", "label": "x", "status": "pass", "detail": "d", "until": "2026-12-26T09:45:00+00:00"}
    data = {"queries": [{"evidence_id": "EV-1"}], "assurance": {"can_conclude_clear": True, "reasons": []}, "challenge": {"status": "completed"}, "source_checks": {"EV-1": {"checks": [check]}},
            "outcome_recommendation": "benign_explained", "last_run_outcome": "completed"}
    evidence = [{"id": "EV-1", "kind": "query", "metadata": {"api": {"window": {"start": "2026-12-19T09:30:00Z", "end": "2026-12-26T09:30:00Z"}}}}]
    assert assurance.statement({"data": data}, evidence)["assessed_through"] == "2026-12-26 09:30 UTC"


def _office(rng, *, empty=0.03):
    """A healthy office computer: on from about 8:00 to 17:30 every day, a few hours empty in between."""
    def one(day):
        start, stop = round(8 + rng.gauss(0, .75)), round(17.5 + rng.gauss(0, 1))
        return [day * 24 + h for h in range(start, stop + 1) if rng.random() > empty]
    return [h for d in range(9) for h in one(d)]


def test_healthy_office_computers_mostly_pass():
    """Measured on made-up computers, so the number only guards against a rule that refuses nearly everything."""
    import random
    rng, blocked = random.Random(1), 0
    for _ in range(300):
        f = {"source": "s", "hours": (10, 10 + 168), "seen": {"pc": {"hours": _office(rng)}}}
        blocked += bool(sc._pauses(f, "pc")[0])
    assert blocked / 300 < 0.10, blocked / 300


@respx.mock
def test_too_many_buckets_name_the_reason():
    respx.post(f"{ES}/logs-*/_search").mock(return_value=httpx.Response(400, json={"error": {"type": "too_many_buckets_exception", "reason": "Trying to create too many buckets. Must be less than or equal to: [65536]"}}))
    conn = ElasticConnector({"kind": "elastic", "config": {"base_url": ES}, "secret": {}})
    checks = sc.check_query_source(conn, W + " AND process.name:x", time_range="7d", hosts=["ws-*"])["checks"]
    assert all(c["status"] == "unknown" for c in checks) and "too many buckets" in str(checks).lower()


@pytest.mark.parametrize("outcome", ["", "benign_explained"])
def test_the_covered_time_is_shown_when_volk_leaves_the_decision_to_a_person(outcome):
    check = {"name": "scope", "label": "x", "status": "pass", "detail": "d", "until": "2026-12-26T09:45:00+00:00"}
    data = {"queries": [{"evidence_id": "EV-1"}], "assurance": {"can_conclude_clear": False, "reasons": ["Volk leaves this to a person."]}, "source_checks": {"EV-1": {"checks": [check]}}, "last_run_outcome": "completed"}
    said = assurance.statement({"outcome": outcome, "data": data}, [])
    assert said["verdict"] == ("person" if outcome else "no") and said["assessed_through"] == "2026-12-26 09:45 UTC"
