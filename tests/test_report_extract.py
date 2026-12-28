"""Indicators in threat reports, in the spellings reports really use.

The 26 cases come from the review's synthetic report-spellings list. Values broken over
two lines are suggestions only; the parts are never items on their own.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.iocs import classify_indicator, extract_report_indicators

CASES = json.loads((Path(__file__).with_name("report_spellings.json")).read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_report_indicator_spellings(case):
    out = extract_report_indicators(case["text"])
    found = sorted([x["type"], x["value"]] for x in out["found"])
    suggest = sorted([x["type"], x["value"]] for x in out["suggest"])
    unrecognised = sorted(x["value"] for x in out["unrecognised"])
    assert found == sorted(case["found"]), (case["name"], out)
    assert suggest == sorted(case["suggest"]), (case["name"], out)
    assert unrecognised == sorted(case["unrecognised"]), (case["name"], out)
    if case["found"]:
        assert all(x["selected"] == case["selected"] for x in out["found"]), (case["name"], out["found"])
    assert all(x["selected"] is False for x in out["suggest"] + out["unrecognised"])
    suggested_or_found = {x["value"] for x in out["found"] + out["suggest"]}
    for never in case["never"]:
        assert never not in suggested_or_found, (case["name"], never)
    # One item per value, so a repeated report line does not double the work.
    keys = [(x["type"], x["value"]) for x in out["found"]]
    assert len(keys) == len(set(keys))


def test_private_and_common_values_are_listed_but_not_selected():
    out = extract_report_indicators("Internal 10.1.2.3, loopback 127.0.0.1 and microsoft.com were seen. Public attacker host 45.77.12.9 was used.")
    assert extract_report_indicators("Internal 10.0.0.5.")["found"][0]["value"] == "10.0.0.5"
    by_value = {x["value"]: x for x in out["found"]}
    assert by_value["10.1.2.3"]["selected"] is False
    assert by_value["127.0.0.1"]["selected"] is False
    assert by_value["microsoft.com"]["selected"] is False
    assert by_value["45.77.12.9"]["selected"] is True


def test_duplicate_spellings_collapse_to_one_value():
    out = extract_report_indicators("hxxps[:]//evil-site[.]com/a and https://EVIL-SITE.com/a and 45[.]77.12.9 and 45.77.12.9")
    found = [(x["type"], x["value"]) for x in out["found"]]
    assert found == [("url", "https://evil-site.com/a"), ("ip", "45.77.12.9")]


def test_ipv4_mapped_and_port_keep_search_details():
    mapped = extract_report_indicators("::ffff:45.77.12.9")["found"][0]
    assert (mapped["type"], mapped["value"], mapped["alternate"]) == ("ip", "45.77.12.9", "::ffff:45.77.12.9")
    assert set(mapped["search_values"]) == {"45.77.12.9", "::ffff:45.77.12.9"}
    with_port = extract_report_indicators("45.77.12.9:8443")["found"][0]
    assert (with_port["type"], with_port["value"], with_port["port"]) == ("ip", "45.77.12.9", "8443")


def test_international_domain_keeps_readable_and_search_forms():
    out = extract_report_indicators("bücher-evil.com")
    item = out["found"][0]
    assert item["value"] == "xn--bcher-evil-9db.com"
    assert item["display_value"] == "bücher-evil.com"
    assert set(item["search_values"]) == {"xn--bcher-evil-9db.com", "bücher-evil.com"}
    assert classify_indicator("bücher-evil.com") == "domain"


def test_sha512_and_ip_range_are_recognised_types():
    sha512 = "a1" * 64
    out = extract_report_indicators(f"hash {sha512} range 45.77.12.0/24 and 2a01:4f8::/32")
    assert sorted((x["type"], x["value"]) for x in out["found"]) == sorted([
        ("sha512", sha512), ("ip_range", "45.77.12.0/24"), ("ip_range", "2a01:4f8::/32")
    ])
