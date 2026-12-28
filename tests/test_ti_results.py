"""Threat-intelligence results point to the right public pages and explain their evidence clearly."""
from __future__ import annotations

import base64

import httpx
import pytest
import respx

from app.ti import TIProvider, normalize_vt


def _url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


@pytest.mark.parametrize("kind,indicator,data_id,expected", [
    ("ip", "8.8.8.8", "8.8.8.8", "https://www.virustotal.com/gui/ip-address/8.8.8.8"),
    ("ip", "2001:4860:4860::8888", "2001:4860:4860::8888", "https://www.virustotal.com/gui/ip-address/2001:4860:4860::8888"),
    ("domain", "evil.example", "evil.example", "https://www.virustotal.com/gui/domain/evil.example"),
    ("sha256", "a" * 64, "a" * 64, "https://www.virustotal.com/gui/file/" + "a" * 64),
    ("md5", "b" * 32, "b" * 32, "https://www.virustotal.com/gui/file/" + "b" * 32),
    ("url", "https://evil.example/a?x=1", "url-id", "https://www.virustotal.com/gui/url/url-id"),
])
def test_vt_gui_reference_uses_the_public_section(kind, indicator, data_id, expected):
    out = normalize_vt("VT", indicator, kind, {"data": {"id": data_id, "attributes": {}}})
    assert out["references"] == [expected]
    if kind == "url":
        no_id = normalize_vt("VT", "https://evil.example/a", "url", {"data": {"attributes": {}}})
        assert no_id["references"] == ["https://www.virustotal.com/gui/url/" + _url_id("https://evil.example/a")]


def test_vt_result_explains_counts_labels_engines_and_context():
    attrs = {
        "last_analysis_stats": {"malicious": 12, "suspicious": 2, "harmless": 40, "undetected": 10},
        "last_analysis_results": {
            "Engine B": {"category": "suspicious", "result": "suspicious activity", "method": "blacklist"},
            "Engine A": {"category": "malicious", "result": "Trojan.Generic"},
            "Clean Engine": {"category": "harmless", "result": "clean"},
            "Timeout Engine": {"category": "timeout", "result": "timeout"},
        },
        "reputation": -45,
        "tags": ["c2", "newly-registered"],
        "type_description": "Domain",
        "meaningful_name": "evil-update.com",
        "last_analysis_date": 1767225600,
        "categories": {"Vendor A": "malicious sites", "Vendor B": "phishing"},
        "total_votes": {"harmless": 3, "malicious": 40},
        "times_submitted": 17,
        "popular_threat_classification": {
            "suggested_threat_label": "trojan.loader",
            "popular_threat_category": [{"value": "trojan"}],
            "popular_threat_name": [{"value": "Emotet"}],
        },
        "gti_assessment": {"threat_score": {"value": 90}, "verdict": {"value": "VERDICT_MALICIOUS"}, "severity": {"value": "SEVERITY_HIGH"}},
        "as_owner": "Example Hosting", "asn": 64500, "country": "NL", "network": "203.0.113.0/24",
    }
    out = normalize_vt("VT", "evil-update.com", "domain", {"data": {"id": "evil-update.com", "attributes": attrs}})
    assert out["verdict"] == "malicious" and out["verdict_source"] == "provider_assessment"
    assert out["score"] == 90 and out["score_kind"] == "provider_assessment"
    assert out["detection_summary"] == {"malicious": 12, "suspicious": 2, "harmless": 40, "undetected": 10, "flagged": 14, "engines_total": 64, "ratio": "14/64"}
    assert out["reputation"] == -45 and out["gti_verdict"] == "malicious" and out["gti_severity"] == "high"
    assert out["top_detections"] == [
        {"engine": "Engine A", "category": "malicious", "result": "Trojan.Generic"},
        {"engine": "Engine B", "category": "suspicious", "result": "suspicious activity", "method": "blacklist"},
    ]
    assert "14 of 64 engines flagged" in out["summary"] and "12 malicious" in out["summary"] and "2 suspicious" in out["summary"]
    assert "Provider verdict: malicious, threat score 90, severity high" in out["summary"]
    assert "Community reputation: -45" in out["summary"] and "trojan" in out["summary"] and "Emotet" in out["summary"]
    assert "Type: Domain" in out["summary"] and "Network: Example Hosting, AS64500, NL" in out["summary"]
    assert "Name: evil-update.com" not in out["summary"]  # no point repeating the indicator as its name
    assert out["details"]["meaningful_name"] == "evil-update.com"
    details = out["details"]
    assert details["last_analysis_date"].endswith("Z") and details["as_owner"] == "Example Hosting" and details["asn"] == 64500
    assert details["country"] == "NL" and details["network"] == "203.0.113.0/24" and details["times_submitted"] == 17
    assert details["categories"] == ["malicious sites", "phishing"]
    assert details["threat_categories"] == ["trojan"] and details["threat_names"] == ["Emotet"]
    assert details["total_votes"] == {"harmless": 3, "malicious": 40}
    assert out["references"] == ["https://www.virustotal.com/gui/domain/evil-update.com"]


def test_vt_no_detections_is_not_called_safe_and_missing_stats_is_unknown():
    quiet = normalize_vt("VT", "quiet.example", "domain", {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 0}}}})
    assert quiet["verdict"] == "unknown" and quiet["verdict_source"] == "engine_detections" and quiet["score"] == 0 and quiet["score_kind"] == "engine_ratio"
    assert quiet["detection_summary"]["flagged"] == 0 and quiet["detection_summary"]["ratio"] == "0/70"
    assert "No malicious or suspicious engine detections were reported" in quiet["summary"] and "does not prove the indicator is safe" in quiet["summary"]
    empty = normalize_vt("VT", "empty.example", "domain", {"data": {"attributes": {}}})
    assert empty["verdict"] == "unknown" and empty["verdict_source"] == "none" and empty["score"] is None
    assert "No engine statistics were returned" in empty["summary"] and "unknown" in empty["summary"]


@respx.mock
def test_vt_not_found_is_clear_and_has_no_broken_reference():
    route = respx.get("https://www.virustotal.test/api/v3/domains/unknown.example").mock(return_value=httpx.Response(404, json={"error": {"code": "NotFoundError"}}))
    cfg = {"name": "VT", "kind": "virustotal", "api_key": "k", "config": {"base_url": "https://www.virustotal.test/api/v3"}}
    out = TIProvider(cfg).lookup("unknown.example")
    assert route.called and out["verdict"] == "unknown" and out["verdict_source"] == "no_record"
    assert out["references"] == [] and out["detection_summary"]["engines_total"] == 0
    assert "no record" in out["summary"].lower() and "not proof that the indicator is safe" in out["summary"]


@respx.mock
def test_case_intel_stores_clear_facts_for_people_and_agents(csrf_client, demo_app):
    store = demo_app.state.store
    payload = {"data": {"id": "8.8.8.8", "attributes": {
        "last_analysis_stats": {"malicious": 1, "suspicious": 0, "harmless": 4, "undetected": 0},
        "last_analysis_results": {"Engine A": {"category": "malicious", "result": "Malware"}},
        "reputation": 12, "as_owner": "Example ISP", "asn": 64500, "network": "8.8.8.0/24", "country": "US",
        "meaningful_name": "dns.google", "last_analysis_date": 1767225600,
    }}}
    respx.get("https://www.virustotal.test/api/v3/ip_addresses/8.8.8.8").mock(return_value=httpx.Response(200, json=payload))
    tid = store.add_ti_provider({"name": "VT unit", "kind": "virustotal", "api_key": "unit-key", "enabled": True,
                                 "config": {"base_url": "https://www.virustotal.test/api/v3"}})
    case = store.create_case("hunt", "Intel clarity case", {"hypothesis": "Something suspicious is happening on TEST-01.", "disproving_condition": "No sign is present.", "asset_scope": "TEST-01"}, phase="execute")
    r = csrf_client.post(f"/api/cases/{case['id']}/intel", json={"indicator": "8.8.8.8", "provider_id": tid})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["result"]["references"] == ["https://www.virustotal.com/gui/ip-address/8.8.8.8"]
    assert body["result"]["detection_summary"]["ratio"] == "1/5"
    rec = next(x for x in store.get_case(case["id"])["data"]["intel"] if x["evidence_id"] == body["evidence_id"])
    assert rec["details"]["as_owner"] == "Example ISP" and rec["top_detections"][0]["engine"] == "Engine A"
    assert rec["detection_summary"]["flagged"] == 1 and rec["verdict_source"] == "engine_detections"
    ev = store.get_evidence(body["evidence_id"])
    assert "1 of 5 engines flagged" in ev["summary"] and "Example ISP" in ev["summary"]
    assert ev["rows"][0]["details"]["country"] == "US" and ev["rows"][0]["top_detections"][0]["result"] == "Malware"
    page = csrf_client.get(f"/hunts/{case['id']}").text
    assert "https://www.virustotal.com/gui/ip-address/8.8.8.8" in page
    assert "Engine detections" in page and "1 of 5 engines flagged" in page and "Engine A" in page
    assert "Example ISP" in page and "Network owner" in page
