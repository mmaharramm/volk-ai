"""There is one Volk for everybody. An old link or cookie must not quietly show less of a case."""
from __future__ import annotations

import pytest

from app.iocs import defang, defang_text, refang


def test_an_old_link_cookie_or_setting_changes_nothing(csrf_client, store):
    store.set_setting("default_view", "executive")
    cid = store.create_case("hunt", "H", {"hypothesis": "h"})["id"]
    plain = csrf_client.get(f"/hunts/{cid}")
    csrf_client.cookies.set("volk_view", "executive")
    old = csrf_client.get(f"/hunts/{cid}?view=manager")
    assert plain.status_code == old.status_code == 200 and "volk_view" not in old.headers.get("set-cookie", "")
    for page in (plain, old):
        assert "?audience=analyst#panel-report\" data-report aria-current" in page.text
    assert "?audience=manager#panel-report\" data-report aria-current" in csrf_client.get(f"/hunts/{cid}?audience=manager").text
    assert "default_view" not in csrf_client.get("/api/settings").json() and csrf_client.get("/settings").status_code == 200


@pytest.mark.parametrize("text,shown", [
    ("from 2001:db8::1 to x", "from 2001[:]db8::1 to x"), ("(2001:db8:0:0:0:0:0:5).", "(2001[:]db8:0:0:0:0:0:5)."), ("::ffff:1.2.3.4 seen", "[:]:ffff:1[.]2[.]3[.]4 seen"),
    ("at 10:00:00 UTC", "at 10:00:00 UTC"), ("2026-12-26T10:00:00Z", "2026-12-26T10:00:00Z"), ("mac aa:bb:cc:dd:ee:01", "mac aa:bb:cc:dd:ee:01"), ("sekurlsa::logonpasswords lsadump::dcsync", "sekurlsa::logonpasswords lsadump::dcsync"),
    ("std::a1 a :: b", "std::a1 a :: b"), ("host 1.2.3.4", "host 1[.]2[.]3[.]4"),
])
def test_ipv6_addresses_are_defanged_and_nothing_else(text, shown):
    assert defang_text(text) == shown and defang_text(shown) == shown


def test_an_indicator_comes_back_unchanged():
    assert defang("2001:db8::1") == "2001[:]db8::1" and refang(defang("2001:db8::1")) == "2001:db8::1"


def test_an_ipv4_mapped_ipv6_indicator_is_defanged_in_every_part():
    assert defang("::ffff:1.2.3.4") == "[:]:ffff:1[.]2[.]3[.]4"
    assert refang(defang("::ffff:1.2.3.4")) == "::ffff:1.2.3.4"
    assert defang_text("::ffff:1.2.3.4 seen") == "[:]:ffff:1[.]2[.]3[.]4 seen"
    assert defang_text(defang("::ffff:1.2.3.4")) == "[:]:ffff:1[.]2[.]3[.]4"


def test_findings_page_also_defangs_the_ipv4_part_of_an_ipv6_indicator():
    from pathlib import Path
    line = next(ln for ln in Path("app/templates/findings.html").read_text().splitlines() if "v.split(':').length > 2" in ln)
    assert "v.replace(':', '[:]').replace(/\\./g, '[.]')" in line


def test_markdown_report_keeps_the_defanged_ipv6_marker_readable():
    from app.reports import _plain
    assert _plain("[:]:ffff:1[.]2[.]3[.]4") == "[:]:ffff:1[.]2[.]3[.]4"
    assert _plain("[x](http://example.test)") == "[x\\](http://example.test)"
