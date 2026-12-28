"""Read-only details and instructions open centered and wrap fully; forms stay in the side drawer."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_agent_instructions_and_detail_views_use_the_centered_reader(client):
    agents = client.get("/agents").text
    assert "V.reader('Instructions: " in agents
    assert "V.drawer('Instructions:" not in agents

    app_js = (ROOT / "app" / "static" / "app.js").read_text()
    assert "window.Volk.reader = function" in app_js
    assert "d.classList.remove('drawer', 'modal-wide', 'modal-reader')" in app_js
    assert "window.Volk.reader('Evidence · ' + id" in app_js
    assert "appModal').classList.add('drawer', 'modal-wide')" not in app_js

    css = (ROOT / "app" / "static" / "app.css").read_text()
    assert "dialog.modal.modal-reader" in css
    reader_code = css[css.index(".modal-reader .code-block"):].split("}", 1)[0]
    assert "white-space: pre-wrap" in reader_code and "overflow-wrap: anywhere" in reader_code

    for name in ("entities.html", "query_lab.html", "recordings.html", "detections.html", "findings.html", "skills.html"):
        template = (ROOT / "app" / "templates" / name).read_text()
        assert "V.drawer(" not in template and "Volk.drawer(" not in template, name
    case_js = (ROOT / "app" / "static" / "case.js").read_text()
    assert "window.Volk.reader('Steps of '" in case_js
    assert "window.Volk.drawer('Decide on this finding'" in case_js
