"""Pytest fixtures. Set an isolated data directory before importing the app."""
from __future__ import annotations

import os
import tempfile

os.environ.setdefault("VOLK_DATA_DIR", tempfile.mkdtemp(prefix="volk-pytest-"))
# Starlette's TestClient sends Host: testserver; allow it only inside the test environment.
os.environ.setdefault("VOLK_ALLOWED_HOSTS", "testserver")

import offline  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Store  # noqa: E402
from app.main import create_app  # noqa: E402
from offline.seed import add_stand_ins, seed_demo_cases  # noqa: E402

offline.install()


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "volk-test.db")


@pytest.fixture()
def demo_app(store):
    add_stand_ins(store)
    app = create_app(store)
    seed_demo_cases(store, app.state.workflow)
    return app


@pytest.fixture()
def client(demo_app):
    return TestClient(demo_app)


@pytest.fixture()
def csrf_client(client):
    client.get("/")
    token = client.cookies.get("volk_csrf")
    assert token
    client.headers.update({"X-CSRF-Token": token})
    return client


@pytest.fixture()
def sources_proven(monkeypatch):
    """Pretend the log sources were checked, so a test shows which other rule blocks or allows "benign"."""
    from app import assurance
    real = assurance.assess
    monkeypatch.setattr(assurance, "assess", lambda *a, **k: real(*a, **{**k, "sources_proven": True}))


@pytest.fixture(autouse=True)
def set_up_already(request):
    """Most tests are not about signing in. The product has no way to skip the setup; only this patch does it here.

    It has its own patcher, so a test that calls monkeypatch.undo() does not undo this one."""
    with pytest.MonkeyPatch.context() as patch:
        if "real_setup" not in request.keywords:
            patch.setattr("app.main.setup_needed", lambda store: False)
        yield
