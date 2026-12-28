"""The page stops asking when a run is finished. By then the last event must be stored and the case free again."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import create_app


def _run(store):
    case = store.create_case("hunt", "Hunt", {}, phase="intake")
    store.create_run(case["id"], None, run_id="RUN-END")
    store.add_run_event("RUN-END", stage="run", type="run_started", title="Started")
    return "/api/runs/RUN-END/events"


def test_a_run_is_not_finished_while_its_worker_still_writes(store):
    app = create_app(store)
    url, client = _run(store), TestClient(app)
    store.finish_run("RUN-END", "completed", data={"run_outcome": "complete"})
    app.state.run_manager._active["RUN-END"] = {"case_id": "x"}
    assert client.get(url).json()["terminal"] is False
    store.add_run_event("RUN-END", stage="run", type="run_completed", title="Finished")
    app.state.run_manager.release("RUN-END")
    out = client.get(url).json()
    assert out["terminal"] is True and out["events"][-1]["type"] == "run_completed"


def test_an_event_written_between_two_reads_is_not_skipped(store, monkeypatch):
    url, client = _run(store), TestClient(create_app(store))
    read = store.list_run_events

    def then_one_more(*args, **kwargs):
        out = read(*args, **kwargs)
        store.add_run_event("RUN-END", stage="collect", type="query_completed", title="Late")
        return out

    monkeypatch.setattr(store, "list_run_events", then_one_more)
    after = client.get(url).json()["next_after"]
    monkeypatch.undo()
    assert [e["title"] for e in client.get(f"{url}?after={after}").json()["events"]] == ["Late"]
