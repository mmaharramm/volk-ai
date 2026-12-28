"""Until Volk can prove that the log sources worked, it never says "benign" by itself."""
from __future__ import annotations

import pytest

from app import services
from app.workflow import Workflow
from tests.test_safety_answers import ROWS, ScriptedLLM, all_clear, setup_case
from tests.test_safety_round2 import rows_result


def test_volk_never_concludes_benign_by_itself(store, monkeypatch):
    case = setup_case(store, monkeypatch, ScriptedLLM(all_clear), [rows_result(ROWS)])
    data = Workflow(store).run_case(case["id"])["case"]["data"]
    assert data["outcome_recommendation"] == "inconclusive" and "is not confirmed" in " ".join(data["assurance"]["reasons"])
    store.update_case(case["id"], phase="execute")
    decision = {"outcome": "benign_explained", "note": "IT job"}
    with pytest.raises(services.ServiceError, match="not confirmed"):
        services.set_outcome(store, case["id"], decision, "ana")
    out = services.set_outcome(store, case["id"], {**decision, "override_limits": True}, "ana")
    assert out["outcome"] == "benign_explained" and "is not confirmed" in " ".join(out["data"]["outcome_override"]["reasons"])
