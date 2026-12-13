"""Step 7 Tests: 10-agent typed orchestrator, dedupe, failure isolation, and human gates."""

from __future__ import annotations

from datetime import datetime, timezone

from app.ai.model_lifecycle import retrain_with_promotion_gate
from app.ai.multi_agent_orchestrator import MultiAgentOrchestrator
from app.services.detection_service import add_restricted_domain


def test_step7_orchestrator_end_to_end_dedupe_and_failure_isolation(db_or_skip) -> None:
    db = db_or_skip
    retrain_with_promotion_gate(db=db)
    add_restricted_domain("poki.com", "game", db=db)

    orch = MultiAgentOrchestrator(confidence_threshold=0.60)
    ts = datetime.now(timezone.utc)
    event = {
        "device_id": "SCS-8AB10358",
        "lab_id": "LAB-1",
        "branch": "CSE",
        "section": "CS-3",
        "app_exe": "chrome.exe",
        "domain": "poki.com",
        "duration": 180,
        "timestamp": ts,
    }

    res = orch.process_event(event, db=db)
    assert res["ok"] is True
    assert res["duplicate_skipped"] is False
    assert len(res["execution_log"]) == 10
    assert all(entry["ok"] is True for entry in res["execution_log"])
    assert res["policy"]["policy_match"] is True
    assert res["investigation"]["incident_created"] is True
    assert res["investigation"]["requires_human_verification"] is True

    # Duplicate event must be prevented
    dup = orch.process_event(event, db=db)
    assert dup["ok"] is True
    assert dup["duplicate_skipped"] is True

    # Failure isolation: break CybersecurityAgent and verify pipeline still completes safely
    def _boom(*_a, **_kw):
        raise RuntimeError("Simulated agent failure")

    orch.cybersecurity.run = _boom  # type: ignore[method-assign]
    event2 = {**event, "timestamp": datetime(2026, 12, 14, 10, 5, tzinfo=timezone.utc)}
    res2 = orch.process_event(event2, db=db)
    assert res2["ok"] is True
    cyber_log = next(x for x in res2["execution_log"] if x["agent"] == "CybersecurityAgent")
    assert cyber_log["ok"] is False
    assert "Simulated agent failure" in (cyber_log["error"] or "")
