"""Tests for Phase 34: AI-powered incident explanations, next steps, status tracking, and UI separation."""

from datetime import datetime, timezone
from types import SimpleNamespace

from bson import ObjectId
from flask import render_template

from app import create_app
from app.ai.gemini_provider import GeminiProvider
from app.ai.groq_provider import GroqProvider
from app.ai.orchestrator import AIOrchestrator
from app.services.detection_service import enrich_incident_ai_explanation


class _FakeCollection:
    def __init__(self, doc: dict):
        self.doc = dict(doc)

    def update_one(self, flt: dict, update: dict):
        if flt.get("_id") == self.doc.get("_id"):
            self.doc.update(update.get("$set", {}))


class _FakeDB(dict):
    def __init__(self, inc_doc: dict):
        super().__init__()
        self["incidents"] = _FakeCollection(inc_doc)


def test_enrich_incident_ai_explanation_success_preserves_verified_fields():
    inc_id = ObjectId()
    inc_doc = {
        "_id": inc_id,
        "category": "game",
        "source": "rule",
        "matched_rule": "poki.com",
        "app_name": "chrome.exe",
        "window_title": "Poki Games",
        "domain": "poki.com",
        "lab_code": "LAB-1",
        "risk_score": 82,
        "risk_factors": ["domain_rule:poki.com(+45)", "practical_session(+15)"],
        "ai_explanation": "Rule match on poki.com.",
        "auto_response_status": "queued",
    }
    fake_db = _FakeDB(inc_doc)

    gem = GeminiProvider(
        api_key="AIza_dummy",
        client_factory=lambda *a, **kw: SimpleNamespace(
            models=SimpleNamespace(
                generate_content=lambda **kw: SimpleNamespace(
                    text="Gemini advisory: Restricted gaming domain accessed during monitored lab hours."
                )
            )
        ),
    )
    orch = AIOrchestrator(primary_llm="gemini", gemini_provider=gem)

    updates = enrich_incident_ai_explanation(
        inc_doc,
        llm_provider="gemini",
        fallback_provider="none",
        db=fake_db,
        orchestrator=orch,
    )

    assert updates["ai_explanation_status"] == "generated"
    assert updates["ai_explanation_provider"] == "gemini"
    assert "Gemini advisory" in updates["ai_explanation"]
    assert len(updates["ai_next_steps"]) > 10

    stored = fake_db["incidents"].doc
    assert stored["category"] == "game"
    assert stored["source"] == "rule"
    assert stored["matched_rule"] == "poki.com"
    assert stored["risk_score"] == 82
    assert stored["auto_response_status"] == "queued"


def test_enrich_incident_ai_explanation_fallback_and_failure_handling():
    inc_id = ObjectId()
    inc_doc = {
        "_id": inc_id,
        "category": "proxy_vpn",
        "source": "ai",
        "matched_rule": "ml_classifier",
        "app_name": "chrome.exe",
        "window_title": "Free VPN Proxy",
        "domain": "hide.me",
        "lab_code": "LAB-2",
        "risk_score": 76,
        "risk_factors": ["ml_classifier(+35)"],
        "ai_explanation": "Local ML flagged proxy_vpn.",
    }
    fake_db = _FakeDB(inc_doc)

    failing_gem = GeminiProvider(
        api_key="AIza_dummy",
        client_factory=lambda *a, **kw: (_ for _ in ()).throw(TimeoutError("timeout")),
    )
    failing_groq = GroqProvider(
        api_key="gsk_dummy",
        post_fn=lambda *a, **kw: SimpleNamespace(status_code=429, headers={}, json=lambda: {}),
    )
    orch = AIOrchestrator(
        primary_llm="gemini",
        fallback_llm="groq",
        gemini_provider=failing_gem,
        groq_provider=failing_groq,
    )

    fb_updates = enrich_incident_ai_explanation(
        inc_doc,
        llm_provider="gemini",
        fallback_provider="groq",
        db=fake_db,
        orchestrator=orch,
    )
    assert fb_updates["ai_explanation_status"] == "fallback"
    assert fb_updates["ai_explanation_provider"] == "local_fallback"
    assert fb_updates["ai_explanation"] == "Local ML flagged proxy_vpn."
    assert fb_updates["ai_next_steps_provider"] == "local_recommendations"

    class _BrokenOrch:
        def dispatch(self, *args, **kwargs):
            raise RuntimeError("unexpected failure")

    err_updates = enrich_incident_ai_explanation(
        inc_doc,
        llm_provider="gemini",
        db=fake_db,
        orchestrator=_BrokenOrch(),
    )
    assert err_updates["ai_explanation_status"] == "failed"
    assert err_updates["ai_explanation_provider"] == "none"


def test_incident_detail_template_separates_verified_detection_from_ai_advisory():
    app = create_app("testing")
    inc = {
        "_id": ObjectId(),
        "device_id": "SCS-TEST01",
        "lab_code": "LAB-1",
        "branch": "CSE",
        "section": "A",
        "category": "game",
        "matched_rule": "poki.com",
        "source": "rule",
        "app_name": "chrome.exe",
        "window_title": "Poki Games",
        "domain": "poki.com",
        "ml_confidence": 0.91,
        "risk_score": 85,
        "severity": "high",
        "status": "open",
        "assigned_to_name": "Prof. Sharma",
        "assignment_source": "timetable",
        "assignment_reason": "timetable match",
        "risk_factors": ["domain_rule:poki.com(+45)"],
        "ai_explanation": "AI explanation text for administrator.",
        "ai_next_steps": "Verify active lab session and issue a warning if unauthorized.",
        "ai_explanation_provider": "gemini",
        "ai_explanation_status": "generated",
        "auto_response_status": "closed",
        "reassignment_history": [],
        "created_at": datetime.now(timezone.utc),
    }

    with app.test_request_context("/incidents/test"):
        html = render_template(
            "incidents/detail.html",
            inc=inc,
            timeline=[],
            email_logs=[],
            commands=[],
            statuses=("open", "acknowledged", "resolved"),
            users=[],
            is_admin=True,
            current_user={"name": "Admin", "role": "super_admin"},
            error=None,
            message=None,
        )

    assert "Verified Detection &amp; Risk Analysis" in html
    assert "AI Explanation &amp; Recommended Next Steps" in html
    assert "Advisory Only" in html
    assert "AI explanation text for administrator." in html
    assert "Verify active lab session and issue a warning if unauthorized." in html
    assert "gemini" in html
    assert "generated" in html
