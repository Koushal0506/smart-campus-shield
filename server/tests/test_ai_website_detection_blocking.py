"""Phase 10 End-to-End Tests: Real AI Website Detection & Automatic Domain Blocking."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.ai.classifier import train_classifier
from app.ai.title_analyzer import analyze_title_and_domain
from app.services.dashboard_service import get_ai_agent_telemetry
from app.services.detection_service import (
    add_lab_whitelist,
    add_restricted_domain,
    process_activity_batch,
    update_detection_settings,
)
from app.services.email_service import build_incident_email_bodies


def _seed_student_device_and_faculty(db, *, device_id: str, lab_code: str, branch: str, section: str) -> None:
    now = datetime.now(timezone.utc)
    db["labs"].update_one(
        {"lab_code": lab_code},
        {
            "$setOnInsert": {
                "lab_code": lab_code,
                "name": f"Lab {lab_code}",
                "branch": branch,
                "section": section,
                "created_at": now,
            }
        },
        upsert=True,
    )
    db["users"].update_one(
        {"email": "faculty.test@college.edu"},
        {
            "$setOnInsert": {
                "email": "faculty.test@college.edu",
                "full_name": "Test Faculty",
                "role": "faculty",
                "is_active": True,
                "assigned_labs": [lab_code],
                "branch": branch,
                "section": section,
                "created_at": now,
            }
        },
        upsert=True,
    )
    db["devices"].update_one(
        {"device_id": device_id},
        {
            "$set": {
                "device_id": device_id,
                "hostname": f"PC-{device_id}",
                "lab_code": lab_code,
                "branch": branch,
                "section": section,
                "is_active": True,
                "status": "active",
                "tamper_status": "ok",
                "last_seen": now,
            }
        },
        upsert=True,
    )


def test_scenario_a_restricted_gaming_website_and_ai_auto_block(db_or_skip) -> None:
    """TEST A: Known & AI-classified gaming domains trigger block_domain, incident, IST email body, and dashboard telemetry."""
    db = db_or_skip
    _seed_student_device_and_faculty(db, device_id="DEV-TEST-A", lab_code="LAB-A", branch="CSE", section="CS-1")
    train_classifier(db=db)
    add_restricted_domain("poki.com", "game", db=db)

    now = datetime.now(timezone.utc)
    known_sample = {
        "device_id": "DEV-TEST-A",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Poki - Free Online Games",
        "domain": "poki.com",
        "url": "https://poki.com/en/g/subway-surfers",
        "timestamp": now,
    }
    incidents = process_activity_batch([known_sample], db=db)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["domain"] == "poki.com"
    assert inc["block_status"] in {"auto_blocked", "queued", "enforced"}
    assert inc.get("block_command_id")

    cmds = list(db["commands"].find({"device_id": "DEV-TEST-A", "type": "block_domain"}))
    assert any(c.get("params", {}).get("domain") == "poki.com" for c in cmds)

    # Now test newly discovered gaming website classified by AI on a fresh device
    _seed_student_device_and_faculty(db, device_id="DEV-TEST-A2", lab_code="LAB-A", branch="CSE", section="CS-1")
    update_detection_settings({"ai_confidence_threshold": 0.55}, db=db)
    ai_sample = {
        "device_id": "DEV-TEST-A2",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Play Free Online Arcade & Racing Games Now",
        "domain": "arcadeblast-games.example",
        "url": "https://arcadeblast-games.example/play",
        "timestamp": now,
    }
    ai_incidents = process_activity_batch([ai_sample], db=db)
    assert len(ai_incidents) == 1
    ai_inc = ai_incidents[0]
    assert ai_inc["domain"] == "arcadeblast-games.example"

    # Verify domain was persisted into restricted_domains with source='ai'
    saved_rule = db["restricted_domains"].find_one({"domain": "arcadeblast-games.example"})
    assert saved_rule is not None
    assert saved_rule.get("source") == "ai"
    assert saved_rule.get("enabled") is True

    # Verify IST email formatting & confidence/enforcement fields
    _, text_body, html_body = build_incident_email_bodies(ai_inc)
    assert "IST" in text_body
    assert "Enforcement Status" in text_body
    assert "AI Confidence" in html_body

    # Verify Admin Dashboard telemetry includes recent_blocked_websites
    telemetry = get_ai_agent_telemetry(db=db)
    recent_domains = [r.get("domain") for r in telemetry.get("recent_blocked_websites", [])]
    assert "poki.com" in recent_domains


def test_scenario_b_educational_website_allowed(db_or_skip) -> None:
    """TEST B: Educational website is allowed with no block command and no incident."""
    db = db_or_skip
    _seed_student_device_and_faculty(db, device_id="DEV-TEST-B", lab_code="LAB-B", branch="CSE", section="CS-2")
    train_classifier(db=db)

    sample = {
        "device_id": "DEV-TEST-B",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "3.12 Documentation - Python Docs Tutorial",
        "domain": "docs.python.org",
        "url": "https://docs.python.org/3/tutorial/",
        "timestamp": datetime.now(timezone.utc),
    }
    incidents = process_activity_batch([sample], db=db)
    assert incidents == []
    assert db["commands"].count_documents({"device_id": "DEV-TEST-B", "type": "block_domain"}) == 0


def test_scenario_c_google_search_for_online_games_not_blocked(db_or_skip) -> None:
    """TEST C: Searching 'online games' on Google must NOT block google.com or create an incident."""
    db = db_or_skip
    _seed_student_device_and_faculty(db, device_id="DEV-TEST-C", lab_code="LAB-C", branch="IT", section="IT-1")
    train_classifier(db=db)

    analysis = analyze_title_and_domain(
        app_name="chrome.exe",
        window_title="online games - Google Search",
        domain="www.google.com",
    )
    assert analysis["label"] == "safe"
    assert analysis["needs_review"] is False

    sample = {
        "device_id": "DEV-TEST-C",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "online games - Google Search",
        "domain": "www.google.com",
        "url": "https://www.google.com/search?q=online+games",
        "timestamp": datetime.now(timezone.utc),
    }
    incidents = process_activity_batch([sample], db=db)
    assert incidents == []
    assert db["commands"].count_documents({"device_id": "DEV-TEST-C", "type": "block_domain"}) == 0
    assert db["restricted_domains"].find_one({"domain": "www.google.com"}) is None


def test_scenario_d_whitelisted_educational_gaming_domain_allowed(db_or_skip) -> None:
    """TEST D: Admin-approved lab whitelist takes priority over restricted rules and AI."""
    db = db_or_skip
    _seed_student_device_and_faculty(db, device_id="DEV-TEST-D", lab_code="LAB-D", branch="CSE", section="CS-1")
    add_restricted_domain("scratch.mit.edu", "game", db=db)
    add_lab_whitelist("LAB-D", "domain", "scratch.mit.edu", "Python & Logic Lab", db=db)

    sample = {
        "device_id": "DEV-TEST-D",
        "lab_code": "LAB-D",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Scratch - Imagine, Program, Share Games",
        "domain": "scratch.mit.edu",
        "url": "https://scratch.mit.edu/projects/123/",
        "timestamp": datetime.now(timezone.utc),
    }
    incidents = process_activity_batch([sample], db=db)
    assert incidents == []
    assert db["commands"].count_documents({"device_id": "DEV-TEST-D", "type": "block_domain"}) == 0


def test_scenario_e_unknown_domain_never_permanently_blocked(db_or_skip) -> None:
    """TEST E: Unknown/uncertain domain does not trigger permanent auto-block."""
    db = db_or_skip
    _seed_student_device_and_faculty(db, device_id="DEV-TEST-E", lab_code="LAB-E", branch="CSE", section="CS-1")
    train_classifier(db=db)
    update_detection_settings({"category_policies": {"unknown": "review", "game": "block"}}, db=db)

    sample = {
        "device_id": "DEV-TEST-E",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Home",
        "domain": "obscure-internal-portal.example",
        "url": "https://obscure-internal-portal.example/",
        "timestamp": datetime.now(timezone.utc),
    }
    incidents = process_activity_batch([sample], db=db)
    assert db["restricted_domains"].find_one({"domain": "obscure-internal-portal.example", "enabled": True}) is None
    assert db["commands"].count_documents({"device_id": "DEV-TEST-E", "type": "block_domain"}) == 0


def test_scenario_g_multiple_devices_isolated_and_synced(db_or_skip) -> None:
    """TEST G: Multiple devices maintain separate incidents and synchronized block_domain commands."""
    db = db_or_skip
    _seed_student_device_and_faculty(db, device_id="DEV-MULTI-1", lab_code="LAB-M", branch="CSE", section="CS-1")
    _seed_student_device_and_faculty(db, device_id="DEV-MULTI-2", lab_code="LAB-M", branch="CSE", section="CS-2")
    add_restricted_domain("krunker.io", "game", db=db)

    now = datetime.now(timezone.utc)
    s1 = {
        "device_id": "DEV-MULTI-1",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Krunker.io",
        "domain": "krunker.io",
        "url": "https://krunker.io/",
        "timestamp": now,
    }
    s2 = {
        "device_id": "DEV-MULTI-2",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Python Docs",
        "domain": "docs.python.org",
        "url": "https://docs.python.org/",
        "timestamp": now,
    }
    incidents = process_activity_batch([s1, s2], db=db)
    assert len(incidents) == 1
    assert incidents[0]["device_id"] == "DEV-MULTI-1"
    assert db["commands"].count_documents({"device_id": "DEV-MULTI-1", "type": "block_domain", "params.domain": "krunker.io"}) == 1
    assert db["commands"].count_documents({"device_id": "DEV-MULTI-2", "type": "block_domain"}) == 0
