"""Phase 21 tests: SHA-256 integrity, event rate limiting, extension_inactive, DNR rules, watchdog."""

from __future__ import annotations

import json
from pathlib import Path

from scs_agent.config.store import (
    AgentConfig,
    generate_bridge_token,
    hash_emergency_password,
    record_consent,
    save_config,
)
from scs_agent.integrity.monitor import (
    TamperMonitor,
    build_integrity_manifest,
    verify_integrity_manifest,
)
from scs_agent.utils.watchdog import (
    mark_intentional_exit,
    run_watchdog_loop,
    should_restart_after_exit,
)


def test_sha256_integrity_mismatch_and_insufficient_evidence(tmp_path):
    """Missing manifest produces no false tamper claims; modified file is detected."""
    target_file = tmp_path / "agent_core.py"
    target_file.write_text("print('clean')\n", encoding="utf-8")
    manifest_path = tmp_path / "integrity_manifest.json"

    # Insufficient evidence (no manifest) -> no false positive
    assert verify_integrity_manifest(tmp_path, manifest_path) == []

    manifest = build_integrity_manifest(tmp_path, ["agent_core.py"])
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert verify_integrity_manifest(tmp_path, manifest_path) == []

    # Modify tracked file -> mismatch reported
    target_file.write_text("print('tampered')\n", encoding="utf-8")
    mismatches = verify_integrity_manifest(tmp_path, manifest_path)
    assert mismatches == ["modified:agent_core.py"]


def test_tamper_event_deduplication_rate_limiting_and_extension_inactive(tmp_path):
    """Repeated tamper reasons are rate-limited; Chrome without bridge emits extension_inactive."""
    now = [100.0]
    events: list[tuple[str, str]] = []
    cfg_path = tmp_path / "config.dpapi"
    cfg_path.write_text("present", encoding="utf-8")

    monitor = TamperMonitor(
        emit_event_fn=lambda etype, detail: events.append((etype, detail)),
        config_path=cfg_path,
        bridge_last_seen_fn=lambda: 0.0,  # never contacted
        chrome_running_fn=lambda: True,
        monotonic_fn=lambda: now[0],
        cooldown_seconds=300.0,
        extension_inactive_seconds=90.0,
    )

    # At t=100 (0s elapsed since start) -> not yet inactive
    assert monitor.check_once() == []
    assert events == []

    # At t=200 (100s >= 90s) -> emits extension_inactive once
    now[0] = 200.0
    assert monitor.check_once() == ["extension_inactive"]
    assert len(events) == 1
    assert "extension_inactive" in events[0][1]

    # At t=250 (within 300s cooldown) -> deduplicated / rate-limited
    now[0] = 250.0
    assert monitor.check_once() == []
    assert len(events) == 1

    # At t=510 (past 300s cooldown) -> emits again
    now[0] = 510.0
    assert monitor.check_once() == ["extension_inactive"]
    assert len(events) == 2


def test_dnr_extension_uses_request_domains_and_blocked_page():
    """Extension uses requestDomains (exact + subdomains, no lookalikes) and redirects to blocked.html."""
    ext_dir = Path(__file__).resolve().parent.parent / "extension"
    assert (ext_dir / "blocked.html").exists()
    assert (ext_dir / "blocked.js").exists()

    sw = (ext_dir / "service_worker.js").read_text(encoding="utf-8")
    assert "requestDomains: [dom]" in sw
    assert 'resourceTypes: ["main_frame"]' in sw
    assert "/blocked.html?domain=" in sw
    assert 'type: "redirect"' in sw

    blocked_html = (ext_dir / "blocked.html").read_text(encoding="utf-8")
    assert "Website Restricted by College Policy" in blocked_html
    assert "https://" not in blocked_html and "http://" not in blocked_html


def test_watchdog_restart_vs_intentional_exit(tmp_path):
    """Watchdog restarts only after unexpected exit with consent, never after intentional Exit."""
    app_dir = tmp_path / "agent_data"
    app_dir.mkdir()
    cfg_path = app_dir / "config.dpapi"

    # Without config/consent -> must NOT restart
    allow, _ = should_restart_after_exit(app_dir)
    assert allow is False

    cfg = AgentConfig(
        server_url="http://127.0.0.1:5000",
        device_id="SCS-WD01",
        api_key="watchdog_test_key_123456",
        emergency_password_hash=hash_emergency_password("Watchdog!Pass2026"),
        bridge_port=47821,
        bridge_token=generate_bridge_token(),
    )
    record_consent(cfg)
    save_config(cfg, cfg_path)

    # Unexpected exit (no intentional_exit.flag) -> restarts
    allow_unexp, _ = should_restart_after_exit(app_dir)
    assert allow_unexp is True

    # Intentional exit -> must NOT restart, and consumes flag
    mark_intentional_exit(app_dir)
    spawns = [0]

    def _fake_spawn() -> int:
        spawns[0] += 1
        mark_intentional_exit(app_dir)
        return 0

    rc = run_watchdog_loop(app_dir=app_dir, spawn_fn=_fake_spawn, max_restarts=3)
    assert rc == 0
    assert spawns[0] == 1  # Ran once and did NOT restart after intentional exit
