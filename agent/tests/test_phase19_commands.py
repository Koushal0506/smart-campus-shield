"""Phase 19 tests: 6 whitelisted commands, duplicate protection, protected processes, lock/expiry, emergency unlock."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import psutil

from scs_agent.commands.executor import CommandExecutor
from scs_agent.commands.state_store import CommandStateStore
from scs_agent.config.store import hash_emergency_password
from scs_agent.ui.lock_overlay import EmergencyUnlockGuard


def _make_executor(tmp_path, *, process_iter_fn=None):
    store = CommandStateStore(tmp_path / "command_state.json", max_commands=50, max_domains=5)
    reports: list[tuple[str, str, str]] = []
    warns: list[tuple[str, str]] = []
    locks: list[tuple[datetime, str]] = []
    unlocks: list[bool] = []

    executor = CommandExecutor(
        state_store=store,
        report_result_fn=lambda cid, st, det: reports.append((cid, st, det)),
        show_warn_fn=lambda msg, snd: warns.append((msg, snd)),
        show_lock_fn=lambda exp, rsn: locks.append((exp, rsn)),
        hide_lock_fn=lambda: unlocks.append(True),
        current_username_fn=lambda: "student01",
        process_iter_fn=process_iter_fn or (lambda attrs: []),
    )
    return executor, store, reports, warns, locks, unlocks


def test_all_six_commands_and_duplicate_protection(tmp_path):
    """Execute all 6 commands once and verify duplicate command_id re-reports without re-running."""
    fake_proc = MagicMock()
    fake_proc.info = {"pid": 99999, "name": "notepad.exe", "username": "LAB\\student01"}

    executor, store, reports, warns, locks, unlocks = _make_executor(
        tmp_path, process_iter_fn=lambda attrs: [fake_proc]
    )

    executor.handle_commands(
        [
            {"command_id": "c1", "type": "warn", "params": {"message": "Close games."}},
            {"command_id": "c2", "type": "kill_process", "params": {"process_name": "notepad.exe"}},
            {"command_id": "c3", "type": "lock", "params": {"duration_minutes": 10}},
            {"command_id": "c4", "type": "unlock", "params": {}},
            {"command_id": "c5", "type": "block_domain", "params": {"domain": "example.com"}},
            {"command_id": "c6", "type": "unblock_domain", "params": {"domain": "example.com"}},
        ]
    )
    assert [r[1] for r in reports] == ["done"] * 6
    assert warns == [("Close games.", "Lab Faculty / Admin")]
    fake_proc.terminate.assert_called_once()
    assert len(locks) == 1
    assert len(unlocks) == 1
    assert store.get_blocked_domains() == []

    # Duplicate c1 & c2 must NOT re-show warn or re-terminate process, but MUST re-report!
    executor.handle_commands(
        [
            {"command_id": "c1", "type": "warn", "params": {"message": "Close games."}},
            {"command_id": "c2", "type": "kill_process", "params": {"process_name": "notepad.exe"}},
        ]
    )
    assert len(warns) == 1
    assert fake_proc.terminate.call_count == 1
    assert len(reports) == 8
    assert reports[-2][0] == "c1" and reports[-1][0] == "c2"


def test_unknown_command_protected_process_and_injection_rejection(tmp_path):
    """Reject unknown commands, protected processes, AccessDenied, and injection payloads."""
    denied_proc = MagicMock()
    denied_proc.info = {"pid": 88888, "name": "game.exe", "username": "student01"}
    denied_proc.terminate.side_effect = psutil.AccessDenied(88888)

    executor, _, reports, _, _, _ = _make_executor(
        tmp_path, process_iter_fn=lambda attrs: [denied_proc]
    )

    executor.handle_commands(
        [
            {"command_id": "u1", "type": "run_shell", "params": {"cmd": "whoami"}},
            {"command_id": "p1", "type": "kill_process", "params": {"process_name": "explorer.exe"}},
            {"command_id": "p2", "type": "kill_process", "params": {"process_name": "msmpeng.exe"}},
            {"command_id": "p3", "type": "kill_process", "params": {"process_name": "C:\\Windows\\notepad.exe"}},
            {"command_id": "p4", "type": "kill_process", "params": {"process_name": "*.exe"}},
            {"command_id": "p5", "type": "kill_process", "params": {"process_name": "notepad.exe;whoami"}},
            {"command_id": "p6", "type": "kill_process", "params": {"process_name": "game.exe"}},
            {"command_id": "l1", "type": "lock", "params": {"duration_minutes": 999}},
            {"command_id": "w1", "type": "warn", "params": {"message": "X" * 201}},
            {"command_id": "d1", "type": "block_domain", "params": {"domain": "https://evil.com/path"}},
        ]
    )
    assert all(r[1] == "failed" for r in reports)
    assert reports[0] == ("u1", "failed", "unsupported command")
    assert "protected" in reports[1][2].lower()
    assert "protected" in reports[2][2].lower()
    assert "access denied" in reports[6][2].lower()


def test_lock_persistence_expiry_and_domain_limit(tmp_path):
    """Lock persists across reopen until expiry, then clears automatically; domain blocklist is bounded."""
    state_path = tmp_path / "command_state.json"
    store = CommandStateStore(state_path, max_domains=10)
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    store.set_lock(future, "Test lock")

    reopened = CommandStateStore(state_path, max_domains=10)
    active = reopened.get_active_lock()
    assert active is not None and active["reason"] == "Test lock"

    # Past expiry -> clears automatically.
    expired_check = reopened.get_active_lock(now=future + timedelta(seconds=1))
    assert expired_check is None
    assert reopened.get_active_lock() is None

    # Deduplication & max_domains enforcement.
    for i in range(10):
        ok, _ = reopened.add_blocked_domain(f"site{i}.example.com")
        assert ok is True
    ok_dup, _ = reopened.add_blocked_domain("SITE0.EXAMPLE.COM")
    assert ok_dup is True
    assert len(reopened.get_blocked_domains()) == 10
    ok_over, _ = reopened.add_blocked_domain("overflow.example.com")
    assert ok_over is False


def test_emergency_unlock_scrypt_and_attempt_limiting():
    """Emergency unlock verifies scrypt hash and enforces 5-attempt cooldown."""
    pw = "Emergency!Unlock2026"
    pw_hash = hash_emergency_password(pw)
    now = [datetime(2026, 12, 10, 18, 0, 0, tzinfo=timezone.utc)]
    guard = EmergencyUnlockGuard(
        pw_hash, max_attempts=5, cooldown_seconds=60, now_fn=lambda: now[0]
    )

    for _ in range(4):
        ok, msg = guard.try_unlock("Wrong!Pass2026")
        assert ok is False and "remaining" in msg
    ok, msg = guard.try_unlock("Wrong!Pass2026")
    assert ok is False and "Locked for 60s" in msg

    # Even correct password is blocked during cooldown.
    ok_during_cd, msg_cd = guard.try_unlock(pw)
    assert ok_during_cd is False and "Try again in" in msg_cd

    # After cooldown expires, correct password succeeds.
    now[0] += timedelta(seconds=61)
    ok_after, _ = guard.try_unlock(pw)
    assert ok_after is True
