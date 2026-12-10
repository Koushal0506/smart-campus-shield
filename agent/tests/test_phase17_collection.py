"""Phase 17 tests: Windows activity collection, privacy sanitizer, idle/lock, merging, forbidden-API scan."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import psutil

from scs_agent.collector import win_sampler
from scs_agent.collector.collector import ActivityCollector
from scs_agent.collector.sanitizer import (
    CONTRACT_SAMPLE_FIELDS,
    MAX_WINDOW_TITLE_LEN,
    build_contract_sample,
    sanitize_url_and_domain,
    sanitize_window_title,
)


def test_privacy_sanitizer_and_contract_whitelist():
    """Sanitizer strips queries/fragments, trims titles <= 200 chars, and drops unknown fields."""
    dom, url = sanitize_url_and_domain(
        "https://docs.python.org/3/library/os.html?token=secret&q=abc#section-1"
    )
    assert dom == "docs.python.org"
    assert url == "https://docs.python.org/3/library/os.html"
    assert "?" not in url and "#" not in url

    # Non-HTTP schemes must not leak local file paths or internal browser pages.
    assert sanitize_url_and_domain("file:///C:/Users/student/passwords.txt") == (None, None)
    assert sanitize_url_and_domain("chrome://settings/passwords") == (None, None)

    long_title = "A   B\n\t" + ("X" * 250)
    clean_title = sanitize_window_title(long_title)
    assert len(clean_title) == MAX_WINDOW_TITLE_LEN
    assert "\n" not in clean_title and "\t" not in clean_title

    sample = build_contract_sample(
        {
            "timestamp": "2026-12-10T18:00:00Z",
            "app_name": "Chrome.EXE",
            "window_title": "Python Docs",
            "url": "https://docs.python.org/3/?secret=1#top",
            "interval_seconds": 10,
            "keystrokes": "should-never-exist",
            "clipboard": "should-never-exist",
            "screenshot": b"123",
        }
    )
    assert set(sample.keys()) == CONTRACT_SAMPLE_FIELDS
    assert sample["app_name"] == "chrome.exe"
    assert sample["domain"] == "docs.python.org"
    assert sample["url"] == "https://docs.python.org/3/"


def test_win_sampler_handles_errors_and_missing_windows(monkeypatch):
    """AccessDenied, NoSuchProcess, hwnd=0, and empty titles are handled without crashing."""
    monkeypatch.setattr(win_sampler.win32gui, "GetForegroundWindow", lambda: 0)
    assert win_sampler.get_foreground_activity() is None

    monkeypatch.setattr(win_sampler.win32gui, "GetForegroundWindow", lambda: 101)
    monkeypatch.setattr(win_sampler.win32gui, "GetWindowText", lambda hwnd: "")
    monkeypatch.setattr(win_sampler.win32process, "GetWindowThreadProcessId", lambda hwnd: (1, 9999))

    def _raise_access_denied(pid):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(win_sampler.psutil, "Process", _raise_access_denied)
    assert win_sampler.get_foreground_activity() is None

    mock_proc = MagicMock()
    mock_proc.name.return_value = "code.exe"
    monkeypatch.setattr(win_sampler.psutil, "Process", lambda pid: mock_proc)
    assert win_sampler.get_foreground_activity() == ("code.exe", "")


def test_idle_locked_skip_and_duration_merging_and_sleep_drop():
    """Collector skips idle/locked ticks, merges identical samples, and drops sleep gaps."""
    t = [datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)]
    mono = [100.0]
    locked = [False]
    idle = [0.0]
    fg = [("code.exe", "main.py - VS Code")]

    collector = ActivityCollector(
        sample_interval_seconds=10,
        now_fn=lambda: t[0],
        monotonic_fn=lambda: mono[0],
        locked_fn=lambda: locked[0],
        idle_fn=lambda: idle[0],
        foreground_fn=lambda: fg[0],
    )

    # Tick 1 & Tick 2: identical activity 10s apart -> merged into 1 sample with interval_seconds=20.
    s1 = collector.collect_once()
    assert s1 is not None and s1["interval_seconds"] == 10
    t[0] += timedelta(seconds=10)
    mono[0] += 10.0
    s2 = collector.collect_once()
    assert s2 is not None and s2["interval_seconds"] == 20
    assert collector.buffered_count() == 1

    # Locked session -> skipped.
    locked[0] = True
    t[0] += timedelta(seconds=10)
    mono[0] += 10.0
    assert collector.collect_once() is None

    # Idle > 300s -> skipped.
    locked[0] = False
    idle[0] = 350.0
    assert collector.collect_once() is None

    # Resume active after normal tick, then simulate 120s laptop sleep -> gap dropped.
    idle[0] = 0.0
    fg[0] = ("chrome.exe", "Python Docs")
    t[0] += timedelta(seconds=10)
    mono[0] += 10.0
    assert collector.collect_once() is not None

    t[0] += timedelta(seconds=120)
    mono[0] += 120.0
    assert collector.collect_once() is None  # Sleep gap dropped, not invented!


def test_batching_respects_100_limit_and_timestamp_order():
    """pop_batch returns at most 100 samples sorted by timestamp."""
    base = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    collector = ActivityCollector(
        now_fn=lambda: base,
        monotonic_fn=lambda: 10.0,
        locked_fn=lambda: False,
        idle_fn=lambda: 0.0,
        foreground_fn=lambda: ("code.exe", "file.py"),
    )
    for i in range(125):
        ts = (base + timedelta(seconds=(124 - i) * 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        collector._buffer.append(
            build_contract_sample(
                {
                    "timestamp": ts,
                    "app_name": "code.exe",
                    "window_title": f"Window {i}",
                    "interval_seconds": 10,
                }
            )
        )

    b1 = collector.pop_batch(100)
    assert len(b1) == 100
    assert b1 == sorted(b1, key=lambda s: s["timestamp"])
    b2 = collector.pop_batch(100)
    assert len(b2) == 25


def test_no_forbidden_surveillance_apis_in_agent_source():
    """Ensure no keylogging, screenshot, or clipboard APIs exist anywhere in scs_agent."""
    forbidden_tokens = (
        "SetWindowsHookEx",
        "GetAsyncKeyState",
        "GetKeyboardState",
        "ImageGrab",
        "OpenClipboard",
        "GetClipboardData",
        "pynput",
        "import keyboard",
        "import mss",
    )
    src_root = Path(__file__).resolve().parent.parent / "src" / "scs_agent"
    py_files = list(src_root.rglob("*.py"))
    assert len(py_files) > 0
    for path in py_files:
        text = path.read_text(encoding="utf-8")
        for token in forbidden_tokens:
            assert token not in text, f"Forbidden token {token!r} found in {path}"
