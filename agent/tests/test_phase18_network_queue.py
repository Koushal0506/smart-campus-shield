"""Phase 18 tests: Contract v2 API client, backoff, 401/429/5xx, DPAPI SQLite queue, shutdown flush."""

from __future__ import annotations

import random
from unittest.mock import MagicMock
import requests

from scs_agent.collector.collector import ActivityCollector
from scs_agent.network.api_client import (
    AgentApiClient,
    compute_backoff_seconds,
    parse_retry_after,
)
from scs_agent.network.offline_queue import OfflineQueue
from scs_agent.network.workers import AgentWorkers


def _mock_response(status_code: int, payload: dict, headers: dict | None = None) -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.content = b"1"
    resp.json.return_value = payload
    resp.headers = headers or {}
    return resp


def test_exponential_backoff_jitter_cap_and_retry_after():
    """Backoff grows exponentially with jitter and respects the cap; Retry-After is clamped."""
    rng = random.Random(42)
    d0 = compute_backoff_seconds(0, base=2.0, cap=30.0, rng=rng)
    d2 = compute_backoff_seconds(2, base=2.0, cap=30.0, rng=rng)
    d10 = compute_backoff_seconds(10, base=2.0, cap=30.0, rng=rng)
    assert 2.0 <= d0 <= 2.5
    assert 8.0 <= d2 <= 10.0
    assert d10 <= 30.0

    assert parse_retry_after("15") == 15.0
    assert parse_retry_after("9999") == 300.0
    assert parse_retry_after("invalid", default_seconds=7.0) == 7.0


def test_api_client_contract_headers_tls_and_status_codes():
    """Verify Contract v2 headers, TLS verification, and 200/401/429/500/400/timeout behavior."""
    mock_session = MagicMock(spec=requests.Session)
    client = AgentApiClient(
        server_url="https://shield.college.edu",
        device_id="SCS-DEV01",
        api_key="secret_api_key_value",
        session=mock_session,
    )
    assert mock_session.verify is True

    # 200 Heartbeat
    mock_session.request.return_value = _mock_response(
        200,
        {
            "ok": True,
            "server_time": "2026-12-10T18:00:00Z",
            "settings": {"sample_interval_seconds": 10, "command_poll_seconds": 5, "notice_text": "OK"},
        },
    )
    r_ok = client.send_heartbeat(
        hostname="PC1", ip_address="10.0.0.5", username="stu1", agent_version="0.1.0"
    )
    assert r_ok.ok is True
    call_kwargs = mock_session.request.call_args.kwargs
    assert call_kwargs["headers"]["X-Device-Id"] == "SCS-DEV01"
    assert call_kwargs["headers"]["X-Api-Key"] == "secret_api_key_value"
    assert call_kwargs["timeout"] == (5.0, 10.0)

    # 401 Credential Rejection
    mock_session.request.return_value = _mock_response(401, {"ok": False, "error": "Invalid key"})
    r_401 = client.send_activity([])
    assert r_401.auth_rejected is True and r_401.retryable is False

    # 429 Retry-After
    mock_session.request.return_value = _mock_response(
        429, {"ok": False, "error": "Slow down"}, headers={"Retry-After": "12"}
    )
    r_429 = client.poll_commands()
    assert r_429.retryable is True and r_429.retry_after_seconds == 12.0

    # 500 Retryable
    mock_session.request.return_value = _mock_response(500, {"ok": False, "error": "Boom"})
    assert client.send_activity([]).retryable is True

    # 400 Non-retryable
    mock_session.request.return_value = _mock_response(400, {"ok": False, "error": "Bad"})
    assert client.send_activity([]).retryable is False

    # Timeout Retryable
    mock_session.request.side_effect = requests.Timeout("timed out")
    assert client.poll_commands().retryable is True


def test_offline_queue_fifo_encryption_limit_reboot_and_corruption_recovery(tmp_path):
    """Queue persists FIFO across reopen, encrypts via DPAPI, enforces max_size, and recovers."""
    db_path = tmp_path / "queue.db"
    q = OfflineQueue(db_path, max_size=3)

    samples = [
        {"timestamp": f"2026-12-10T18:00:{i:02d}Z", "app_name": "code.exe", "window_title": f"SecretTitle-{i}"}
        for i in range(5)
    ]
    q.enqueue(samples)
    assert q.size() == 3
    assert q.dropped_count() == 2  # Oldest 2 dropped cleanly

    # DPAPI encryption at rest: raw SQLite file must not contain plaintext window titles.
    raw_db = db_path.read_bytes()
    assert b"SecretTitle-4" not in raw_db

    # Reopen (simulates reboot recovery) -> FIFO order preserved (2, 3, 4).
    q_reopened = OfflineQueue(db_path, max_size=3)
    assert q_reopened.dropped_count() == 2
    batch = q_reopened.peek_batch(100)
    assert [item["window_title"] for _, item in batch] == [
        "SecretTitle-2",
        "SecretTitle-3",
        "SecretTitle-4",
    ]
    q_reopened.ack_delete([rid for rid, _ in batch[:2]])
    assert q_reopened.size() == 1

    # Corrupt DB file -> recovers cleanly without crashing.
    db_path.write_bytes(b"NOT A SQLITE DATABASE GARBAGE")
    q_recovered = OfflineQueue(db_path, max_size=3)
    assert q_recovered.size() == 0


def test_workers_401_preserves_queue_and_shutdown_flushes_without_loss(tmp_path):
    """401 pauses uploads preserving queue; workers.stop() flushes collector buffer to disk."""
    db_path = tmp_path / "queue.db"
    q = OfflineQueue(db_path, max_size=100)
    collector = ActivityCollector(
        locked_fn=lambda: False,
        idle_fn=lambda: 0.0,
        foreground_fn=lambda: ("code.exe", "UnsentWork.py"),
    )
    s = collector.collect_once()
    assert s is not None
    assert collector.buffered_count() == 1

    mock_session = MagicMock(spec=requests.Session)
    mock_session.request.return_value = _mock_response(401, {"ok": False, "error": "Unauthorized"})
    client = AgentApiClient(
        server_url="http://127.0.0.1:5000",
        device_id="SCS-TEST",
        api_key="test_key_1234567890",
        session=mock_session,
    )

    auth_errors: list[str] = []
    workers = AgentWorkers(
        api_client=client,
        collector=collector,
        offline_queue=q,
        on_auth_rejected=lambda msg: auth_errors.append(msg),
    )

    # Simulate 401 handler and shutdown flush.
    workers._handle_401("Invalid credentials")
    assert len(auth_errors) == 1
    assert workers._auth_pause_event.is_set()

    workers.stop()
    assert collector.buffered_count() == 0
    assert q.size() == 1
    replayed = q.peek_batch(10)
    assert replayed[0][1]["window_title"] == "UnsentWork.py"
