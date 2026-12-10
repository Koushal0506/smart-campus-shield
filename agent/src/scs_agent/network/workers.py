"""Background worker threads for heartbeat, activity upload, and command polling."""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Optional

from scs_agent import __version__
from scs_agent.collector.collector import ActivityCollector
from scs_agent.collector.win_sampler import get_host_metadata
from scs_agent.network.api_client import AgentApiClient, compute_backoff_seconds
from scs_agent.network.offline_queue import OfflineQueue
from scs_agent.ui.tray import AgentState

_LOGGER = logging.getLogger("scs_agent.workers")


class AgentWorkers:
    """Coordinate heartbeat, activity upload, and command polling threads cleanly."""

    def __init__(
        self,
        *,
        api_client: AgentApiClient,
        collector: ActivityCollector,
        offline_queue: OfflineQueue,
        on_state_change: Optional[Callable[[AgentState], None]] = None,
        on_auth_rejected: Optional[Callable[[str], None]] = None,
        on_commands_received: Optional[Callable[[list[dict[str, Any]]], None]] = None,
        on_notice_updated: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.api_client = api_client
        self.collector = collector
        self.offline_queue = offline_queue
        self._on_state_change = on_state_change
        self._on_auth_rejected = on_auth_rejected
        self._on_commands_received = on_commands_received
        self._on_notice_updated = on_notice_updated

        self._stop_event = threading.Event()
        self._auth_pause_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._settings_lock = threading.Lock()
        self.sample_interval_seconds = 10
        self.command_poll_seconds = 5
        self.notice_text = ""
        self.last_heartbeat_ok_mono = 0.0

    def _set_state(self, state: AgentState) -> None:
        if self._on_state_change is not None:
            self._on_state_change(state)

    def _handle_401(self, err: str) -> None:
        if not self._auth_pause_event.is_set():
            self._auth_pause_event.set()
            _LOGGER.error("Server rejected device credentials (401): %s. Uploads paused.", err)
            self._set_state(AgentState.STOPPED)
            if self._on_auth_rejected is not None:
                self._on_auth_rejected(err)

    def resume_after_credential_update(self) -> None:
        """Clear 401 pause flag after user updates device credentials."""
        self._auth_pause_event.clear()
        self._set_state(AgentState.CONNECTING)

    def _heartbeat_loop(self) -> None:
        attempt = 0
        while not self._stop_event.is_set():
            if self._auth_pause_event.is_set():
                self._stop_event.wait(2.0)
                continue

            meta = get_host_metadata()
            resp = self.api_client.send_heartbeat(
                hostname=meta["hostname"],
                ip_address=meta["ip_address"],
                username=meta["username"],
                agent_version=__version__,
            )
            if resp.ok:
                attempt = 0
                import time as _time
                self.last_heartbeat_ok_mono = _time.monotonic()
                self._set_state(AgentState.CONNECTED)
                settings = resp.data.get("settings") or {}
                with self._settings_lock:
                    if isinstance(settings.get("sample_interval_seconds"), int):
                        self.sample_interval_seconds = max(5, min(60, settings["sample_interval_seconds"]))
                    if isinstance(settings.get("command_poll_seconds"), int):
                        self.command_poll_seconds = max(3, min(60, settings["command_poll_seconds"]))
                    if isinstance(settings.get("notice_text"), str) and settings["notice_text"].strip():
                        self.notice_text = settings["notice_text"].strip()
                        if self._on_notice_updated is not None:
                            self._on_notice_updated(self.notice_text)
                wait_s = float(self.sample_interval_seconds)
            elif resp.auth_rejected:
                self._handle_401(resp.error)
                wait_s = 5.0
            elif resp.status_code == 429:
                self._set_state(AgentState.OFFLINE)
                wait_s = resp.retry_after_seconds
            elif resp.retryable:
                self._set_state(AgentState.OFFLINE)
                wait_s = compute_backoff_seconds(attempt)
                attempt += 1
            else:
                _LOGGER.warning("Heartbeat rejected (%s): %s", resp.status_code, resp.error)
                wait_s = float(self.sample_interval_seconds)

            self._stop_event.wait(wait_s)

    def _activity_loop(self) -> None:
        attempt = 0
        while not self._stop_event.is_set():
            # Always persist newly collected samples to disk first so nothing is lost on shutdown/outage.
            fresh = self.collector.pop_batch(100)
            if fresh:
                self.offline_queue.enqueue(fresh)

            if self._auth_pause_event.is_set():
                self._stop_event.wait(2.0)
                continue

            queued = self.offline_queue.peek_batch(100)
            if not queued:
                self._stop_event.wait(float(self.sample_interval_seconds))
                continue

            row_ids = [rid for rid, _ in queued]
            samples = [sample for _, sample in queued]
            resp = self.api_client.send_activity(samples)

            if resp.ok:
                attempt = 0
                self.offline_queue.ack_delete(row_ids)
                # If more backlog remains, flush immediately on next tick; otherwise wait interval.
                wait_s = 0.5 if self.offline_queue.size() > 0 else float(self.sample_interval_seconds)
            elif resp.auth_rejected:
                self._handle_401(resp.error)
                wait_s = 5.0
            elif resp.status_code == 429:
                wait_s = resp.retry_after_seconds
            elif resp.retryable:
                wait_s = compute_backoff_seconds(attempt)
                attempt += 1
            else:
                # Non-retryable 4xx (e.g., malformed batch) — drop bad batch so queue isn't wedged.
                _LOGGER.error(
                    "Activity batch rejected with non-retryable HTTP %s: %s",
                    resp.status_code,
                    resp.error,
                )
                self.offline_queue.ack_delete(row_ids)
                wait_s = float(self.sample_interval_seconds)

            self._stop_event.wait(wait_s)

    def _command_poll_loop(self) -> None:
        attempt = 0
        while not self._stop_event.is_set():
            if self._auth_pause_event.is_set():
                self._stop_event.wait(2.0)
                continue

            resp = self.api_client.poll_commands()
            if resp.ok:
                attempt = 0
                cmds = resp.data.get("commands") or []
                if cmds and self._on_commands_received is not None:
                    self._on_commands_received(cmds)
                wait_s = float(self.command_poll_seconds)
            elif resp.auth_rejected:
                self._handle_401(resp.error)
                wait_s = 5.0
            elif resp.status_code == 429:
                wait_s = resp.retry_after_seconds
            elif resp.retryable:
                wait_s = compute_backoff_seconds(attempt)
                attempt += 1
            else:
                wait_s = float(self.command_poll_seconds)

            self._stop_event.wait(wait_s)

    def start(self) -> None:
        self._stop_event.clear()
        self._set_state(AgentState.CONNECTING)
        try:
            self.api_client.send_event(
                event_type="agent_started",
                detail="Smart Campus Shield Windows Agent started.",
            )
        except Exception as exc:
            _LOGGER.debug("Startup event skipped: %s", exc)

        targets = (
            ("scs-heartbeat", self._heartbeat_loop),
            ("scs-uploader", self._activity_loop),
            ("scs-cmd-poll", self._command_poll_loop),
        )
        self._threads = [
            threading.Thread(target=fn, name=name, daemon=True) for name, fn in targets
        ]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        """Stop workers cleanly and flush any in-memory samples to the disk queue."""
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()

        # Flush remaining collector buffer so shutdown never loses collected samples.
        while True:
            rem = self.collector.pop_batch(100)
            if not rem:
                break
            self.offline_queue.enqueue(rem)

        try:
            self.api_client.send_event(
                event_type="agent_stopping",
                detail="Smart Campus Shield Windows Agent stopping.",
            )
        except Exception:
            pass
