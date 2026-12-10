"""ActivityCollector: 10s sampling, idle/lock skip, gap detection, merging, and batching."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import logging
import threading
import time
from typing import Any, Callable, Optional

from scs_agent.collector.sanitizer import build_contract_sample
from scs_agent.collector.win_sampler import (
    get_foreground_activity,
    get_idle_seconds,
    is_session_locked,
)

_LOGGER = logging.getLogger("scs_agent.collector")

DEFAULT_SAMPLE_INTERVAL_SECONDS = 10
DEFAULT_IDLE_THRESHOLD_SECONDS = 300  # 5 minutes
MAX_BATCH_SIZE = 100
MAX_MERGED_INTERVAL_SECONDS = 300
MAX_VALID_GAP_SECONDS = 60  # Larger monotonic jump implies sleep/suspend.
MAX_CLOCK_DRIFT_SECONDS = 30  # Wall-clock vs monotonic divergence threshold.


class ActivityCollector:
    """Periodic Windows activity sampler with privacy sanitization and batch buffering."""

    def __init__(
        self,
        *,
        sample_interval_seconds: int = DEFAULT_SAMPLE_INTERVAL_SECONDS,
        idle_threshold_seconds: int = DEFAULT_IDLE_THRESHOLD_SECONDS,
        max_buffer_size: int = 1000,
        browser_context_fn: Optional[Callable[[str], tuple[Optional[str], Optional[str]]]] = None,
        now_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        monotonic_fn: Callable[[], float] = time.monotonic,
        locked_fn: Callable[[], bool] = is_session_locked,
        idle_fn: Callable[[], float] = get_idle_seconds,
        foreground_fn: Callable[[], Optional[tuple[str, str]]] = get_foreground_activity,
    ) -> None:
        self.sample_interval_seconds = max(1, int(sample_interval_seconds))
        self.idle_threshold_seconds = max(1, int(idle_threshold_seconds))
        self._buffer: deque[dict[str, Any]] = deque(maxlen=max_buffer_size)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._browser_context_fn = browser_context_fn
        self._now_fn = now_fn
        self._monotonic_fn = monotonic_fn
        self._locked_fn = locked_fn
        self._idle_fn = idle_fn
        self._foreground_fn = foreground_fn

        self._last_mono: Optional[float] = None
        self._last_wall: Optional[datetime] = None
        self._last_sample: Optional[dict[str, Any]] = None

    def _reset_streak(self) -> None:
        self._last_mono = None
        self._last_wall = None

    def collect_once(self) -> Optional[dict[str, Any]]:
        """Collect one sanitized sample if session is active and not idle, else return None."""
        try:
            if self._locked_fn():
                self._reset_streak()
                return None

            if self._idle_fn() > self.idle_threshold_seconds:
                self._reset_streak()
                return None

            fg = self._foreground_fn()
            if fg is None:
                self._reset_streak()
                return None

            proc_name, raw_title = fg
            now_wall = self._now_fn()
            if now_wall.tzinfo is None:
                now_wall = now_wall.replace(tzinfo=timezone.utc)
            now_mono = self._monotonic_fn()

            # Compute actual elapsed interval without inventing durations across sleep or clock jumps.
            if self._last_mono is None or self._last_wall is None:
                interval = self.sample_interval_seconds
            else:
                mono_delta = now_mono - self._last_mono
                wall_delta = (now_wall - self._last_wall).total_seconds()
                if (
                    mono_delta <= 0
                    or mono_delta > MAX_VALID_GAP_SECONDS
                    or wall_delta < 0
                    or abs(wall_delta - mono_delta) > MAX_CLOCK_DRIFT_SECONDS
                ):
                    _LOGGER.info(
                        "Dropping impossible/sleep time gap (mono=%.1fs, wall=%.1fs)",
                        mono_delta,
                        wall_delta,
                    )
                    self._last_mono = now_mono
                    self._last_wall = now_wall
                    return None
                interval = max(1, min(self.sample_interval_seconds * 2, round(mono_delta)))

            self._last_mono = now_mono
            self._last_wall = now_wall

            domain: Optional[str] = None
            url: Optional[str] = None
            if self._browser_context_fn is not None:
                domain, url = self._browser_context_fn(proc_name)

            sample = build_contract_sample(
                {
                    "timestamp": now_wall.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "app_name": proc_name,
                    "window_title": raw_title,
                    "domain": domain,
                    "url": url,
                    "interval_seconds": interval,
                }
            )

            with self._lock:
                # Merge consecutive identical samples up to the contract cap (300s).
                if self._buffer:
                    prev = self._buffer[-1]
                    same_activity = (
                        prev["app_name"] == sample["app_name"]
                        and prev["window_title"] == sample["window_title"]
                        and prev["domain"] == sample["domain"]
                        and prev["url"] == sample["url"]
                    )
                    if same_activity and (prev["interval_seconds"] + sample["interval_seconds"]) <= MAX_MERGED_INTERVAL_SECONDS:
                        prev["interval_seconds"] += sample["interval_seconds"]
                        self._last_sample = dict(prev)
                        return dict(prev)

                self._buffer.append(sample)
                self._last_sample = dict(sample)
                return dict(sample)
        except Exception as exc:
            _LOGGER.warning("Activity collection tick failed safely: %s", exc)
            return None

    def pop_batch(self, max_size: int = MAX_BATCH_SIZE) -> list[dict[str, Any]]:
        """Pop up to `max_size` (<= 100) samples in timestamp order for transmission."""
        cap = max(1, min(MAX_BATCH_SIZE, int(max_size)))
        batch: list[dict[str, Any]] = []
        with self._lock:
            while self._buffer and len(batch) < cap:
                batch.append(self._buffer.popleft())
        batch.sort(key=lambda item: item["timestamp"])
        return batch

    def get_last_sample(self) -> Optional[dict[str, Any]]:
        """Return a copy of the most recently collected/merged sample."""
        with self._lock:
            return dict(self._last_sample) if self._last_sample is not None else None

    def buffered_count(self) -> int:
        with self._lock:
            return len(self._buffer)

    def _run_loop(self) -> None:
        _LOGGER.info("ActivityCollector loop started (interval=%ds)", self.sample_interval_seconds)
        while not self._stop_event.is_set():
            self.collect_once()
            self._stop_event.wait(self.sample_interval_seconds)
        _LOGGER.info("ActivityCollector loop stopped.")

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="scs-collector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
