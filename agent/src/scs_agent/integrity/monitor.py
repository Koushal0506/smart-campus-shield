"""Transparent tamper detection: SHA-256 integrity, heartbeat gaps, extension inactivity, rate-limited events."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any, Callable, Optional

import psutil

_LOGGER = logging.getLogger("scs_agent.integrity")

DEFAULT_TAMPER_COOLDOWN_SECONDS = 300.0
DEFAULT_EXTENSION_INACTIVE_SECONDS = 90.0
DEFAULT_HEARTBEAT_GAP_SECONDS = 120.0


def compute_sha256(file_path: Path) -> str:
    """Return hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_integrity_manifest(root_dir: Path, rel_paths: list[str]) -> dict[str, str]:
    """Compute SHA-256 hashes for a list of relative file paths under root_dir."""
    manifest: dict[str, str] = {}
    for rel in rel_paths:
        target = root_dir / rel
        if target.is_file():
            manifest[rel] = compute_sha256(target)
    return manifest


def verify_integrity_manifest(root_dir: Path, manifest_path: Path) -> list[str]:
    """Compare tracked files against saved SHA-256 manifest. Returns list of mismatches."""
    if not manifest_path.exists():
        # Insufficient evidence without a baseline manifest: do not claim tampering.
        return []
    try:
        expected = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return ["integrity_manifest_corrupted"]
    if not isinstance(expected, dict) or not expected:
        return []

    mismatches: list[str] = []
    for rel, exp_hash in expected.items():
        target = root_dir / str(rel)
        if not target.is_file():
            mismatches.append(f"missing:{rel}")
            continue
        actual = compute_sha256(target)
        if actual != str(exp_hash):
            mismatches.append(f"modified:{rel}")
    return mismatches


def is_chrome_running() -> bool:
    """Return True if a Google Chrome browser process is currently active."""
    for proc in psutil.process_iter(["name"]):
        try:
            name = str(proc.info.get("name") or "").strip().lower()
            if name == "chrome.exe":
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return False


class TamperMonitor:
    """Periodic, rate-limited, evidence-based agent health & integrity monitor."""

    def __init__(
        self,
        *,
        emit_event_fn: Callable[[str, str], Any],
        root_dir: Optional[Path] = None,
        manifest_path: Optional[Path] = None,
        config_path: Optional[Path] = None,
        bridge_last_seen_fn: Optional[Callable[[], float]] = None,
        heartbeat_last_ok_fn: Optional[Callable[[], float]] = None,
        chrome_running_fn: Callable[[], bool] = is_chrome_running,
        monotonic_fn: Callable[[], float] = time.monotonic,
        cooldown_seconds: float = DEFAULT_TAMPER_COOLDOWN_SECONDS,
        extension_inactive_seconds: float = DEFAULT_EXTENSION_INACTIVE_SECONDS,
        heartbeat_gap_seconds: float = DEFAULT_HEARTBEAT_GAP_SECONDS,
    ) -> None:
        self._emit_event_fn = emit_event_fn
        self._root_dir = root_dir
        self._manifest_path = manifest_path
        self._config_path = config_path
        self._bridge_last_seen_fn = bridge_last_seen_fn
        self._heartbeat_last_ok_fn = heartbeat_last_ok_fn
        self._chrome_running_fn = chrome_running_fn
        self._monotonic_fn = monotonic_fn
        self.cooldown_seconds = float(cooldown_seconds)
        self.extension_inactive_seconds = float(extension_inactive_seconds)
        self.heartbeat_gap_seconds = float(heartbeat_gap_seconds)

        self._last_emitted: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._started_mono = self._monotonic_fn()

    def _emit_rate_limited(self, reason_key: str, detail: str) -> bool:
        now = self._monotonic_fn()
        with self._lock:
            last = self._last_emitted.get(reason_key)
            if last is not None and (now - last) < self.cooldown_seconds:
                return False
            self._last_emitted[reason_key] = now
        _LOGGER.warning("Transparent health/tamper alert [%s]: %s", reason_key, detail)
        try:
            self._emit_event_fn("tamper_suspected", detail)
        except Exception as exc:
            _LOGGER.debug("Could not deliver tamper_suspected event: %s", exc)
        return True

    def check_once(self) -> list[str]:
        """Run one evidence-based health/integrity pass. Returns list of triggered reason keys."""
        triggered: list[str] = []
        now = self._monotonic_fn()

        # 1. File SHA-256 integrity check (only if baseline manifest exists).
        if self._root_dir is not None and self._manifest_path is not None:
            mismatches = verify_integrity_manifest(self._root_dir, self._manifest_path)
            if mismatches:
                if self._emit_rate_limited(
                    "file_integrity",
                    f"file_integrity_mismatch: {', '.join(mismatches[:5])}",
                ):
                    triggered.append("file_integrity")

        # 2. Config integrity marker check (config missing after startup).
        if self._config_path is not None and not self._config_path.exists():
            if self._emit_rate_limited(
                "config_missing",
                "config_integrity: encrypted DPAPI config file is missing during active session.",
            ):
                triggered.append("config_missing")

        # 3. Extension activity check: Chrome running without bridge contact for configured period.
        if self._bridge_last_seen_fn is not None and self._chrome_running_fn():
            last_bridge = self._bridge_last_seen_fn()
            ref_time = last_bridge if last_bridge > 0 else self._started_mono
            if (now - ref_time) >= self.extension_inactive_seconds:
                if self._emit_rate_limited(
                    "extension_inactive",
                    f"extension_inactive: Chrome is running with no bridge contact for {int(now - ref_time)}s.",
                ):
                    triggered.append("extension_inactive")

        # 4. Heartbeat gap warning (logged transparently; not reported as tampering without evidence).
        if self._heartbeat_last_ok_fn is not None:
            last_hb = self._heartbeat_last_ok_fn()
            if last_hb > 0 and (now - last_hb) >= self.heartbeat_gap_seconds:
                _LOGGER.warning(
                    "Heartbeat gap detected: %ds since last server acknowledgement.",
                    int(now - last_hb),
                )

        return triggered

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.check_once()
            self._stop_event.wait(30.0)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="scs-integrity", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
