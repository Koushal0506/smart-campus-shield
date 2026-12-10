"""Visible user-session watchdog that restarts ONLY after unexpected agent exits."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable, Optional

from scs_agent.config.store import get_app_data_dir, get_config_path, get_logs_dir, load_config
from scs_agent.utils.logging_setup import configure_agent_logging

_LOGGER = logging.getLogger("scs_agent.watchdog")

INTENTIONAL_EXIT_FILE = "intentional_exit.flag"
RESTART_NOTICE_FILE = "watchdog_restarted.txt"


def mark_intentional_exit(app_dir: Path) -> Path:
    flag = Path(app_dir) / INTENTIONAL_EXIT_FILE
    flag.write_text(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), encoding="utf-8")
    return flag


def consume_intentional_exit(app_dir: Path) -> bool:
    """Return True and remove the flag if the user intentionally exited the agent."""
    flag = Path(app_dir) / INTENTIONAL_EXIT_FILE
    if flag.exists():
        flag.unlink(missing_ok=True)
        return True
    return False


def record_restart_notice(app_dir: Path, reason: str) -> Path:
    notice = Path(app_dir) / RESTART_NOTICE_FILE
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    notice.write_text(f"{ts} | {reason}", encoding="utf-8")
    return notice


def consume_restart_notice(app_dir: Path) -> str:
    notice = Path(app_dir) / RESTART_NOTICE_FILE
    if not notice.exists():
        return ""
    text = notice.read_text(encoding="utf-8").strip()
    notice.unlink(missing_ok=True)
    return text


def should_restart_after_exit(app_dir: Path) -> tuple[bool, str]:
    """Decide transparently whether the watchdog may restart the agent."""
    if consume_intentional_exit(app_dir):
        return False, "Intentional Exit detected; watchdog will not restart."

    cfg = load_config(get_config_path(app_dir))
    if cfg is None or not cfg.consent_accepted:
        return False, "Configuration or monitoring consent missing; watchdog will not start."

    return True, "Unexpected exit detected with valid consent."


def run_watchdog_loop(
    *,
    app_dir: Optional[Path] = None,
    spawn_fn: Optional[Callable[[], int]] = None,
    max_restarts: Optional[int] = None,
) -> int:
    """Run the agent in the user session and restart only if exit was unexpected."""
    base_dir = app_dir or get_app_data_dir()
    configure_agent_logging(get_logs_dir(base_dir))

    def _default_spawn() -> int:
        cmd = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "scs_agent"]
        proc = subprocess.run(cmd, check=False)
        return int(proc.returncode)

    runner = spawn_fn or _default_spawn
    restarts = 0

    while True:
        # Never start without valid config & explicit consent.
        cfg = load_config(get_config_path(base_dir))
        if cfg is None or not cfg.consent_accepted:
            _LOGGER.info("Watchdog stopping: configuration or consent not present.")
            return 0

        rc = runner()
        allow, reason = should_restart_after_exit(base_dir)
        _LOGGER.info("Agent exited (code=%s). %s", rc, reason)
        if not allow:
            return 0

        restarts += 1
        if max_restarts is not None and restarts > max_restarts:
            _LOGGER.warning("Max watchdog restarts (%d) reached; stopping.", max_restarts)
            return 1

        record_restart_notice(base_dir, f"Restarted by visible watchdog after unexpected exit (code={rc}).")
        time.sleep(2.0)


if __name__ == "__main__":
    sys.exit(run_watchdog_loop())
