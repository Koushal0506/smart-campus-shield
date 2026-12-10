"""Rotating file logging, secret masking, and global exception hooks."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import re
import sys
import threading
from typing import Iterable

_SECRET_PATTERN = re.compile(
    r"(?i)(api[_-]?key|bridge[_-]?token|password|x-api-key|authorization)\s*[:=]\s*([^\s,;'\"]+)"
)


class SecretMaskingFilter(logging.Filter):
    """Mask registered secret values and key=value secret patterns in log records."""

    def __init__(self, secrets_to_mask: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets: list[str] = [s for s in secrets_to_mask if isinstance(s, str) and len(s) >= 4]

    def add_secret(self, value: str) -> None:
        if isinstance(value, str) and len(value) >= 4 and value not in self._secrets:
            self._secrets.append(value)

    def mask_text(self, text: str) -> str:
        masked = _SECRET_PATTERN.sub(r"\1=***REDACTED***", text)
        for secret in self._secrets:
            if secret in masked:
                masked = masked.replace(secret, "***REDACTED***")
        return masked

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = self.mask_text(rendered)
        record.args = ()
        return True


def configure_agent_logging(
    log_dir: Path,
    *,
    level: int = logging.INFO,
    secrets_to_mask: Iterable[str] = (),
) -> tuple[logging.Logger, SecretMaskingFilter]:
    """Configure rotating file + console logging with secret masking and global excepthooks."""
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "agent.log"

    mask_filter = SecretMaskingFilter(secrets_to_mask)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    root_logger = logging.getLogger("scs_agent")
    root_logger.setLevel(level)
    root_logger.handlers.clear()

    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=2 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(mask_filter)
    root_logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.addFilter(mask_filter)
    root_logger.addHandler(console_handler)

    def _handle_uncaught(exc_type, exc_value, exc_tb) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        root_logger.critical("Unhandled agent exception", exc_info=(exc_type, exc_value, exc_tb))

    def _handle_thread_uncaught(args: threading.ExceptHookArgs) -> None:
        root_logger.critical(
            "Unhandled thread exception in %s",
            getattr(args.thread, "name", "unknown"),
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
        )

    sys.excepthook = _handle_uncaught
    threading.excepthook = _handle_thread_uncaught

    return root_logger, mask_filter
