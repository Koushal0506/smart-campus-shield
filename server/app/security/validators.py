"""Strict input validation helpers to prevent NoSQL injection and open redirects."""

from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


class ValidationError(ValueError):
    """Raised when user-supplied input fails type, length, or format checks."""


def require_string(
    value: Any,
    field_name: str,
    *,
    min_len: int = 1,
    max_len: int = 255,
    strip: bool = True,
) -> str:
    """Validate that value is strictly a str (rejecting dicts/lists for NoSQL safety)."""
    if not isinstance(value, str):
        raise ValidationError(f"Field '{field_name}' must be a string.")
    result = value.strip() if strip else value
    if len(result) < min_len:
        raise ValidationError(f"Field '{field_name}' must be at least {min_len} characters.")
    if len(result) > max_len:
        raise ValidationError(f"Field '{field_name}' must be at most {max_len} characters.")
    return result


def validate_email(value: Any, field_name: str = "email") -> str:
    """Validate and normalize an email address string."""
    email = require_string(value, field_name, min_len=5, max_len=254).lower()
    if not _EMAIL_RE.fullmatch(email):
        raise ValidationError("Invalid email address format.")
    return email


def validate_choice(value: Any, allowed: Iterable[str], field_name: str) -> str:
    """Validate that value is a string belonging to the allowed set."""
    text = require_string(value, field_name, min_len=1, max_len=64)
    allowed_set = set(allowed)
    if text not in allowed_set:
        raise ValidationError(f"Invalid value for '{field_name}'.")
    return text


def is_safe_next_url(target: Any) -> bool:
    """Allow only same-site relative paths to prevent open-redirect attacks."""
    if not isinstance(target, str):
        return False
    candidate = target.strip()
    if not candidate or not candidate.startswith("/"):
        return False
    # Reject protocol-relative URLs (//evil.com) and backslash variants (/\evil.com).
    if candidate.startswith("//") or candidate.startswith("/\\"):
        return False
    parsed = urlparse(candidate)
    return not parsed.scheme and not parsed.netloc
