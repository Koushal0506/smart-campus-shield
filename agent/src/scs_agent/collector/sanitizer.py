"""Central privacy sanitizer and strict Contract v2 field whitelist."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_WINDOW_TITLE_LEN = 200
MAX_APP_NAME_LEN = 120
MAX_URL_LEN = 512
MAX_DOMAIN_LEN = 253

# Strictly whitelisted fields per docs/API_CONTRACT.md (Section 2.2).
CONTRACT_SAMPLE_FIELDS: frozenset[str] = frozenset(
    {"timestamp", "app_name", "window_title", "domain", "url", "interval_seconds"}
)

_WS_RE = re.compile(r"\s+")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_window_title(title: Any, max_len: int = MAX_WINDOW_TITLE_LEN) -> str:
    """Normalize whitespace, strip control chars, and cap window title at 200 chars."""
    if not isinstance(title, str):
        return ""
    cleaned = _CTRL_RE.sub(" ", title)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return cleaned[:max_len]


def sanitize_app_name(app_name: Any) -> str:
    """Normalize process executable name safely."""
    if not isinstance(app_name, str):
        return "unknown.exe"
    cleaned = _CTRL_RE.sub("", app_name).strip().lower()
    return (cleaned or "unknown.exe")[:MAX_APP_NAME_LEN]


def sanitize_url_and_domain(raw_url: Any, raw_domain: Any = None) -> tuple[str | None, str | None]:
    """Strip query strings and fragments from URLs and return (domain, clean_url)."""
    clean_url: str | None = None
    clean_domain: str | None = None

    if isinstance(raw_url, str) and raw_url.strip():
        candidate = raw_url.strip()
        try:
            parts = urlsplit(candidate)
            scheme = parts.scheme.lower()
            if scheme in {"http", "https"} and parts.hostname:
                clean_domain = parts.hostname.lower()[:MAX_DOMAIN_LEN]
                netloc = parts.hostname.lower()
                if parts.port:
                    netloc = f"{netloc}:{parts.port}"
                # Drop query (parts.query) and fragment (parts.fragment) completely.
                clean_url = urlunsplit((scheme, netloc, parts.path or "/", "", ""))[:MAX_URL_LEN]
        except ValueError:
            clean_url = None

    if clean_domain is None and isinstance(raw_domain, str) and raw_domain.strip():
        dom = raw_domain.strip().lower()
        if "://" in dom:
            try:
                dom = (urlsplit(dom).hostname or "").lower()
            except ValueError:
                dom = ""
        dom = dom.split("/")[0].split(":")[0].strip(".")
        if dom:
            clean_domain = dom[:MAX_DOMAIN_LEN]

    return clean_domain, clean_url


def build_contract_sample(raw: dict[str, Any]) -> dict[str, Any]:
    """Return a dict containing ONLY the 6 documented Contract v2 sample fields."""
    if not isinstance(raw, dict):
        raise ValueError("Sample must be a dict.")

    ts = str(raw.get("timestamp") or "").strip()
    if not ts:
        raise ValueError("Sample timestamp is required.")

    app_name = sanitize_app_name(raw.get("app_name"))
    window_title = sanitize_window_title(raw.get("window_title"))
    domain, url = sanitize_url_and_domain(raw.get("url"), raw.get("domain"))

    try:
        interval = int(raw.get("interval_seconds", 10))
    except (TypeError, ValueError):
        interval = 10
    interval = max(1, min(300, interval))

    sample = {
        "timestamp": ts,
        "app_name": app_name,
        "window_title": window_title,
        "domain": domain,
        "url": url,
        "interval_seconds": interval,
    }
    # Defense-in-depth: ensure no non-contract keys can ever leak out.
    return {k: sample[k] for k in CONTRACT_SAMPLE_FIELDS}
