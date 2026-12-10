"""Contract v2 HTTP client using requests.Session with backoff, 401, and 429 handling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import random
from typing import Any, Optional
from urllib.parse import urlparse

import requests

_LOGGER = logging.getLogger("scs_agent.api_client")

CONNECT_TIMEOUT_SECONDS = 5.0
READ_TIMEOUT_SECONDS = 10.0
DEFAULT_BACKOFF_BASE = 2.0
DEFAULT_BACKOFF_CAP = 120.0
_ALLOWED_EVENT_TYPES = frozenset(
    {"agent_started", "agent_stopping", "tamper_suspected", "lock_overridden"}
)


def compute_backoff_seconds(
    attempt: int,
    *,
    base: float = DEFAULT_BACKOFF_BASE,
    cap: float = DEFAULT_BACKOFF_CAP,
    rng: Optional[random.Random] = None,
) -> float:
    """Compute exponential backoff with bounded jitter, capped at `cap` seconds."""
    exp = min(cap, base * (2 ** max(0, int(attempt))))
    rand_gen = rng or random
    jitter = rand_gen.uniform(0.0, exp * 0.25)
    return min(cap, exp + jitter)


def parse_retry_after(header_value: Optional[str], default_seconds: float = 10.0) -> float:
    """Parse HTTP Retry-After seconds safely, clamped to [1, 300]."""
    if not header_value:
        return default_seconds
    try:
        secs = float(header_value.strip())
        return max(1.0, min(300.0, secs))
    except ValueError:
        return default_seconds


@dataclass
class ApiResponse:
    """Normalized outcome of an Agent API call."""

    ok: bool
    status_code: int
    data: dict[str, Any]
    error: str = ""
    retryable: bool = False
    auth_rejected: bool = False
    retry_after_seconds: float = 0.0


class AgentApiClient:
    """Thread-safe Contract v2 HTTP client using requests.Session."""

    def __init__(
        self,
        *,
        server_url: str,
        device_id: str,
        api_key: str,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.server_url = str(server_url).strip().rstrip("/")
        self.device_id = str(device_id).strip()
        self.api_key = str(api_key).strip()
        self.session = session or requests.Session()
        # TLS verification is ALWAYS enabled for HTTPS.
        self.session.verify = True
        self._warn_if_http()

    def _warn_if_http(self) -> None:
        scheme = urlparse(self.server_url).scheme.lower()
        if scheme == "http":
            _LOGGER.warning(
                "Server URL (%s) uses unencrypted HTTP. Allowed only for local/authorized LAN testing.",
                self.server_url,
            )

    def update_credentials(self, *, server_url: str, device_id: str, api_key: str) -> None:
        self.server_url = str(server_url).strip().rstrip("/")
        self.device_id = str(device_id).strip()
        self.api_key = str(api_key).strip()
        self._warn_if_http()

    def _headers(self) -> dict[str, str]:
        return {
            "X-Device-Id": self.device_id,
            "X-Api-Key": self.api_key,
            "Content-Type": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[dict[str, Any]] = None,
    ) -> ApiResponse:
        url = f"{self.server_url}{path}"
        try:
            resp = self.session.request(
                method=method,
                url=url,
                json=json_body,
                headers=self._headers(),
                timeout=(CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS),
            )
        except requests.Timeout:
            return ApiResponse(
                ok=False, status_code=0, data={}, error="Request timed out.", retryable=True
            )
        except requests.RequestException as exc:
            return ApiResponse(
                ok=False, status_code=0, data={}, error=f"Network error: {exc}", retryable=True
            )

        try:
            payload = resp.json() if resp.content else {}
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}

        if resp.status_code == 200 and payload.get("ok") is True:
            return ApiResponse(ok=True, status_code=200, data=payload)

        err_msg = str(payload.get("error") or f"HTTP {resp.status_code}")

        if resp.status_code == 401:
            return ApiResponse(
                ok=False,
                status_code=401,
                data=payload,
                error=err_msg,
                retryable=False,
                auth_rejected=True,
            )
        if resp.status_code == 429:
            ra = parse_retry_after(resp.headers.get("Retry-After"))
            return ApiResponse(
                ok=False,
                status_code=429,
                data=payload,
                error=err_msg,
                retryable=True,
                retry_after_seconds=ra,
            )
        if resp.status_code >= 500:
            return ApiResponse(
                ok=False,
                status_code=resp.status_code,
                data=payload,
                error=err_msg,
                retryable=True,
            )
        # Other 4xx (400, 403, 404) must not be blindly retried.
        return ApiResponse(
            ok=False,
            status_code=resp.status_code,
            data=payload,
            error=err_msg,
            retryable=False,
        )

    def send_heartbeat(
        self,
        *,
        hostname: str,
        ip_address: str,
        username: str,
        agent_version: str,
    ) -> ApiResponse:
        return self._request(
            "POST",
            "/api/agent/heartbeat",
            json_body={
                "hostname": hostname,
                "ip_address": ip_address,
                "username": username,
                "agent_version": agent_version,
            },
        )

    def send_activity(self, samples: list[dict[str, Any]]) -> ApiResponse:
        return self._request("POST", "/api/agent/activity", json_body={"samples": samples})

    def send_event(
        self,
        *,
        event_type: str,
        detail: str,
        timestamp: Optional[str] = None,
    ) -> ApiResponse:
        if event_type not in _ALLOWED_EVENT_TYPES:
            raise ValueError(f"Unsupported event type: {event_type}")
        ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._request(
            "POST",
            "/api/agent/event",
            json_body={"type": event_type, "detail": detail, "timestamp": ts},
        )

    def poll_commands(self) -> ApiResponse:
        return self._request("GET", "/api/agent/commands")

    def send_command_result(self, command_id: str, *, status: str, detail: str) -> ApiResponse:
        return self._request(
            "POST",
            f"/api/agent/commands/{command_id}/result",
            json_body={"status": status, "detail": detail},
        )
