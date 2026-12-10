"""Localhost-only HTTP bridge (127.0.0.1) with shared-token auth and DNS-rebinding defense."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from scs_agent.collector.sanitizer import sanitize_url_and_domain

_LOGGER = logging.getLogger("scs_agent.bridge")

MAX_BRIDGE_BODY_BYTES = 8192
ALLOWED_BRIDGE_EVENTS = frozenset(
    {"tab_activated", "tab_updated", "tab_removed", "window_focus"}
)
_BROWSER_PROCESSES = frozenset({"chrome.exe", "msedge.exe", "brave.exe"})
_STALE_CONTEXT_SECONDS = 30.0


def sanitize_bridge_url(raw_url: Any, raw_domain: Any = None) -> tuple[Optional[str], Optional[str]]:
    """Sanitize browser URLs, retaining only a safe label for chrome:// and file:// URLs."""
    if isinstance(raw_url, str) and raw_url.strip():
        candidate = raw_url.strip()
        try:
            scheme = urlsplit(candidate).scheme.lower()
        except ValueError:
            return None, None
        if scheme == "chrome":
            return "chrome.internal", "chrome://internal"
        if scheme == "file":
            return "local-file", "file://local"
        if scheme in {"http", "https"}:
            return sanitize_url_and_domain(candidate, raw_domain)
        return None, None

    if isinstance(raw_domain, str) and raw_domain.strip():
        return sanitize_url_and_domain(None, raw_domain)
    return None, None


class BrowserContextState:
    """Thread-safe holder for the latest sanitized browser tab context."""

    def __init__(self, *, stale_seconds: float = _STALE_CONTEXT_SECONDS) -> None:
        self._lock = threading.Lock()
        self._domain: Optional[str] = None
        self._url: Optional[str] = None
        self._tab_id: Optional[int] = None
        self._updated_mono: float = 0.0
        self._last_contact_mono: float = 0.0
        self._stale_seconds = stale_seconds

    def record_contact(self) -> None:
        with self._lock:
            self._last_contact_mono = time.monotonic()

    def last_contact_monotonic(self) -> float:
        with self._lock:
            return self._last_contact_mono

    def update(self, domain: Optional[str], url: Optional[str], tab_id: Optional[int] = None) -> None:
        with self._lock:
            now = time.monotonic()
            self._domain = domain
            self._url = url
            self._tab_id = tab_id
            self._updated_mono = now
            self._last_contact_mono = now

    def get_tab_id_for_domain(self, domain: str) -> Optional[int]:
        target = str(domain or "").strip().lower()
        with self._lock:
            if not self._domain or not self._tab_id or not self._updated_mono:
                return None
            if (time.monotonic() - self._updated_mono) > self._stale_seconds:
                return None
            if self._domain == target or self._domain.endswith(f".{target}"):
                return self._tab_id
            return None

    def clear(self) -> None:
        with self._lock:
            self._domain = None
            self._url = None
            self._tab_id = None
            self._updated_mono = 0.0

    def get_for_process(self, proc_name: str) -> tuple[Optional[str], Optional[str]]:
        """Return (domain, url) only if foreground process is a supported browser and fresh."""
        if str(proc_name or "").strip().lower() not in _BROWSER_PROCESSES:
            return None, None
        with self._lock:
            if not self._updated_mono or (time.monotonic() - self._updated_mono) > self._stale_seconds:
                return None, None
            return self._domain, self._url


class LocalBridgeServer:
    """HTTP bridge bound strictly to 127.0.0.1 (never 0.0.0.0)."""

    def __init__(
        self,
        *,
        port: int,
        bridge_token: str,
        context_state: BrowserContextState,
        get_blocklist_fn: Callable[[], list[str]],
    ) -> None:
        self.host = "127.0.0.1"
        self.port = int(port)
        self._token = str(bridge_token)
        self.context_state = context_state
        self._get_blocklist_fn = get_blocklist_fn
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._tab_lock = threading.Lock()
        self._pending_tab_actions: dict[str, dict[str, Any]] = {}
        self._tab_events: dict[str, threading.Event] = {}
        self._tab_results: dict[str, tuple[str, str]] = {}

    def request_tab_close(
        self,
        command_id: str,
        params: dict[str, Any],
        *,
        timeout_seconds: float = 8.0,
    ) -> tuple[str, str]:
        """Queue a close_tab action for the Chrome extension and wait for real confirmation."""
        if self._httpd is None:
            return "failed", "Local browser bridge is not running."
        ev = threading.Event()
        resolved_tab_id = params.get("tab_id")
        if resolved_tab_id is None:
            resolved_tab_id = self.context_state.get_tab_id_for_domain(params["domain"])
        action = {
            "command_id": command_id,
            "domain": params["domain"],
            "tab_id": resolved_tab_id,
            "warn_before_close": bool(params.get("warn_before_close", True)),
            "reason": str(params.get("reason") or "Restricted policy"),
        }
        with self._tab_lock:
            self._pending_tab_actions[command_id] = action
            self._tab_events[command_id] = ev
            self._tab_results.pop(command_id, None)

        signaled = ev.wait(timeout=timeout_seconds)
        with self._tab_lock:
            self._pending_tab_actions.pop(command_id, None)
            self._tab_events.pop(command_id, None)
            res = self._tab_results.pop(command_id, None)

        if signaled and res is not None:
            return res
        return "failed", "Chrome extension unavailable or did not confirm tab closure."

    def update_token(self, new_token: str) -> None:
        self._token = str(new_token)

    def _is_valid_host_header(self, host_header: str) -> bool:
        h = host_header.strip().lower()
        return h in {
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
            "127.0.0.1",
            "localhost",
        }

    def _is_valid_origin_header(self, origin_header: Optional[str]) -> bool:
        if not origin_header:
            return True
        o = origin_header.strip().lower()
        return o.startswith("chrome-extension://")

    def _make_handler(self):
        bridge = self

        class _BridgeHandler(BaseHTTPRequestHandler):
            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                # Never emit wildcard CORS headers.
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _authenticate_and_check_origin(self) -> bool:
                host_hdr = self.headers.get("Host", "")
                if not bridge._is_valid_host_header(host_hdr):
                    self._send_json(403, {"ok": False, "error": "Invalid Host header."})
                    return False

                origin_hdr = self.headers.get("Origin")
                if not bridge._is_valid_origin_header(origin_hdr):
                    self._send_json(403, {"ok": False, "error": "Forbidden Origin."})
                    return False

                supplied = self.headers.get("X-Bridge-Token", "")
                if not supplied or not hmac.compare_digest(supplied, bridge._token):
                    self._send_json(401, {"ok": False, "error": "Invalid or missing bridge token."})
                    return False
                return True

            def do_GET(self) -> None:
                if not self._authenticate_and_check_origin():
                    return
                if self.path == "/blocklist":
                    bridge.context_state.record_contact()
                    self._send_json(
                        200,
                        {"ok": True, "domains": bridge._get_blocklist_fn()},
                    )
                elif self.path == "/tab-actions":
                    bridge.context_state.record_contact()
                    with bridge._tab_lock:
                        actions = list(bridge._pending_tab_actions.values())
                    self._send_json(200, {"ok": True, "actions": actions})
                else:
                    self._send_json(404, {"ok": False, "error": "Not found."})

            def do_POST(self) -> None:
                if not self._authenticate_and_check_origin():
                    return
                if self.path not in {"/browser-event"} and not (
                    self.path.startswith("/tab-actions/") and self.path.endswith("/result")
                ):
                    self._send_json(404, {"ok": False, "error": "Not found."})
                    return

                ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if ctype != "application/json":
                    self._send_json(415, {"ok": False, "error": "Content-Type must be application/json."})
                    return

                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "Invalid Content-Length."})
                    return
                if length <= 0 or length > MAX_BRIDGE_BODY_BYTES:
                    self._send_json(413, {"ok": False, "error": "Payload size out of bounds."})
                    return

                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"))
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "Malformed JSON."})
                    return
                if not isinstance(data, dict):
                    self._send_json(400, {"ok": False, "error": "JSON body must be an object."})
                    return

                if self.path.startswith("/tab-actions/") and self.path.endswith("/result"):
                    cmd_id = self.path[len("/tab-actions/") : -len("/result")].strip("/")
                    status = data.get("status")
                    detail = data.get("detail")
                    if status not in {"done", "failed"} or not isinstance(detail, str) or not detail.strip():
                        self._send_json(400, {"ok": False, "error": "Invalid tab-action result payload."})
                        return
                    with bridge._tab_lock:
                        bridge._tab_results[cmd_id] = (status, detail.strip()[:500])
                        ev = bridge._tab_events.get(cmd_id)
                        if ev is not None:
                            ev.set()
                    self._send_json(200, {"ok": True})
                    return

                event_type = data.get("event_type")
                if not isinstance(event_type, str) or event_type not in ALLOWED_BRIDGE_EVENTS:
                    self._send_json(400, {"ok": False, "error": "Invalid event_type."})
                    return

                ts = data.get("timestamp")
                if not isinstance(ts, str) or not ts.strip():
                    self._send_json(400, {"ok": False, "error": "timestamp is required."})
                    return

                raw_url = data.get("url")
                raw_dom = data.get("domain")
                raw_tab_id = data.get("tab_id")
                if raw_url is not None and not isinstance(raw_url, str):
                    self._send_json(400, {"ok": False, "error": "url must be a string or null."})
                    return
                if raw_dom is not None and not isinstance(raw_dom, str):
                    self._send_json(400, {"ok": False, "error": "domain must be a string or null."})
                    return
                if raw_tab_id is not None and (
                    isinstance(raw_tab_id, bool) or not isinstance(raw_tab_id, int) or raw_tab_id < 1
                ):
                    self._send_json(400, {"ok": False, "error": "tab_id must be a positive integer or null."})
                    return

                if event_type == "tab_removed":
                    bridge.context_state.clear()
                    self._send_json(200, {"ok": True})
                    return

                dom, clean_url = sanitize_bridge_url(raw_url, raw_dom)
                bridge.context_state.update(dom, clean_url, tab_id=raw_tab_id)
                self._send_json(200, {"ok": True, "domain": dom, "url": clean_url})

            def log_message(self, fmt: str, *args) -> None:
                _LOGGER.debug("Bridge %s - %s", self.address_string(), fmt % args)

        return _BridgeHandler

    def start(self) -> int:
        """Bind strictly to 127.0.0.1 and start serving in a daemon thread."""
        if self._httpd is not None:
            return self.port
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._make_handler())
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="scs-local-bridge", daemon=True
        )
        self._thread.start()
        _LOGGER.info("Local browser bridge listening on http://127.0.0.1:%d", self.port)
        return self.port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
