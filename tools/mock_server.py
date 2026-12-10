"""Standalone Contract v2 mock server for local agent reliability testing.

Modes:
- normal:  returns 200 OK with Contract v2 responses
- timeout: delays 15s (triggers agent 10s read timeout)
- 401:     returns 401 Unauthorized
- 500:     returns 500 Internal Server Error
- 429:     returns 429 Too Many Requests with Retry-After: 5
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import time


class MockAgentHandler(BaseHTTPRequestHandler):
    mode: str = "normal"

    def _send_json(self, code: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _handle_mode(self) -> bool:
        if self.mode == "timeout":
            time.sleep(15)
            return False
        if self.mode == "401":
            self._send_json(401, {"ok": False, "error": "Invalid or missing device credentials."})
            return False
        if self.mode == "500":
            self._send_json(500, {"ok": False, "error": "Simulated internal server error."})
            return False
        if self.mode == "429":
            self._send_json(
                429,
                {"ok": False, "error": "Rate limit exceeded."},
                extra_headers={"Retry-After": "5"},
            )
            return False
        return True

    def do_GET(self) -> None:
        if not self._handle_mode():
            return
        if self.path == "/api/agent/commands":
            self._send_json(200, {"ok": True, "commands": []})
        else:
            self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            self._send_json(400, {"ok": False, "error": "Invalid JSON"})
            return

        if not self._handle_mode():
            return

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if self.path == "/api/agent/heartbeat":
            self._send_json(
                200,
                {
                    "ok": True,
                    "server_time": now_iso,
                    "settings": {
                        "sample_interval_seconds": 10,
                        "command_poll_seconds": 5,
                        "notice_text": "Mock server monitoring notice.",
                    },
                },
            )
        elif self.path == "/api/agent/activity":
            samples = data.get("samples") or []
            self._send_json(200, {"ok": True, "accepted": len(samples)})
        elif self.path == "/api/agent/event" or self.path.endswith("/result"):
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"ok": False, "error": "Not found"})

    def log_message(self, fmt: str, *args) -> None:
        sys.stdout.write(f"[mock_server:{self.mode}] {self.address_string()} - {fmt % args}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Contract v2 Mock Server")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--mode", choices=["normal", "timeout", "401", "500", "429"], default="normal")
    args = parser.parse_args()

    MockAgentHandler.mode = args.mode
    server = ThreadingHTTPServer(("127.0.0.1", args.port), MockAgentHandler)
    print(f"Mock Contract v2 server listening on http://127.0.0.1:{args.port} (mode={args.mode})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
