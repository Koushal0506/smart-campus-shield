"""Contract v2 Agent Simulator for testing Smart Campus Shield AI Central Server."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import socket
import sys
import time
import requests


def _utc_iso(dt: datetime | None = None) -> str:
    target = dt or datetime.now(timezone.utc)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


def _headers(device_id: str, api_key: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "X-Device-Id": device_id,
        "X-Api-Key": api_key,
    }


def _send_heartbeat(server: str, headers: dict[str, str]) -> dict | None:
    payload = {
        "hostname": socket.gethostname() or "SIM-PC01",
        "ip_address": "192.168.10.50",
        "username": "sim_student",
        "agent_version": "1.0.0-sim",
    }
    resp = requests.post(f"{server}/api/agent/heartbeat", json=payload, headers=headers, timeout=10)
    print(f"[heartbeat] {resp.status_code} {resp.text.strip()}")
    return resp.json() if resp.ok else None


def _send_activity(server: str, headers: dict[str, str], samples: list[dict]) -> None:
    resp = requests.post(
        f"{server}/api/agent/activity",
        json={"samples": samples},
        headers=headers,
        timeout=10,
    )
    print(f"[activity] {resp.status_code} {resp.text.strip()}")


def _poll_commands(server: str, headers: dict[str, str]) -> None:
    resp = requests.get(f"{server}/api/agent/commands", headers=headers, timeout=10)
    print(f"[commands] {resp.status_code} {resp.text.strip()}")
    if not resp.ok:
        return
    for cmd in resp.json().get("commands", []):
        cid = cmd.get("command_id")
        res = requests.post(
            f"{server}/api/agent/commands/{cid}/result",
            json={"status": "done", "detail": f"Simulated execution of {cmd.get('type')}."},
            headers=headers,
            timeout=10,
        )
        print(f"[result:{cid}] {res.status_code} {res.text.strip()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Smart Campus Shield AI Agent Simulator (Contract v2)")
    parser.add_argument("--server", default="http://127.0.0.1:5000", help="Central server base URL")
    parser.add_argument("--device-id", required=True, help="Registered X-Device-Id")
    parser.add_argument("--api-key", required=True, help="Device X-Api-Key")
    parser.add_argument(
        "--mode",
        choices=["normal", "game", "offline-burst", "bad-key"],
        default="normal",
        help="Simulation mode",
    )
    parser.add_argument("--cycles", type=int, default=None, help="Number of 10s cycles (0 = infinite)")
    parser.add_argument("--fast", action="store_true", help="Skip 5s/10s sleeps for quick smoke tests")
    args = parser.parse_args()

    server = args.server.rstrip("/")
    api_key = "invalid-simulator-key" if args.mode == "bad-key" else args.api_key
    headers = _headers(args.device_id, api_key)

    if args.mode == "bad-key":
        _send_heartbeat(server, headers)
        return 0

    if args.mode == "offline-burst":
        now = datetime.now(timezone.utc)
        burst = [
            {
                "timestamp": _utc_iso(now - timedelta(seconds=(14 - i) * 10)),
                "app_name": "code.exe",
                "window_title": "lab_assignment.py - Visual Studio Code",
                "domain": None,
                "url": None,
                "interval_seconds": 10,
            }
            for i in range(15)
        ]
        _send_heartbeat(server, headers)
        _send_activity(server, headers, burst)
        _poll_commands(server, headers)
        return 0

    # Default cycle count: 13 cycles (130s > 2 minutes) for 'game', 3 for 'normal'.
    max_cycles = args.cycles if args.cycles is not None else (13 if args.mode == "game" else 3)
    sleep_poll = 0.2 if args.fast else 5.0

    # Emit agent_started event at startup.
    requests.post(
        f"{server}/api/agent/event",
        json={"type": "agent_started", "detail": f"Simulator started in {args.mode} mode.", "timestamp": _utc_iso()},
        headers=headers,
        timeout=10,
    )

    cycle = 0
    while max_cycles == 0 or cycle < max_cycles:
        cycle += 1
        _send_heartbeat(server, headers)

        if args.mode == "game":
            sample = {
                "timestamp": _utc_iso(),
                "app_name": "valorant.exe",
                "window_title": "VALORANT - Competitive Match",
                "domain": "twitch.tv",
                "url": "https://twitch.tv/directory",
                "interval_seconds": 10,
            }
        else:
            sample = {
                "timestamp": _utc_iso(),
                "app_name": "chrome.exe",
                "window_title": "Python 3.12 Documentation - Google Chrome",
                "domain": "docs.python.org",
                "url": "https://docs.python.org/3/library/index.html",
                "interval_seconds": 10,
            }

        _send_activity(server, headers, [sample])
        _poll_commands(server, headers)
        time.sleep(sleep_poll)
        _poll_commands(server, headers)
        time.sleep(sleep_poll)

    return 0


if __name__ == "__main__":
    sys.exit(main())
