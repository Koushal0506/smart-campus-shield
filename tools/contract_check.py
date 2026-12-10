"""API Contract v2 verifier against a running server or Flask test_client.

Usage (live server):
  python tools/contract_check.py --server http://127.0.0.1:5000 --device-id SCS-XXXX --api-key <KEY>

Usage (standalone test DB self-check):
  python tools/contract_check.py --self-test
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any

import requests


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify_contract_live(
    server_url: str,
    device_id: str,
    api_key: str,
    *,
    command_id: str | None = None,
) -> list[tuple[str, bool, str]]:
    """Run Contract v2 checks against a live HTTP server. Returns list of (check, passed, detail)."""
    base = server_url.rstrip("/")
    headers = {"X-Device-Id": device_id, "X-Api-Key": api_key, "Content-Type": "application/json"}
    results: list[tuple[str, bool, str]] = []

    # 1. Auth rejection (missing / invalid key -> 401 {"ok": false, "error": ...})
    r_auth = requests.post(
        f"{base}/api/agent/heartbeat",
        json={"hostname": "PC1", "ip_address": "127.0.0.1", "username": "u1", "agent_version": "1.0.0"},
        headers={"X-Device-Id": device_id, "X-Api-Key": "invalid-key-000"},
        timeout=(5, 10),
    )
    j_auth = r_auth.json()
    ok_auth = r_auth.status_code == 401 and j_auth.get("ok") is False and isinstance(j_auth.get("error"), str)
    results.append(("auth_rejection_401", ok_auth, f"status={r_auth.status_code}, body={j_auth}"))

    # 2. Heartbeat (200 {"ok": true, "server_time": "...Z", "settings": {...}})
    r_hb = requests.post(
        f"{base}/api/agent/heartbeat",
        json={"hostname": "CONTRACT-PC", "ip_address": "127.0.0.1", "username": "tester", "agent_version": "1.0.0"},
        headers=headers,
        timeout=(5, 10),
    )
    j_hb = r_hb.json()
    settings = j_hb.get("settings") or {}
    ok_hb = (
        r_hb.status_code == 200
        and j_hb.get("ok") is True
        and str(j_hb.get("server_time", "")).endswith("Z")
        and isinstance(settings.get("sample_interval_seconds"), int)
        and isinstance(settings.get("command_poll_seconds"), int)
        and isinstance(settings.get("notice_text"), str)
    )
    results.append(("heartbeat_200", ok_hb, f"status={r_hb.status_code}, keys={list(j_hb.keys())}"))

    # 3. Activity upload (200 {"ok": true, "accepted": 1}) + 400 validation
    r_act = requests.post(
        f"{base}/api/agent/activity",
        json={
            "samples": [
                {
                    "timestamp": _iso_now(),
                    "app_name": "code.exe",
                    "window_title": "contract_check.py",
                    "domain": None,
                    "url": None,
                    "interval_seconds": 10,
                }
            ]
        },
        headers=headers,
        timeout=(5, 10),
    )
    j_act = r_act.json()
    ok_act = r_act.status_code == 200 and j_act.get("ok") is True and j_act.get("accepted") == 1
    results.append(("activity_upload_200", ok_act, f"status={r_act.status_code}, body={j_act}"))

    r_act_bad = requests.post(
        f"{base}/api/agent/activity",
        json={"samples": []},
        headers=headers,
        timeout=(5, 10),
    )
    ok_act_bad = r_act_bad.status_code == 400 and r_act_bad.json().get("ok") is False
    results.append(("activity_validation_400", ok_act_bad, f"status={r_act_bad.status_code}"))

    # 4. Event reporting (200 {"ok": true})
    r_ev = requests.post(
        f"{base}/api/agent/event",
        json={"type": "agent_started", "detail": "Contract check", "timestamp": _iso_now()},
        headers=headers,
        timeout=(5, 10),
    )
    ok_ev = r_ev.status_code == 200 and r_ev.json() == {"ok": True}
    results.append(("event_200", ok_ev, f"status={r_ev.status_code}, body={r_ev.json()}"))

    # 5. Command polling (200 {"ok": true, "commands": [...]})
    r_cmd = requests.get(f"{base}/api/agent/commands", headers=headers, timeout=(5, 10))
    j_cmd = r_cmd.json()
    ok_cmd = r_cmd.status_code == 200 and j_cmd.get("ok") is True and isinstance(j_cmd.get("commands"), list)
    results.append(("commands_poll_200", ok_cmd, f"status={r_cmd.status_code}, count={len(j_cmd.get('commands', []))}"))

    # 6. Command result (404 on unknown; 200 if command_id provided)
    r_res_404 = requests.post(
        f"{base}/api/agent/commands/cmd_nonexistent_999/result",
        json={"status": "done", "detail": "Check"},
        headers=headers,
        timeout=(5, 10),
    )
    ok_404 = r_res_404.status_code == 404 and r_res_404.json().get("ok") is False
    results.append(("command_result_404", ok_404, f"status={r_res_404.status_code}"))

    if command_id:
        r_res = requests.post(
            f"{base}/api/agent/commands/{command_id}/result",
            json={"status": "done", "detail": "Contract check result"},
            headers=headers,
            timeout=(5, 10),
        )
        ok_res = r_res.status_code == 200 and r_res.json() == {"ok": True}
        results.append(("command_result_200", ok_res, f"status={r_res.status_code}"))

    return results


def run_self_test() -> int:
    """Verify Contract v2 using Flask TestingConfig + MongoDB test database."""
    repo_root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(repo_root / "server"))

    from app import create_app
    from app.models.db import get_db
    from app.services.command_service import issue_command
    from app.services.device_service import register_device
    from app.services.lab_service import create_lab
    from app.services.user_service import create_user

    app = create_app("testing")
    with app.app_context():
        db = get_db()
        if db is None:
            print("FAIL: MongoDB test database is not reachable.")
            return 2
        for col in ("users", "labs", "devices", "activity", "device_events", "commands", "audit_logs"):
            db[col].delete_many({})

        admin = create_user(
            email="contract_admin@college.edu",
            name="Contract Admin",
            role="super_admin",
            password="Contract!Check2026",
        )
        lab = create_lab(name="Contract Lab", building="B1", room="101", actor_user=admin)
        dev, raw_key = register_device(
            hostname="CONTRACT-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
        )
        cmd = issue_command(
            device_id=dev["device_id"],
            command_type="warn",
            raw_params={"message": "Contract check"},
            actor_user=admin,
            db=db,
        )

        client = app.test_client()
        headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

        checks: list[tuple[str, bool, str]] = []
        r1 = client.post("/api/agent/heartbeat", json={"hostname": "CONTRACT-PC1", "ip_address": "127.0.0.1", "username": "u1", "agent_version": "1.0.0"}, headers={"X-Device-Id": dev["device_id"], "X-Api-Key": "bad"})
        checks.append(("auth_rejection_401", r1.status_code == 401 and r1.get_json().get("ok") is False, str(r1.status_code)))

        r2 = client.post("/api/agent/heartbeat", json={"hostname": "CONTRACT-PC1", "ip_address": "127.0.0.1", "username": "u1", "agent_version": "1.0.0"}, headers=headers)
        j2 = r2.get_json()
        checks.append(("heartbeat_200", r2.status_code == 200 and j2.get("ok") is True and "settings" in j2, str(r2.status_code)))

        r3 = client.post("/api/agent/activity", json={"samples": [{"timestamp": _iso_now(), "app_name": "code.exe", "window_title": "test", "domain": None, "url": None, "interval_seconds": 10}]}, headers=headers)
        checks.append(("activity_upload_200", r3.status_code == 200 and r3.get_json() == {"ok": True, "accepted": 1}, str(r3.status_code)))

        r4 = client.post("/api/agent/event", json={"type": "agent_started", "detail": "Contract self-test", "timestamp": _iso_now()}, headers=headers)
        checks.append(("event_200", r4.status_code == 200 and r4.get_json() == {"ok": True}, str(r4.status_code)))

        r5 = client.get("/api/agent/commands", headers=headers)
        j5 = r5.get_json()
        checks.append(("commands_poll_200", r5.status_code == 200 and len(j5.get("commands", [])) == 1, str(r5.status_code)))

        r6 = client.post(f"/api/agent/commands/{cmd['command_id']}/result", json={"status": "done", "detail": "OK"}, headers=headers)
        r6_dup = client.post(f"/api/agent/commands/{cmd['command_id']}/result", json={"status": "done", "detail": "OK"}, headers=headers)
        checks.append(("command_result_200_idempotent", r6.status_code == 200 and r6_dup.status_code == 200, str(r6.status_code)))

        all_ok = True
        for name, passed, detail in checks:
            print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")
            if not passed:
                all_ok = False
        return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Contract v2 Agent API")
    parser.add_argument("--server", default="http://127.0.0.1:5000")
    parser.add_argument("--device-id", default="")
    parser.add_argument("--api-key", default="")
    parser.add_argument("--command-id", default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.device_id or not args.api_key:
        parser.error("--device-id and --api-key are required unless --self-test is used.")

    results = verify_contract_live(
        args.server, args.device_id, args.api_key, command_id=args.command_id
    )
    all_ok = True
    for name, passed, detail in results:
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")
        if not passed:
            all_ok = False
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
