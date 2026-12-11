"""One-time / idempotent initialization script for the six initial Smart Campus Shield users.

Creates or links:
    SCU-0001 | Koushal Fand (Super Admin)
    SCU-0002 | Krishnapal Singh Pawar
    SCU-0003 | Palak Soni
    SCU-0004 | Krish Makhija
    SCU-0005 | Parth Sonare
    SCU-0006 | Yashika Gothwal

Preserves existing credentials on repeated runs and sets user_id_counter so the next
created user receives SCU-0007.

Usage:
    cd server
    .\\.venv\\Scripts\\python.exe scripts/init_users.py
    .\\.venv\\Scripts\\python.exe scripts/init_users.py --role SCU-0002=faculty --role SCU-0003=faculty
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app import create_app
from app.models.indexes import ensure_indexes
from app.security.validators import ValidationError
from app.services.user_service import initialize_initial_users


def _parse_kv_pairs(items: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected KEY=VALUE format, got {item!r}")
        k, v = item.split("=", 1)
        mapping[k.strip().upper()] = v.strip()
    return mapping


def main() -> int:
    parser = argparse.ArgumentParser(description="Initialize the 6 Smart Campus Shield users.")
    parser.add_argument(
        "--role",
        action="append",
        default=[],
        help="Optional role override in SCU-000X=role format (e.g. SCU-0002=faculty).",
    )
    parser.add_argument(
        "--email",
        action="append",
        default=[],
        help="Optional email override in SCU-000X=email format.",
    )
    args = parser.parse_args()

    try:
        role_overrides = _parse_kv_pairs(args.role)
        email_overrides = _parse_kv_pairs(args.email)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        ensure_indexes()
        try:
            res = initialize_initial_users(
                role_overrides=role_overrides,
                email_overrides=email_overrides,
            )
        except ValidationError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        print(f"Preserved existing users ({len(res['preserved'])}):")
        for u in res["preserved"]:
            print(f"  {u['user_id']} | {u['name']} | {u['email']} | role={u['role']}")

        print(f"Newly created users ({len(res['created'])}):")
        for u in res["created"]:
            print(
                f"  {u['user_id']} | {u['name']} | {u['email']} | role={u['role']} | "
                f"one_time_password={u['one_time_password']} (must change on first login)"
            )

        print(f"User ID counter: {res['counter_seq']} (next User ID: {res['next_user_id']})")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
