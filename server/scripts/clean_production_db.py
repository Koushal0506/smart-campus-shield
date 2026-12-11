"""Safe, idempotent production database cleanup script.

Removes only `is_demo: True` records (and orphaned records belonging to demo devices)
after displaying a full preview and requiring explicit database-name confirmation.
Never deletes genuine production users, curated detection rules, or settings.

Usage:
    cd server
    .\\.venv\\Scripts\\python.exe scripts/clean_production_db.py
    .\\.venv\\Scripts\\python.exe scripts/clean_production_db.py --confirm smart_campus_shield
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app import create_app
from app.services.demo_service import (
    DemoSafetyError,
    clean_production_database,
    preview_production_cleanup,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely remove demo records from the configured MongoDB database."
    )
    parser.add_argument(
        "--confirm",
        default=None,
        help="Explicitly pass the target database name to confirm cleanup non-interactively.",
    )
    parser.add_argument(
        "--keep-credentials-file",
        action="store_true",
        help="Do not delete server/demo_credentials.txt during cleanup.",
    )
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        preview = preview_production_cleanup()
        db_name = preview["db_name"]
        print(f"Target database: {db_name}")
        print(f"Demo documents (is_demo=True): {preview['total_demo']} -> {preview['demo_counts']}")
        if preview["total_orphaned"] > 0:
            print(
                f"Orphaned demo-device records: {preview['total_orphaned']} -> {preview['orphaned_counts']}"
            )
        print(f"demo_credentials.txt present: {preview['credentials_file_exists']}")

        if preview["total_demo"] == 0 and preview["total_orphaned"] == 0 and not preview["credentials_file_exists"]:
            print("Database is already clean. Nothing to remove.")
            return 0

        confirm_name = args.confirm
        if confirm_name is None:
            confirm_name = input(
                f"\nType '{db_name}' to permanently remove ONLY these demo records: "
            ).strip()

        try:
            result = clean_production_database(
                confirm_db_name=confirm_name,
                remove_credentials_file=not args.keep_credentials_file,
            )
        except DemoSafetyError as exc:
            print(f"ABORTED: {exc}", file=sys.stderr)
            return 1

        print(
            f"Cleanup complete on '{result['db_name']}': deleted {result['total_deleted']} "
            f"demo document(s): {result['counts']}"
        )
        if result["removed_credentials_file"]:
            print("Removed server/demo_credentials.txt.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
