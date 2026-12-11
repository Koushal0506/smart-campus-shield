"""Portable MongoDB backup and safe restoration script for Smart Campus Shield AI.

Uses PyMongo + bson.json_util (gzipped) so it works without external mongodump/mongorestore binaries.

Usage:
    cd server
    .\\.venv\\Scripts\\python.exe scripts/backup_db.py
    .\\.venv\\Scripts\\python.exe scripts/backup_db.py --restore backups/<file>.json.gz --confirm smart_campus_shield
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
from pathlib import Path
import sys
from bson import json_util

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app import create_app
from app.models.db import get_db

BACKUPS_DIR = _SERVER_DIR / "backups"


def create_backup(output_dir: Path = BACKUPS_DIR) -> Path:
    """Export all MongoDB collections to a gzipped Extended JSON archive."""
    db = get_db()
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    out_path = output_dir / f"{db.name}_{ts}.json.gz"

    payload: dict[str, list] = {}
    for col_name in sorted(db.list_collection_names()):
        payload[col_name] = list(db[col_name].find({}))

    raw_json = json_util.dumps(payload, indent=None)
    with gzip.open(out_path, "wt", encoding="utf-8") as gz:
        gz.write(raw_json)
    return out_path


def restore_backup(archive_path: Path, *, confirm_db_name: str) -> dict[str, int]:
    """Safely restore collections from a gzipped backup after explicit DB-name confirmation."""
    db = get_db()
    if str(confirm_db_name or "").strip() != str(db.name):
        raise ValueError(
            f"Confirmation mismatch: pass --confirm {db.name} to restore into '{db.name}'."
        )
    if not archive_path.is_file():
        raise FileNotFoundError(f"Backup archive not found: {archive_path}")

    with gzip.open(archive_path, "rt", encoding="utf-8") as gz:
        payload = json_util.loads(gz.read())

    restored_counts: dict[str, int] = {}
    for col_name, docs in payload.items():
        if not isinstance(docs, list):
            continue
        db[col_name].delete_many({})
        if docs:
            db[col_name].insert_many(docs)
        restored_counts[col_name] = len(docs)
    return restored_counts


def main() -> int:
    parser = argparse.ArgumentParser(description="Backup or restore Smart Campus Shield MongoDB.")
    parser.add_argument("--restore", default=None, help="Path to .json.gz backup archive to restore.")
    parser.add_argument("--confirm", default="", help="Database name confirmation for --restore.")
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        if args.restore:
            try:
                counts = restore_backup(Path(args.restore), confirm_db_name=args.confirm)
            except (ValueError, FileNotFoundError) as exc:
                print(f"ABORTED: {exc}", file=sys.stderr)
                return 1
            print(f"Restored collections: {counts}")
            return 0

        out = create_backup()
        print(f"Backup created: {out} ({out.stat().st_size} bytes)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
