"""Data retention and orphaned upload cleanup utilities."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from pymongo.database import Database

from app.models.db import get_db


def cleanup_orphaned_uploads(
    upload_dir: str | Path,
    *,
    max_age_days: int = 90,
    db: Database | None = None,
) -> int:
    """Remove unreferenced upload files older than max_age_days while preserving audit files."""
    target_dir = Path(upload_dir)
    if not target_dir.exists():
        return 0

    target_db = db if db is not None else get_db()
    referenced: set[str] = set()
    for doc in target_db["timetables"].find({}, {"stored_filename": 1}):
        if doc.get("stored_filename"):
            referenced.add(str(doc["stored_filename"]))
    for doc in target_db["ocr_jobs"].find({}, {"stored_filename": 1}):
        if doc.get("stored_filename"):
            referenced.add(str(doc["stored_filename"]))

    cutoff_ts = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).timestamp()
    removed = 0
    for item in target_dir.iterdir():
        if not item.is_file() or item.name == ".gitkeep":
            continue
        if item.name in referenced:
            continue
        if item.stat().st_mtime < cutoff_ts:
            item.unlink()
            removed += 1
    return removed
