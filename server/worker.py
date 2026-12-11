"""Standalone Multi-Agent AI & Email Background Worker for Smart Campus Shield AI.

Run as a separate Railway worker service (`python worker.py`) with no public HTTP port.
Handles:
- Pending/failed AI incident explanation & recommendation enrichment (with atomic lease locks).
- Pending/retryable outbound SMTP notification jobs.
- Graceful MongoDB reconnection and SIGINT/SIGTERM shutdown.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import os
import signal
import sys
import time

from pymongo import ReturnDocument

from app import create_app
from app.models.db import get_db, ping_db
from app.services.detection_service import enrich_incident_ai_explanation, get_detection_settings
from app.services.email_service import recover_pending_email_jobs

_LOGGER = logging.getLogger("scs.worker")
_STOP_REQUESTED = False


def _handle_signal(signum, _frame) -> None:
    global _STOP_REQUESTED
    _LOGGER.info("Worker received signal %s; shutting down after current cycle.", signum)
    _STOP_REQUESTED = True


def run_worker_cycle() -> dict[str, int]:
    """Execute one idempotent worker cycle for AI enrichment and email retries."""
    if not ping_db():
        _LOGGER.warning("MongoDB unreachable during worker cycle; will retry next cycle.")
        return {"ai_processed": 0, "emails_recovered": 0}

    db = get_db()
    cfg = get_detection_settings(db=db)
    llm_provider = str(cfg.get("llm_provider") or "auto")
    fallback_provider = str(cfg.get("llm_fallback_provider") or "none")
    now = datetime.now(timezone.utc)
    lease_until = now + timedelta(minutes=2)
    ai_processed = 0

    for _ in range(10):
        inc = db["incidents"].find_one_and_update(
            {
                "ai_explanation_status": {"$in": ["pending", "failed"]},
                "ai_retry_count": {"$lt": 3} if False else {"$exists": True},
                "$or": [
                    {"ai_worker_lock_until": {"$exists": False}},
                    {"ai_worker_lock_until": None},
                    {"ai_worker_lock_until": {"$lt": now}},
                ],
            },
            {
                "$set": {"ai_worker_lock_until": lease_until, "updated_at": now},
                "$inc": {"ai_retry_count": 1},
            },
            return_document=ReturnDocument.AFTER,
        )
        # Fallback for incidents created without ai_retry_count field yet.
        if inc is None:
            inc = db["incidents"].find_one_and_update(
                {
                    "ai_explanation_status": {"$in": ["pending", "failed"]},
                    "ai_retry_count": {"$exists": False},
                    "$or": [
                        {"ai_worker_lock_until": {"$exists": False}},
                        {"ai_worker_lock_until": None},
                        {"ai_worker_lock_until": {"$lt": now}},
                    ],
                },
                {
                    "$set": {"ai_worker_lock_until": lease_until, "ai_retry_count": 1, "updated_at": now},
                },
                return_document=ReturnDocument.AFTER,
            )
        if inc is None:
            break
        if int(inc.get("ai_retry_count", 0)) > 3:
            db["incidents"].update_one(
                {"_id": inc["_id"]},
                {"$set": {"ai_explanation_status": "skipped", "ai_worker_lock_until": None}},
            )
            continue

        try:
            enrich_incident_ai_explanation(
                inc,
                llm_provider=llm_provider,
                fallback_provider=fallback_provider,
                db=db,
            )
            ai_processed += 1
        except Exception as exc:
            _LOGGER.warning("AI enrichment failed for incident %s: %s", inc.get("_id"), exc)
        finally:
            db["incidents"].update_one({"_id": inc["_id"]}, {"$set": {"ai_worker_lock_until": None}})

    emails_recovered = recover_pending_email_jobs(db=db)
    return {"ai_processed": ai_processed, "emails_recovered": emails_recovered}


def main() -> int:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    app = create_app(os.environ.get("FLASK_ENV", "production"))
    poll_seconds = max(5, int(os.environ.get("WORKER_POLL_INTERVAL_SECONDS", "10")))
    _LOGGER.info("Smart Campus Shield AI Worker started (poll=%ss).", poll_seconds)

    with app.app_context():
        while not _STOP_REQUESTED:
            try:
                stats = run_worker_cycle()
                if stats["ai_processed"] or stats["emails_recovered"]:
                    _LOGGER.info("Worker cycle completed: %s", stats)
            except Exception as exc:
                _LOGGER.exception("Unhandled error in worker cycle: %s", exc)
            for _ in range(poll_seconds):
                if _STOP_REQUESTED:
                    break
                time.sleep(1)

    _LOGGER.info("Smart Campus Shield AI Worker stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
