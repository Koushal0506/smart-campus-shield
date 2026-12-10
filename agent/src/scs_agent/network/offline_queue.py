"""Disk-backed FIFO offline queue using SQLite + Windows DPAPI row encryption.

Why SQLite + DPAPI:
- SQLite provides atomic ACID transactions (crash-safe across power loss/reboot).
- INTEGER PRIMARY KEY AUTOINCREMENT guarantees strict FIFO ordering and in-order replay.
- Each sample's JSON payload is encrypted via Windows DPAPI (CryptProtectData, user scope)
  so buffered window titles/URLs are protected at rest on disk.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import shutil
import sqlite3
import threading
from typing import Any

from scs_agent.config.dpapi import protect_bytes, unprotect_bytes

_LOGGER = logging.getLogger("scs_agent.offline_queue")
DEFAULT_MAX_QUEUE_SIZE = 5000


class OfflineQueue:
    """Thread-safe, DPAPI-encrypted SQLite FIFO queue for activity samples."""

    def __init__(self, db_path: Path, max_size: int = DEFAULT_MAX_QUEUE_SIZE) -> None:
        self.db_path = Path(db_path)
        self.max_size = max(1, int(max_size))
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            return conn
        except Exception:
            conn.close()
            raise

    def _init_db(self) -> None:
        try:
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS queue (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        payload BLOB NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS meta (
                        key TEXT PRIMARY KEY,
                        value INTEGER NOT NULL
                    )
                    """
                )
                conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('dropped_count', 0)"
                )
                conn.execute("SELECT COUNT(*) FROM queue").fetchone()
                conn.commit()
        except sqlite3.DatabaseError as exc:
            _LOGGER.error("Corrupted offline queue DB detected (%s); recovering cleanly.", exc)
            self._recover_corrupt_db()

    def _recover_corrupt_db(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        backup = self.db_path.with_name(f"{self.db_path.name}.corrupt.{stamp}")
        if self.db_path.exists():
            shutil.move(str(self.db_path), str(backup))
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(self.db_path) + suffix)
            if sidecar.exists():
                sidecar.unlink(missing_ok=True)
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                )
                """
            )
            conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('dropped_count', 0)")
            conn.commit()

    def enqueue(self, samples: list[dict[str, Any]]) -> int:
        """Atomically append samples, enforcing max_size by dropping oldest rows."""
        if not samples:
            return 0
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = [
            (protect_bytes(json.dumps(s, sort_keys=True).encode("utf-8")), now_iso)
            for s in samples
        ]
        with self._lock:
            try:
                with closing(self._connect()) as conn:
                    conn.executemany(
                        "INSERT INTO queue (payload, created_at) VALUES (?, ?)",
                        rows,
                    )
                    total = conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
                    overflow = total - self.max_size
                    if overflow > 0:
                        conn.execute(
                            """
                            DELETE FROM queue WHERE id IN (
                                SELECT id FROM queue ORDER BY id ASC LIMIT ?
                            )
                            """,
                            (overflow,),
                        )
                        conn.execute(
                            "UPDATE meta SET value = value + ? WHERE key = 'dropped_count'",
                            (overflow,),
                        )
                    conn.commit()
                return len(samples)
            except sqlite3.DatabaseError as exc:
                _LOGGER.error("SQLite enqueue error (%s); recovering queue DB.", exc)
                self._recover_corrupt_db()
                return 0

    def peek_batch(self, limit: int = 100) -> list[tuple[int, dict[str, Any]]]:
        """Return up to `limit` (id, sample_dict) pairs in strict FIFO order without deleting."""
        cap = max(1, min(100, int(limit)))
        with self._lock:
            try:
                with closing(self._connect()) as conn:
                    raw_rows = conn.execute(
                        "SELECT id, payload FROM queue ORDER BY id ASC LIMIT ?",
                        (cap,),
                    ).fetchall()
                    valid: list[tuple[int, dict[str, Any]]] = []
                    corrupt_ids: list[int] = []
                    for row_id, blob in raw_rows:
                        try:
                            plaintext = unprotect_bytes(blob)
                            obj = json.loads(plaintext.decode("utf-8"))
                            if isinstance(obj, dict):
                                valid.append((int(row_id), obj))
                            else:
                                corrupt_ids.append(int(row_id))
                        except Exception:
                            corrupt_ids.append(int(row_id))
                    if corrupt_ids:
                        placeholders = ",".join("?" for _ in corrupt_ids)
                        conn.execute(
                            f"DELETE FROM queue WHERE id IN ({placeholders})",
                            corrupt_ids,
                        )
                        conn.execute(
                            "UPDATE meta SET value = value + ? WHERE key = 'dropped_count'",
                            (len(corrupt_ids),),
                        )
                        conn.commit()
                    return valid
            except sqlite3.DatabaseError as exc:
                _LOGGER.error("SQLite peek error (%s); recovering queue DB.", exc)
                self._recover_corrupt_db()
                return []

    def ack_delete(self, row_ids: list[int]) -> int:
        """Delete acknowledged rows ONLY after server 200 OK confirmation."""
        if not row_ids:
            return 0
        with self._lock:
            try:
                with closing(self._connect()) as conn:
                    placeholders = ",".join("?" for _ in row_ids)
                    cur = conn.execute(
                        f"DELETE FROM queue WHERE id IN ({placeholders})",
                        [int(rid) for rid in row_ids],
                    )
                    conn.commit()
                    return int(cur.rowcount)
            except sqlite3.DatabaseError as exc:
                _LOGGER.error("SQLite ack_delete error: %s", exc)
                return 0

    def size(self) -> int:
        with self._lock:
            try:
                with closing(self._connect()) as conn:
                    return int(conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0])
            except sqlite3.DatabaseError:
                return 0

    def dropped_count(self) -> int:
        with self._lock:
            try:
                with closing(self._connect()) as conn:
                    row = conn.execute(
                        "SELECT value FROM meta WHERE key = 'dropped_count'"
                    ).fetchone()
                    return int(row[0]) if row else 0
            except sqlite3.DatabaseError:
                return 0
