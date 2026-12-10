"""Flask extension instances initialized via the application factory."""

from __future__ import annotations

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_socketio import SocketIO
from flask_wtf.csrf import CSRFProtect
from pymongo import MongoClient

csrf = CSRFProtect()
socketio = SocketIO(cors_allowed_origins=None, async_mode="threading")
limiter = Limiter(key_func=get_remote_address)


class MongoExtension:
    """Lightweight wrapper holding the PyMongo client and database handle."""

    def __init__(self) -> None:
        self.client: MongoClient | None = None
        self.db_name: str | None = None

    def init_app(self, uri: str, db_name: str, timeout_ms: int = 2000) -> None:
        """Create a PyMongo client configured with a bounded selection timeout."""
        # Closing any previous client prevents socket leaks across test app instances.
        if self.client is not None:
            self.client.close()
        self.client = MongoClient(
            uri,
            serverSelectionTimeoutMS=timeout_ms,
            tz_aware=True,
        )
        self.db_name = db_name

    def close(self) -> None:
        """Close the underlying MongoClient if initialized."""
        if self.client is not None:
            self.client.close()
            self.client = None


mongo = MongoExtension()
