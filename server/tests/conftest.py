"""Pytest fixtures for Smart Campus Shield AI server tests."""

from __future__ import annotations

import sys
from pathlib import Path
import pytest

# Ensure server/ is importable when running pytest from workspace root or server/.
_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app import create_app
from app.extensions import mongo
from app.models.db import get_db, ping_db


@pytest.fixture()
def app():
    """Create a Flask app configured for TestingConfig with an isolated test DB."""
    application = create_app("testing")
    yield application

    # Clean up test database collections between tests if MongoDB is reachable.
    if ping_db():
        db = get_db()
        for name in db.list_collection_names():
            db.drop_collection(name)
    mongo.close()


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


@pytest.fixture()
def db_or_skip(app):
    """Return the test MongoDB handle or skip clearly if MongoDB is unavailable."""
    if not ping_db():
        pytest.skip("MongoDB is not reachable on configured MONGO_URI; skipping DB test.")
    return get_db()
