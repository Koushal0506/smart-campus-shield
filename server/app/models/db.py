"""MongoDB connection management and health-check helpers."""

from __future__ import annotations

from flask import Flask
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.extensions import mongo


def get_db() -> Database:
    """Return the active PyMongo Database handle."""
    if mongo.client is None or not mongo.db_name:
        raise RuntimeError("MongoDB client has not been initialized. Call init_db(app) first.")
    return mongo.client[mongo.db_name]


def ping_db() -> bool:
    """Return True if MongoDB responds to a ping command, False otherwise."""
    if mongo.client is None:
        return False
    try:
        mongo.client.admin.command("ping")
        return True
    except PyMongoError:
        return False


def init_db(app: Flask) -> bool:
    """Initialize MongoClient and verify connectivity at startup."""
    uri = app.config["MONGO_URI"]
    db_name = app.config["MONGO_DB_NAME"]
    timeout_ms = int(app.config.get("MONGO_SERVER_SELECTION_TIMEOUT_MS", 2000))

    mongo.init_app(uri=uri, db_name=db_name, timeout_ms=timeout_ms)

    try:
        if mongo.client is None:
            raise RuntimeError("MongoClient initialization returned None.")
        mongo.client.admin.command("ping")
        app.logger.info("MongoDB startup ping succeeded (db=%s).", db_name)
        return True
    except PyMongoError as exc:
        app.logger.error(
            "MongoDB startup ping failed (db=%s): %s",
            db_name,
            exc.__class__.__name__,
        )
        if app.config.get("FAIL_FAST_ON_DB_ERROR", False):
            raise RuntimeError(
                "MongoDB is unreachable and FAIL_FAST_ON_DB_ERROR is enabled."
            ) from exc
        return False
