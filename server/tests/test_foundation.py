"""Phase 2 foundation tests: app factory, config, health, error handlers, indexes."""

from __future__ import annotations

from datetime import datetime
import pytest

from app import create_app
from app.config import ProductionConfig, TestingConfig
from app.models.indexes import ensure_indexes


def test_app_factory_loads_testing_config(app):
    """create_app('testing') returns a configured Flask app in testing mode."""
    assert app.config["TESTING"] is True
    assert app.config["MONGO_DB_NAME"] == TestingConfig.MONGO_DB_NAME


@pytest.mark.parametrize(
    "bad_secret",
    [
        "",
        "short-secret",
        "your-secret-key-here",
        "changeme",
    ],
)
def test_production_config_rejects_missing_or_weak_secret(monkeypatch, bad_secret):
    """ProductionConfig must refuse to start with missing, short, or placeholder SECRET_KEY."""
    monkeypatch.setenv("SECRET_KEY", bad_secret)
    monkeypatch.setenv("MONGO_URI", "mongodb://localhost:27017/")
    with pytest.raises(RuntimeError):
        ProductionConfig.validate()


def test_production_config_accepts_strong_secret(monkeypatch):
    """ProductionConfig accepts a 32+ char non-placeholder SECRET_KEY and MONGO_URI."""
    monkeypatch.setenv("SECRET_KEY", "a" * 32)
    monkeypatch.setenv("MONGO_URI", "mongodb://localhost:27017/")
    ProductionConfig.validate()
    assert ProductionConfig.SECRET_KEY == "a" * 32


def test_health_endpoint_response_shape(client):
    """GET /api/health returns Contract-compliant JSON with app/database status and UTC time."""
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["status"]["app"] == "up"
    assert data["status"]["database"] in {"up", "down"}
    assert data["time"].endswith("Z")
    # Verify ISO 8601 UTC timestamp parses cleanly.
    datetime.fromisoformat(data["time"].replace("Z", "+00:00"))


def test_error_handler_returns_json_for_api_404(client):
    """Unknown /api/ paths return JSON error envelope with status 404."""
    resp = client.get("/api/nonexistent-endpoint")
    assert resp.status_code == 404
    assert resp.is_json
    data = resp.get_json()
    assert data["ok"] is False
    assert isinstance(data["error"], str) and len(data["error"]) > 0


def test_error_handler_returns_html_for_non_api_404(client):
    """Unknown non-API paths return an HTML error page with status 404."""
    resp = client.get("/nonexistent-page")
    assert resp.status_code == 404
    assert "text/html" in resp.content_type
    assert b"Error 404" in resp.data


def test_ensure_indexes_is_idempotent(app, db_or_skip):
    """Running ensure_indexes() twice against MongoDB succeeds without error."""
    with app.app_context():
        first = ensure_indexes(db=db_or_skip)
        second = ensure_indexes(db=db_or_skip)
        assert len(first) > 0
        assert first == second
