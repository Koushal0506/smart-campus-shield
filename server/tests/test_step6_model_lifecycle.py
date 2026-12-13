"""Step 6 Tests: Persistent GridFS/ai_models registry, promotion gate, feedback loop, and /api/ml/* endpoints."""

from __future__ import annotations

from app.ai.model_lifecycle import (
    _ACTIVE_MODEL_CACHE,
    load_active_model,
    predict_and_log,
    record_verified_feedback,
    register_and_promote_model,
    retrain_with_promotion_gate,
)
from app.services.user_service import create_user


def test_step6_persistent_registry_promotion_gate_and_predict_endpoint(client, db_or_skip) -> None:
    db = db_or_skip
    _ACTIVE_MODEL_CACHE["version"] = None
    _ACTIVE_MODEL_CACHE["bundle"] = None

    # 1. Initial training & GridFS persistence
    first = retrain_with_promotion_gate(db=db)
    assert first["promoted"] is True
    assert db["ai_models"].count_documents({"is_active": True}) == 1
    assert db["ai_model_artifacts.files"].count_documents({}) >= 1

    # 2. Simulate container restart (clear in-memory cache) and reload from MongoDB GridFS
    _ACTIVE_MODEL_CACHE["version"] = None
    _ACTIVE_MODEL_CACHE["bundle"] = None
    loaded = load_active_model(db=db, force_reload=True)
    assert loaded is not None
    assert loaded["version"] == first["version"]

    # 3. Promotion gate rejects a candidate that does NOT beat current active model (1.0000 vs 0.5000)
    rejected = register_and_promote_model(
        bundle=loaded,
        metrics={"test_macro_f1": 0.50},
        dataset_hash="dummy_hash",
        features=["char_wb_tfidf(3,5)"],
        db=db,
    )
    assert rejected["promoted"] is False
    assert "rejected" in rejected["promotion_reason"]
    assert db["ai_models"].find_one({"version": first["version"]})["is_active"] is True

    # 4. Feedback loop stores admin_verified row
    fb = record_verified_feedback(
        sample={"app_exe": "chrome.exe", "domain": "nptel.ac.in", "window_title": "NPTEL Course", "lab_code": "LAB-1"},
        verified_label="Educational",
        actor_email="admin@college.edu",
        db=db,
    )
    assert fb["label_source"] == "admin_verified"

    # 5. /api/ml/models and /api/ml/predict endpoints
    create_user(
        email="mladmin@college.edu",
        name="ML Admin",
        role="super_admin",
        password="AdminStrong!Password123",
        must_change_password=False,
    )
    client.post("/login", data={"email": "mladmin@college.edu", "password": "AdminStrong!Password123"})

    models_resp = client.get("/api/ml/models")
    assert models_resp.status_code == 200
    assert len(models_resp.get_json()["models"]) >= 2

    pred_resp = client.post(
        "/api/ml/predict",
        json={
            "app_exe": "chrome.exe",
            "domain": "poki.com",
            "window_category_hint": "browser_game",
            "lab_id": "LAB-1",
            "session_context": "scheduled_lab",
            "hour_of_day": 14,
            "day_of_week": 2,
            "duration": 120,
            "domain_freq_device": 3,
            "app_freq_device": 4,
            "app_switch_count": 2,
        },
    )
    assert pred_resp.status_code == 200
    pdata = pred_resp.get_json()
    assert pdata["ok"] is True
    assert pdata["raw_top_label"] == "Gaming"
    assert db["ai_predictions"].count_documents({}) >= 1
