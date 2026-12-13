"""Step 6: Persistent ML Model Lifecycle (MongoDB GridFS + ai_models registry + Promotion Gate)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
from typing import Any

import gridfs
import joblib
import numpy as np
from pymongo import DESCENDING
from pymongo.database import Database
from sklearn.metrics import f1_score

from app.ai.activity_classifier import (
    predict_activity_with_threshold,
    records_to_feature_rows,
    train_and_select_classifier,
)
from app.ai.dataset import (
    LABEL_TO_ID,
    collect_admin_verified_from_db,
    generate_bootstrap_dataset,
    split_leakage_free,
)
from app.models.db import get_db

_ACTIVE_MODEL_CACHE: dict[str, Any] = {"version": None, "bundle": None}


def compute_dataset_hash(records: list[dict[str, Any]]) -> str:
    """Compute a deterministic SHA-256 hash over normalized training records."""
    h = hashlib.sha256()
    for row in sorted(records, key=lambda r: (str(r.get("timestamp", "")), str(r.get("app_exe", "")), str(r.get("domain", "")))):
        h.update(json.dumps(row, sort_keys=True, default=str).encode("utf-8"))
    return h.hexdigest()


def _gridfs_bucket(db: Database) -> gridfs.GridFS:
    return gridfs.GridFS(db, collection="ai_model_artifacts")


def register_and_promote_model(
    *,
    bundle: dict[str, Any],
    metrics: dict[str, Any],
    dataset_hash: str,
    features: list[str],
    db: Database | None = None,
    force_promote: bool = False,
) -> dict[str, Any]:
    """Save joblib artifact to MongoDB GridFS, register in ai_models, and enforce promotion gate."""
    target_db = db if db is not None else get_db()
    now = datetime.now(timezone.utc)
    version = f"v{now.strftime('%Y%m%d_%H%M%S_%f')}"

    buf = io.BytesIO()
    joblib.dump(bundle, buf)
    artifact_bytes = buf.getvalue()
    fs = _gridfs_bucket(target_db)
    gridfs_id = fs.put(artifact_bytes, filename=f"activity_classifier_{version}.joblib", version=version)

    active_doc = target_db["ai_models"].find_one({"model_type": "activity_classifier", "is_active": True})
    candidate_f1 = float(metrics.get("test_macro_f1", 0.0))
    current_f1 = float((active_doc or {}).get("metrics", {}).get("test_macro_f1", -1.0))

    should_promote = force_promote or (active_doc is None) or (candidate_f1 > current_f1)
    if should_promote:
        target_db["ai_models"].update_many(
            {"model_type": "activity_classifier", "is_active": True},
            {"$set": {"is_active": False, "demoted_at": now}},
        )
        promo_reason = "initial_model" if active_doc is None else ("forced_promotion" if force_promote else "beat_current_on_fixed_test")
    else:
        promo_reason = f"rejected_did_not_beat_active ({candidate_f1:.4f} <= {current_f1:.4f})"

    doc = {
        "version": version,
        "model_type": "activity_classifier",
        "selected_family": bundle.get("selected_family", "unknown"),
        "selected_config": bundle.get("selected_config", ""),
        "dataset_hash": dataset_hash,
        "metrics": metrics,
        "features": features,
        "gridfs_id": gridfs_id,
        "artifact_size_bytes": len(artifact_bytes),
        "is_active": bool(should_promote),
        "promotion_reason": promo_reason,
        "trained_at": now,
    }
    res = target_db["ai_models"].insert_one(doc)
    doc["_id"] = res.inserted_id

    if should_promote:
        _ACTIVE_MODEL_CACHE["version"] = version
        _ACTIVE_MODEL_CACHE["bundle"] = bundle

    return {
        "version": version,
        "promoted": bool(should_promote),
        "promotion_reason": promo_reason,
        "candidate_test_macro_f1": candidate_f1,
        "previous_test_macro_f1": current_f1 if active_doc is not None else None,
        "dataset_hash": dataset_hash,
    }


def load_active_model(*, db: Database | None = None, force_reload: bool = False) -> dict[str, Any] | None:
    """Load the active activity_classifier bundle from MongoDB GridFS into memory."""
    target_db = db if db is not None else get_db()
    active_doc = target_db["ai_models"].find_one(
        {"model_type": "activity_classifier", "is_active": True},
        sort=[("trained_at", DESCENDING)],
    )
    if active_doc is None:
        return None

    ver = str(active_doc["version"])
    if not force_reload and _ACTIVE_MODEL_CACHE["version"] == ver and _ACTIVE_MODEL_CACHE["bundle"] is not None:
        return _ACTIVE_MODEL_CACHE["bundle"]

    fs = _gridfs_bucket(target_db)
    raw_bytes = fs.get(active_doc["gridfs_id"]).read()
    bundle = joblib.load(io.BytesIO(raw_bytes))
    bundle["version"] = ver
    _ACTIVE_MODEL_CACHE["version"] = ver
    _ACTIVE_MODEL_CACHE["bundle"] = bundle
    return bundle


def record_verified_feedback(
    *,
    sample: dict[str, Any],
    verified_label: str,
    actor_email: str,
    db: Database | None = None,
) -> dict[str, Any]:
    """Store human-verified label into training_samples for future manual retraining."""
    target_db = db if db is not None else get_db()
    text = " | ".join(
        p
        for p in (
            str(sample.get("app_exe") or sample.get("app_name") or "").strip(),
            str(sample.get("window_title") or "").strip(),
            str(sample.get("domain") or "").strip(),
        )
        if p
    )
    doc = {
        "text": text,
        "label": verified_label,
        "label_source": "admin_verified",
        "verified_by": actor_email,
        "device_id": sample.get("device_id"),
        "lab_code": sample.get("lab_code"),
        "created_at": datetime.now(timezone.utc),
    }
    res = target_db["training_samples"].insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc


def retrain_with_promotion_gate(
    *,
    db: Database | None = None,
    confidence_threshold: float = 0.60,
) -> dict[str, Any]:
    """Manually retrain classifier using bootstrap + admin_verified DB rows and compare on fixed test set."""
    target_db = db if db is not None else get_db()
    bootstrap = generate_bootstrap_dataset(seed=42)
    verified = collect_admin_verified_from_db(target_db)
    combined = bootstrap + verified
    dataset_hash = compute_dataset_hash(combined)

    # Fixed held-out test set for fair comparison against current active model
    splits = split_leakage_free(combined, strategy="device_group", random_state=42)
    fixed_test_rows = records_to_feature_rows(splits["test"])
    y_test = np.array([LABEL_TO_ID[r["verified_label"]] for r in splits["test"]])

    res = train_and_select_classifier(
        combined,
        split_strategy="device_group",
        confidence_threshold=confidence_threshold,
        artifact_dir=None,
    )
    bundle = {
        "model": res["model"],
        "confidence_threshold": confidence_threshold,
        "selected_family": res["selected_family"],
        "selected_config": res["selected_config"],
    }

    # Evaluate current active model (if any) on the exact same fixed test set
    current_bundle = load_active_model(db=target_db, force_reload=True)
    current_fixed_f1: float | None = None
    if current_bundle is not None:
        cur_preds = current_bundle["model"].predict(fixed_test_rows)
        current_fixed_f1 = round(float(f1_score(y_test, cur_preds, average="macro", zero_division=0)), 4)

    cand_fixed_f1 = round(float(res["test_macro_f1"]), 4)
    metrics = {
        "test_macro_f1": cand_fixed_f1,
        "current_active_fixed_test_f1": current_fixed_f1,
        "split_sizes": res["split_sizes"],
        "admin_verified_count": len(verified),
        "bootstrap_count": len(bootstrap),
    }
    features = [
        "char_wb_tfidf(3,5)",
        "word_tfidf(1,2)",
        "lab_id",
        "session_context",
        "hour_of_day",
        "day_of_week",
        "duration",
        "domain_freq_device",
        "app_freq_device",
        "app_switch_count",
    ]
    return register_and_promote_model(
        bundle=bundle,
        metrics=metrics,
        dataset_hash=dataset_hash,
        features=features,
        db=target_db,
    )


def predict_and_log(
    sample: dict[str, Any],
    *,
    db: Database | None = None,
    confidence_threshold: float | None = None,
) -> dict[str, Any]:
    """Run startup-loaded model inference and persist prediction separately in ai_predictions."""
    target_db = db if db is not None else get_db()
    bundle = load_active_model(db=target_db)
    if bundle is None:
        return {
            "ok": False,
            "predicted_label": "Unknown",
            "confidence": 0.0,
            "model_version": "unavailable",
            "gated_to_unknown": True,
        }
    pred = predict_activity_with_threshold(bundle, sample, confidence_threshold=confidence_threshold)
    pred_doc = {
        "device_id": sample.get("device_id"),
        "lab_id": sample.get("lab_id") or sample.get("lab_code"),
        "app_exe": sample.get("app_exe") or sample.get("app_name"),
        "domain": sample.get("domain"),
        "predicted_label": pred["predicted_label"],
        "raw_top_label": pred["raw_top_label"],
        "confidence": pred["confidence"],
        "threshold": pred["threshold"],
        "gated_to_unknown": pred["gated_to_unknown"],
        "model_version": bundle.get("version", "unknown"),
        "created_at": datetime.now(timezone.utc),
    }
    res = target_db["ai_predictions"].insert_one(pred_doc)
    return {
        "ok": True,
        "prediction_id": str(res.inserted_id),
        "model_version": bundle.get("version", "unknown"),
        **pred,
    }
