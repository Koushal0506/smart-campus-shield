"""Admin routes for detection rules, whitelists, AI sample labeling, and model lifecycle."""

from __future__ import annotations

from datetime import datetime, timezone
from bson import ObjectId
from flask import Blueprint, g, jsonify, redirect, render_template, request, url_for

from app.ai.classifier import rollback_classifier, train_classifier
from app.ai.model_lifecycle import load_active_model, predict_and_log, retrain_with_promotion_gate
from app.ai.orchestrator import get_ai_orchestrator
from app.models.db import get_db
from app.security.decorators import permission_required
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.audit_service import log_event
from app.services.detection_service import (
    RESTRICTED_CATEGORIES,
    add_lab_whitelist,
    add_restricted_app,
    add_restricted_domain,
    get_detection_settings,
    seed_restricted_rules,
    update_detection_settings,
)
from app.services.lab_service import get_labs_for_user

detection_bp = Blueprint("detection", __name__)


@detection_bp.get("/detection/rules")
@permission_required("devices.manage")
def rules_index():
    """Render restricted domains/apps, lab whitelists, and detection thresholds."""
    db = get_db()
    domains = list(db["restricted_domains"].find({}).sort("domain", 1))
    apps = list(db["restricted_apps"].find({}).sort("app_name", 1))
    whitelists = list(db["lab_whitelists"].find({}).sort("lab_code", 1))
    labs = get_labs_for_user(g.current_user)
    cfg = get_detection_settings(db)
    provider_availability = get_ai_orchestrator().get_provider_availability()
    return render_template(
        "detection/rules.html",
        domains=domains,
        apps=apps,
        whitelists=whitelists,
        labs=labs,
        categories=RESTRICTED_CATEGORIES,
        cfg=cfg,
        provider_availability=provider_availability,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@detection_bp.post("/detection/rules/seed")
@permission_required("devices.manage")
def rules_seed():
    """Load curated seed rules into MongoDB."""
    counts = seed_restricted_rules()
    log_event(
        actor_id=g.current_user.get("_id"),
        action="rules_seeded",
        target="restricted_rules",
        ip=request.remote_addr,
        outcome="success",
        details=counts,
    )
    return redirect(
        url_for(
            "detection.rules_index",
            message=f"Seeded {counts['domains']} domains and {counts['apps']} apps.",
        )
    )


@detection_bp.post("/detection/rules/domain")
@permission_required("devices.manage")
def rules_add_domain():
    """Add a restricted domain rule."""
    try:
        add_restricted_domain(request.form.get("domain"), request.form.get("category"))
    except ValidationError as exc:
        return redirect(url_for("detection.rules_index", error=str(exc)))
    log_event(
        actor_id=g.current_user.get("_id"),
        action="rule_domain_added",
        target=str(request.form.get("domain")),
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.rules_index", message="Domain rule saved."))


@detection_bp.post("/detection/rules/domain/<item_id>/toggle")
@permission_required("devices.manage")
def rules_toggle_domain(item_id: str):
    """Enable or disable a restricted domain rule without deleting it."""
    db = get_db()
    try:
        oid = ObjectId(item_id)
    except Exception:
        return redirect(url_for("detection.rules_index", error="Invalid domain rule ID."))
    doc = db["restricted_domains"].find_one({"_id": oid})
    if not doc:
        return redirect(url_for("detection.rules_index", error="Domain rule not found."))
    new_enabled = not bool(doc.get("enabled", True))
    db["restricted_domains"].update_one(
        {"_id": oid},
        {"$set": {"enabled": new_enabled, "updated_at": datetime.now(timezone.utc)}},
    )
    log_event(
        actor_id=g.current_user.get("_id"),
        action="rule_domain_toggled",
        target=str(doc.get("domain")),
        ip=request.remote_addr,
        outcome="success",
        details={"enabled": new_enabled},
    )
    state_label = "enabled" if new_enabled else "disabled"
    return redirect(url_for("detection.rules_index", message=f"Domain {doc.get('domain')} {state_label}."))


@detection_bp.post("/detection/rules/app")
@permission_required("devices.manage")
def rules_add_app():
    """Add a restricted application process rule."""
    try:
        add_restricted_app(request.form.get("app_name"), request.form.get("category"))
    except ValidationError as exc:
        return redirect(url_for("detection.rules_index", error=str(exc)))
    log_event(
        actor_id=g.current_user.get("_id"),
        action="rule_app_added",
        target=str(request.form.get("app_name")),
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.rules_index", message="App rule saved."))


@detection_bp.post("/detection/rules/whitelist")
@permission_required("devices.manage")
def rules_add_whitelist():
    """Add a lab-specific domain or app whitelist exception."""
    try:
        add_lab_whitelist(
            request.form.get("lab_code"),
            request.form.get("item_type"),
            request.form.get("value"),
            request.form.get("subject", ""),
        )
    except ValidationError as exc:
        return redirect(url_for("detection.rules_index", error=str(exc)))
    log_event(
        actor_id=g.current_user.get("_id"),
        action="lab_whitelist_added",
        target=str(request.form.get("lab_code")),
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.rules_index", message="Whitelist entry saved."))


@detection_bp.post("/detection/rules/delete/<collection_name>/<item_id>")
@permission_required("devices.manage")
def rules_delete_item(collection_name: str, item_id: str):
    """Delete a rule or whitelist entry."""
    if collection_name not in {"restricted_domains", "restricted_apps", "lab_whitelists"}:
        return redirect(url_for("detection.rules_index", error="Invalid rule collection."))
    if not ObjectId.is_valid(item_id):
        return redirect(url_for("detection.rules_index", error="Invalid rule ID."))
    get_db()[collection_name].delete_one({"_id": ObjectId(item_id)})
    log_event(
        actor_id=g.current_user.get("_id"),
        action="rule_deleted",
        target=f"{collection_name}:{item_id}",
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.rules_index", message="Rule removed."))


@detection_bp.get("/detection/ai")
@permission_required("settings.manage")
def ai_review_index():
    """Render AI review queue, admin-labeled training samples, and model controls."""
    db = get_db()
    review_items = list(db["ai_review_queue"].find({"status": "needs_review"}).sort("created_at", -1).limit(50))
    labeled_samples = list(db["training_samples"].find({}).sort("created_at", -1).limit(50))
    labels = list(RESTRICTED_CATEGORIES) + ["safe"]
    return render_template(
        "detection/ai_review.html",
        review_items=review_items,
        labeled_samples=labeled_samples,
        labels=labels,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@detection_bp.post("/detection/ai/label")
@permission_required("settings.manage")
def ai_add_label():
    """Add an admin-labeled sample to training_samples (and mark queue item reviewed)."""
    labels = list(RESTRICTED_CATEGORIES) + ["safe"]
    try:
        text = require_string(request.form.get("text"), "text", min_len=3, max_len=500)
        label = validate_choice(request.form.get("label"), labels, "label")
    except ValidationError as exc:
        return redirect(url_for("detection.ai_review_index", error=str(exc)))

    db = get_db()
    db["training_samples"].insert_one(
        {
            "text": text,
            "label": label,
            "source": "admin_reviewed",
            "created_at": datetime.now(timezone.utc),
        }
    )
    queue_id = request.form.get("queue_id")
    if queue_id and ObjectId.is_valid(queue_id):
        db["ai_review_queue"].update_one(
            {"_id": ObjectId(queue_id)},
            {"$set": {"status": "labeled", "reviewed_label": label}},
        )

    log_event(
        actor_id=g.current_user.get("_id"),
        action="ai_sample_labeled",
        target=label,
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.ai_review_index", message="Training sample saved."))


@detection_bp.post("/detection/ai/retrain")
@permission_required("settings.manage")
def ai_retrain():
    """Retrain the TF-IDF + LogisticRegression classifier using seed + admin samples."""
    metrics = train_classifier(db=get_db())
    log_event(
        actor_id=g.current_user.get("_id"),
        action="ai_model_retrained",
        target=metrics["version"],
        ip=request.remote_addr,
        outcome="success",
        details={"accuracy": metrics["accuracy"], "macro_f1": metrics["macro_f1"]},
    )
    return redirect(
        url_for(
            "detection.ai_review_index",
            message=f"Trained {metrics['version']} (accuracy={metrics['accuracy']:.3f}, macro_f1={metrics['macro_f1']:.3f}).",
        )
    )


@detection_bp.post("/detection/ai/rollback")
@permission_required("settings.manage")
def ai_rollback():
    """Roll back to the previous classifier model artifact."""
    ok = rollback_classifier()
    if not ok:
        return redirect(url_for("detection.ai_review_index", error="No previous model available for rollback."))
    log_event(
        actor_id=g.current_user.get("_id"),
        action="ai_model_rolled_back",
        target="classifier_latest",
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.ai_review_index", message="Rolled back to previous model."))


@detection_bp.post("/detection/settings")
@permission_required("settings.manage")
def detection_settings_save():
    """Update real-time detection thresholds, auto-close policy, and LLM explainer settings."""
    try:
        conf_raw = float(request.form.get("ai_confidence_threshold", "0.65"))
        if not (0.3 <= conf_raw <= 0.99):
            raise ValidationError("Confidence threshold must be between 0.30 and 0.99.")
        cooldown_raw = int(request.form.get("cooldown_minutes", "10"))
        if not (0 <= cooldown_raw <= 120):
            raise ValidationError("Cooldown minutes must be between 0 and 120.")
        llm_prov = validate_choice(
            (request.form.get("llm_provider") or "none").strip().lower(),
            ("none", "gemini", "groq"),
            "llm_provider",
        )
        llm_fallback = validate_choice(
            (request.form.get("llm_fallback_provider") or "none").strip().lower(),
            ("none", "gemini", "groq"),
            "llm_fallback_provider",
        )
        selected_cats = [
            c for c in request.form.getlist("restricted_categories") if c in RESTRICTED_CATEGORIES
        ]
        if not selected_cats:
            selected_cats = list(RESTRICTED_CATEGORIES)
    except (ValueError, ValidationError) as exc:
        return redirect(url_for("detection.rules_index", error=str(exc)))

    update_detection_settings(
        {
            "ai_confidence_threshold": conf_raw,
            "cooldown_minutes": cooldown_raw,
            "auto_close_tabs_enabled": request.form.get("auto_close_tabs_enabled") == "on",
            "warn_before_close": request.form.get("warn_before_close") == "on",
            "llm_provider": llm_prov,
            "llm_fallback_provider": llm_fallback,
            "restricted_categories": selected_cats,
        }
    )
    get_ai_orchestrator().configure_llm_routing(primary_llm=llm_prov, fallback_llm=llm_fallback)
    log_event(
        actor_id=g.current_user.get("_id"),
        action="detection_settings_updated",
        target="detection_config",
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("detection.rules_index", message="Real-time detection settings saved."))


@detection_bp.get("/api/ml/models")
@permission_required("settings.manage")
def api_ml_models():
    """List registered ML model versions in MongoDB ai_models."""
    db = get_db()
    rows = []
    for doc in db["ai_models"].find({}, {"_id": 0, "gridfs_id": 0}).sort("trained_at", -1).limit(20):
        if doc.get("trained_at"):
            doc["trained_at"] = doc["trained_at"].isoformat()
        if doc.get("demoted_at"):
            doc["demoted_at"] = doc["demoted_at"].isoformat()
        rows.append(doc)
    return jsonify({"ok": True, "models": rows}), 200


@detection_bp.post("/api/ml/retrain")
@permission_required("settings.manage")
def api_ml_retrain():
    """Manual-triggered retraining with fixed-test-set promotion gate."""
    res = retrain_with_promotion_gate(db=get_db())
    log_event(
        actor_id=g.current_user.get("_id"),
        action="ml_model_retrained",
        target=res["version"],
        ip=request.remote_addr,
        outcome="success",
        details={"promoted": res["promoted"], "reason": res["promotion_reason"]},
    )
    return jsonify({"ok": True, **res}), 200


@detection_bp.post("/api/ml/predict")
@permission_required("devices.view")
def api_ml_predict():
    """Lightweight Flask inference endpoint using startup-loaded active model."""
    payload = request.get_json(silent=True) or {}
    result = predict_and_log(payload, db=get_db())
    return jsonify(result), (200 if result.get("ok") else 503)
