"""Step 3: Per-lab Behavioral Anomaly Detection (IsolationForest, LOF, One-Class SVM).

Anomaly does NOT equal misconduct. Outputs a normalized anomaly score,
boolean flag, and top contributing z-score factors relative to the lab baseline.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

ANOMALY_FEATURE_NAMES: tuple[str, ...] = (
    "unique_apps_per_hour",
    "category_entropy",
    "switch_rate",
    "off_hours_ratio",
    "non_academic_ratio",
    "mean_duration",
)

_ACADEMIC_CATEGORIES: frozenset[str] = frozenset({"Educational", "Programming", "Research"})


def _shannon_entropy(items: list[str]) -> float:
    if not items:
        return 0.0
    counts = Counter(items)
    total = len(items)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def extract_lab_window_features(window: list[dict[str, Any]]) -> dict[str, float]:
    """Compute per-window behavioral features (app frequency, category sequence, time-of-day)."""
    if not window:
        return {k: 0.0 for k in ANOMALY_FEATURE_NAMES}

    total_sec = sum(max(1, int(r.get("duration", 10) or 10)) for r in window)
    hours = max(total_sec / 3600.0, 1.0 / 60.0)
    unique_apps = len({str(r.get("app_exe") or r.get("app_name") or "").lower() for r in window})

    switches = 0
    prev_app = None
    off_hours_count = 0
    non_acad_count = 0
    categories: list[str] = []

    for r in window:
        app = str(r.get("app_exe") or r.get("app_name") or "").lower()
        if prev_app is not None and app != prev_app:
            switches += 1
        prev_app = app

        hr = int(r.get("hour_of_day", 12))
        ctx = str(r.get("session_context") or "").lower()
        if ctx == "off_hours" or hr < 7 or hr >= 20:
            off_hours_count += 1

        cat = str(r.get("verified_label") or r.get("predicted_label") or "Unknown")
        categories.append(cat)
        if cat not in _ACADEMIC_CATEGORIES:
            non_acad_count += 1

    n = len(window)
    return {
        "unique_apps_per_hour": round(unique_apps / hours, 3),
        "category_entropy": _shannon_entropy(categories),
        "switch_rate": round(switches / max(n - 1, 1), 3),
        "off_hours_ratio": round(off_hours_count / n, 3),
        "non_academic_ratio": round(non_acad_count / n, 3),
        "mean_duration": round(total_sec / n, 2),
    }


def _build_lab_windows(records: list[dict[str, Any]], window_size: int = 5) -> dict[str, list[dict[str, Any]]]:
    """Group records by lab_id -> chronological fixed-size windows with normal/outlier ground truth."""
    by_lab_dev: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        lab = str(r.get("lab_id") or "GENERAL").upper()
        dev = str(r.get("pseudonymous_device_id") or r.get("device_id") or "DEV")
        by_lab_dev[(lab, dev)].append(r)

    windows_by_lab: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for (lab, _dev), rows in by_lab_dev.items():
        rows.sort(key=lambda x: str(x.get("timestamp", "")))
        for i in range(0, len(rows), window_size):
            chunk = rows[i : i + window_size]
            if len(chunk) < 3:
                continue
            feats = extract_lab_window_features(chunk)
            # Proxy evaluation label for benchmark comparison only: off-hours or suspicious burst
            is_outlier_gt = int(
                any(r.get("verified_label") in {"Suspicious", "Restricted"} for r in chunk)
                or feats["off_hours_ratio"] >= 0.5
            )
            windows_by_lab[lab].append({"features": feats, "is_outlier_gt": is_outlier_gt})
    return windows_by_lab


def compare_and_train_lab_anomalies(
    records: list[dict[str, Any]],
    *,
    window_size: int = 5,
    artifact_dir: Path | None = None,
) -> dict[str, Any]:
    """Train per-lab IsolationForest baseline and compare against LOF and One-Class SVM."""
    windows_by_lab = _build_lab_windows(records, window_size=window_size)
    all_vecs: list[list[float]] = []
    all_gt: list[int] = []
    for lab_rows in windows_by_lab.values():
        for w in lab_rows:
            all_vecs.append([w["features"][k] for k in ANOMALY_FEATURE_NAMES])
            all_gt.append(w["is_outlier_gt"])

    X_all = np.array(all_vecs, dtype=np.float64)
    y_gt = np.array(all_gt, dtype=int)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_all)

    # Fit normal-only subset for novelty detectors (LOF, OneClassSVM) when normal rows exist
    normal_mask = y_gt == 0
    X_normal = X_scaled[normal_mask] if np.sum(normal_mask) >= 5 else X_scaled

    models: dict[str, Any] = {
        "IsolationForest": IsolationForest(n_estimators=150, contamination=0.15, random_state=42),
        "LocalOutlierFactor": LocalOutlierFactor(n_neighbors=min(10, max(2, len(X_normal) - 1)), novelty=True, contamination=0.15),
        "OneClassSVM": OneClassSVM(kernel="rbf", nu=0.15, gamma="scale"),
    }

    comparison: list[dict[str, Any]] = []
    for name, est in models.items():
        if name == "IsolationForest":
            est.fit(X_scaled)
        else:
            est.fit(X_normal)
        preds = (est.predict(X_scaled) == -1).astype(int)
        raw_scores = -est.decision_function(X_scaled)
        auc = float(roc_auc_score(y_gt, raw_scores)) if len(set(y_gt.tolist())) == 2 else 0.0
        comparison.append(
            {
                "model": name,
                "precision": round(float(precision_score(y_gt, preds, zero_division=0)), 4),
                "recall": round(float(recall_score(y_gt, preds, zero_division=0)), 4),
                "f1": round(float(f1_score(y_gt, preds, zero_division=0)), 4),
                "roc_auc": round(auc, 4),
            }
        )

    # Train persisted per-lab IsolationForest baselines (mean/std + scaler + IF per lab)
    lab_baselines: dict[str, dict[str, Any]] = {}
    for lab, lab_rows in windows_by_lab.items():
        X_lab = np.array([[w["features"][k] for k in ANOMALY_FEATURE_NAMES] for w in lab_rows], dtype=np.float64)
        lab_scaler = StandardScaler()
        X_lab_s = lab_scaler.fit_transform(X_lab)
        iso = IsolationForest(n_estimators=150, contamination=0.15, random_state=42)
        iso.fit(X_lab_s)
        lab_baselines[lab] = {
            "scaler": lab_scaler,
            "model": iso,
            "feature_means": {k: round(float(m), 4) for k, m in zip(ANOMALY_FEATURE_NAMES, lab_scaler.mean_)},
            "feature_stds": {k: round(float(s), 4) for k, s in zip(ANOMALY_FEATURE_NAMES, lab_scaler.scale_)},
            "window_count": len(lab_rows),
        }

    result = {
        "window_size": window_size,
        "total_windows": len(X_all),
        "labs_modeled": sorted(lab_baselines.keys()),
        "model_comparison": comparison,
        "lab_baselines": lab_baselines,
        "global_scaler": scaler,
        "global_model": models["IsolationForest"],
    }

    if artifact_dir is not None:
        artifact_dir.mkdir(parents=True, exist_ok=True)
        path = artifact_dir / "anomaly_baselines_v1.joblib"
        meta_path = artifact_dir / "anomaly_baselines_v1_meta.json"
        joblib.dump(result, path)
        meta_path.write_text(
            json.dumps(
                {
                    "trained_at": datetime.now(timezone.utc).isoformat(),
                    "window_size": window_size,
                    "total_windows": len(X_all),
                    "labs_modeled": sorted(lab_baselines.keys()),
                    "model_comparison": comparison,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        result["artifact_path"] = str(path)
    return result


def score_window_against_lab_baseline(
    baseline_bundle: dict[str, Any],
    *,
    lab_id: str,
    window: list[dict[str, Any]],
    top_k: int = 3,
) -> dict[str, Any]:
    """Score a behavioral window against its lab baseline and explain top contributing factors."""
    feats = extract_lab_window_features(window)
    vec = np.array([[feats[k] for k in ANOMALY_FEATURE_NAMES]], dtype=np.float64)

    lab_key = str(lab_id or "GENERAL").upper()
    lab_entry = baseline_bundle.get("lab_baselines", {}).get(lab_key)
    if lab_entry is not None:
        scaler: StandardScaler = lab_entry["scaler"]
        model: IsolationForest = lab_entry["model"]
        baseline_source = f"lab:{lab_key}"
    else:
        scaler = baseline_bundle["global_scaler"]
        model = baseline_bundle["global_model"]
        baseline_source = "global_fallback"

    vec_scaled = scaler.transform(vec)
    pred = int(model.predict(vec_scaled)[0])  # -1 outlier, 1 normal
    raw_df = float(model.decision_function(vec_scaled)[0])
    # Map decision_function (typically [-0.5, +0.5]) to [0.0, 1.0] where higher = more anomalous
    anomaly_score = round(max(0.0, min(1.0, 0.5 - raw_df)), 4)

    # Top contributing factors by absolute z-score deviation from lab baseline
    z_scores = vec_scaled[0]
    ranked = sorted(
        zip(ANOMALY_FEATURE_NAMES, z_scores, vec[0]),
        key=lambda item: abs(float(item[1])),
        reverse=True,
    )
    top_factors = [
        {
            "feature": fname,
            "value": round(float(val), 3),
            "z_score": round(float(z), 2),
            "direction": "above_baseline" if z >= 0 else "below_baseline",
        }
        for fname, z, val in ranked[:top_k]
    ]

    return {
        "is_anomaly": pred == -1,
        "anomaly_score": anomaly_score,
        "baseline_source": baseline_source,
        "features": feats,
        "top_contributing_factors": top_factors,
        "anomaly_note": "Behavioral anomaly only — anomaly does not equal misconduct; human verification required.",
    }
