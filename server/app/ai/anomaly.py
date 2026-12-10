"""IsolationForest behavioral anomaly detection for device activity sessions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable
from sklearn.ensemble import IsolationForest

# Minimum number of samples required before IsolationForest is evaluated.
MIN_ANOMALY_SAMPLES = 20


def extract_session_features(
    samples: list[dict[str, Any]],
    *,
    is_restricted_fn: Callable[[dict[str, Any]], bool] | None = None,
    off_hours_fn: Callable[[datetime], bool] | None = None,
    outside_schedule_fn: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, float]:
    """Compute behavioral session features from chronologically ordered samples."""
    if not samples:
        return {
            "unique_apps_per_hour": 0.0,
            "switch_rate": 0.0,
            "burst_rate": 0.0,
            "restricted_time_ratio": 0.0,
            "off_hours_ratio": 0.0,
            "outside_schedule_ratio": 0.0,
        }

    total_seconds = sum(max(1, int(s.get("interval_seconds", 10))) for s in samples)
    hours = max(total_seconds / 3600.0, 1.0 / 60.0)
    minutes = max(total_seconds / 60.0, 0.5)
    unique_apps = len({str(s.get("app_name", "")).lower() for s in samples if s.get("app_name")})

    switches = 0
    prev_app = None
    restricted_sec = 0
    off_hours_sec = 0
    outside_sched_sec = 0

    for s in samples:
        app = str(s.get("app_name", "")).lower()
        if prev_app is not None and app != prev_app:
            switches += 1
        prev_app = app

        dur = max(1, int(s.get("interval_seconds", 10)))
        if is_restricted_fn and is_restricted_fn(s):
            restricted_sec += dur
        ts = s.get("timestamp")
        is_off = False
        if isinstance(ts, datetime):
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if off_hours_fn and off_hours_fn(ts):
                off_hours_sec += dur
                is_off = True
        if outside_schedule_fn is not None:
            if outside_schedule_fn(s):
                outside_sched_sec += dur
        elif is_off:
            outside_sched_sec += dur

    return {
        "unique_apps_per_hour": round(unique_apps / hours, 3),
        "switch_rate": round(switches / max(len(samples) - 1, 1), 3),
        "burst_rate": round(len(samples) / minutes, 3),
        "restricted_time_ratio": round(restricted_sec / total_seconds, 3),
        "off_hours_ratio": round(off_hours_sec / total_seconds, 3),
        "outside_schedule_ratio": round(outside_sched_sec / total_seconds, 3),
    }


def evaluate_device_anomaly(
    samples: list[dict[str, Any]],
    *,
    is_restricted_fn: Callable[[dict[str, Any]], bool] | None = None,
    off_hours_fn: Callable[[datetime], bool] | None = None,
    outside_schedule_fn: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Run IsolationForest on window features when >= MIN_ANOMALY_SAMPLES exist."""
    if len(samples) < MIN_ANOMALY_SAMPLES:
        return {
            "anomaly": False,
            "reason": "insufficient_data",
            "sample_count": len(samples),
            "min_required": MIN_ANOMALY_SAMPLES,
        }

    window_size = 5
    feature_rows: list[list[float]] = []
    latest_dict: dict[str, float] = {}
    for i in range(0, len(samples), window_size):
        chunk = samples[i : i + window_size]
        if len(chunk) < 3:
            continue
        feats = extract_session_features(
            chunk,
            is_restricted_fn=is_restricted_fn,
            off_hours_fn=off_hours_fn,
            outside_schedule_fn=outside_schedule_fn,
        )
        latest_dict = feats
        feature_rows.append(
            [
                feats["unique_apps_per_hour"],
                feats["switch_rate"],
                feats["burst_rate"],
                feats["restricted_time_ratio"],
                feats["off_hours_ratio"],
                feats["outside_schedule_ratio"],
            ]
        )

    if len(feature_rows) < 4:
        return {
            "anomaly": False,
            "reason": "insufficient_data",
            "sample_count": len(samples),
            "min_required": MIN_ANOMALY_SAMPLES,
        }

    model = IsolationForest(contamination=0.1, random_state=42)
    preds = model.fit_predict(feature_rows)
    scores = model.decision_function(feature_rows)
    is_anom = bool(preds[-1] == -1)
    return {
        "anomaly": is_anom,
        "reason": "evaluated",
        "score": round(float(scores[-1]), 4),
        "features": latest_dict,
    }
