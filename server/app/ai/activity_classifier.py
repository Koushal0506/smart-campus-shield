"""Step 2: Multi-model Activity Classifier with char n-gram TF-IDF, categorical/time features, CV, calibration, and Unknown gating."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC

from app.ai.dataset import ACTIVITY_LABELS, ID_TO_LABEL, LABEL_TO_ID, split_leakage_free


class _DictFieldExtractor(BaseEstimator, TransformerMixin):
    """Extract a single text field from list-of-dicts or 2D array for ColumnTransformer."""

    def __init__(self, key: str) -> None:
        self.key = key

    def fit(self, X, y=None):
        self.fitted_ = True
        return self

    def transform(self, X):
        return [str(row.get(self.key, "") or "") for row in X]


def records_to_feature_rows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert normalized Step 1 dataset records into flat feature dicts."""
    rows: list[dict[str, Any]] = []
    for r in records:
        text_tokens = " ".join(
            p for p in (r.get("app_exe", ""), r.get("domain", ""), r.get("window_category_hint", "")) if p
        )
        rows.append(
            {
                "text": text_tokens,
                "lab_id": str(r.get("lab_id") or "GENERAL"),
                "session_context": str(r.get("session_context") or "scheduled_lab"),
                "hour_of_day": int(r.get("hour_of_day", 12)),
                "day_of_week": int(r.get("day_of_week", 0)),
                "duration": int(r.get("duration", 10)),
                "domain_freq_device": int(r.get("domain_freq_device", 0)),
                "app_freq_device": int(r.get("app_freq_device", 0)),
                "app_switch_count": int(r.get("app_switch_count", 0)),
            }
        )
    return rows


class _TabularRowAdapter(BaseEstimator, TransformerMixin):
    """Project list[dict] into a 2D numpy object array for sklearn ColumnTransformer."""

    _COLS = (
        "text",
        "lab_id",
        "session_context",
        "hour_of_day",
        "day_of_week",
        "duration",
        "domain_freq_device",
        "app_freq_device",
        "app_switch_count",
    )

    def fit(self, X, y=None):
        self.fitted_ = True
        return self

    def transform(self, X):
        out = np.empty((len(X), len(self._COLS)), dtype=object)
        for i, row in enumerate(X):
            for j, col in enumerate(self._COLS):
                out[i, j] = row[col]
        return out


class _DenseTransformer(BaseEstimator, TransformerMixin):
    """Convert sparse matrices to dense float32 arrays when needed by tree/boosting models."""

    def fit(self, X, y=None):
        self.fitted_ = True
        return self

    def transform(self, X):
        return X.toarray().astype(np.float32) if hasattr(X, "toarray") else np.asarray(X, dtype=np.float32)


def build_feature_preprocessor(*, dense: bool = False) -> Pipeline:
    """Build ColumnTransformer combining char n-gram TF-IDF, categorical OHE, and numeric scaling."""
    text_union = FeatureUnion(
        [
            ("char_tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1, max_features=500)),
            ("word_tfidf", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, max_features=250)),
        ]
    )
    ct = ColumnTransformer(
        transformers=[
            ("text", text_union, 0),
            ("cat", OneHotEncoder(handle_unknown="ignore"), [1, 2]),
            ("num", StandardScaler(), [3, 4, 5, 6, 7, 8]),
        ]
    )
    steps: list[tuple[str, Any]] = [("adapter", _TabularRowAdapter()), ("ct", ct)]
    if dense:
        steps.append(("svd", TruncatedSVD(n_components=40, random_state=42)))
    return Pipeline(steps)


def build_candidate_models() -> dict[str, list[tuple[str, Pipeline]]]:
    """Return candidate model families and small hyperparameter grids for CV tuning."""
    candidates: dict[str, list[tuple[str, Pipeline]]] = {
        "LogisticRegression": [
            (
                f"LR(C={c})",
                Pipeline(
                    [
                        ("prep", build_feature_preprocessor(dense=False)),
                        ("clf", LogisticRegression(C=c, max_iter=1500, class_weight="balanced", random_state=42)),
                    ]
                ),
            )
            for c in (0.5, 1.0, 4.0)
        ],
        "LinearSVC_Calibrated": [
            (
                f"LinearSVC_Cal(C={c})",
                Pipeline(
                    [
                        ("prep", build_feature_preprocessor(dense=False)),
                        (
                            "clf",
                            CalibratedClassifierCV(
                                LinearSVC(C=c, class_weight="balanced", random_state=42),
                                cv=3,
                                method="sigmoid",
                            ),
                        ),
                    ]
                ),
            )
            for c in (0.5, 1.0, 2.0)
        ],
        "RandomForest": [
            (
                f"RF(n={n},depth={d})",
                Pipeline(
                    [
                        ("prep", build_feature_preprocessor(dense=False)),
                        (
                            "clf",
                            RandomForestClassifier(
                                n_estimators=n,
                                max_depth=d,
                                class_weight="balanced",
                                random_state=42,
                                n_jobs=1,
                            ),
                        ),
                    ]
                ),
            )
            for n, d in ((100, None), (200, 16))
        ],
        "HistGradientBoosting": [
            (
                f"HGB(lr={lr},max_iter={mi})",
                Pipeline(
                    [
                        ("prep", build_feature_preprocessor(dense=True)),
                        (
                            "clf",
                            HistGradientBoostingClassifier(
                                learning_rate=lr,
                                max_iter=mi,
                                class_weight="balanced",
                                random_state=42,
                            ),
                        ),
                    ]
                ),
            )
            for lr, mi in ((0.08, 40), (0.15, 60))
        ],
    }
    return candidates


def train_and_select_classifier(
    records: list[dict[str, Any]],
    *,
    split_strategy: str = "device_group",
    confidence_threshold: float = 0.60,
    artifact_dir: Path | None = None,
) -> dict[str, Any]:
    """Tune candidates with CV on train, compare on val, calibrate winner, and evaluate ONCE on held-out test."""
    splits = split_leakage_free(records, strategy=split_strategy)
    train_rows = records_to_feature_rows(splits["train"])
    val_rows = records_to_feature_rows(splits["val"])
    test_rows = records_to_feature_rows(splits["test"])

    y_train = np.array([LABEL_TO_ID[r["verified_label"]] for r in splits["train"]])
    y_val = np.array([LABEL_TO_ID[r["verified_label"]] for r in splits["val"]])
    y_test = np.array([LABEL_TO_ID[r["verified_label"]] for r in splits["test"]])

    cv = StratifiedKFold(n_splits=3, shuffle=True, random_state=42)
    comparison: list[dict[str, Any]] = []
    best_entry: dict[str, Any] | None = None

    for family, configs in build_candidate_models().items():
        best_cfg_name = ""
        best_cv_f1 = -1.0
        best_pipe: Pipeline | None = None

        for cfg_name, pipe in configs:
            scores = cross_val_score(pipe, train_rows, y_train, cv=cv, scoring="f1_macro")
            mean_cv = float(np.mean(scores))
            if mean_cv > best_cv_f1:
                best_cv_f1 = mean_cv
                best_cfg_name = cfg_name
                best_pipe = pipe

        assert best_pipe is not None
        best_pipe.fit(train_rows, y_train)
        val_pred = best_pipe.predict(val_rows)
        val_macro_f1 = float(f1_score(y_val, val_pred, average="macro", zero_division=0))

        row = {
            "family": family,
            "best_config": best_cfg_name,
            "cv_macro_f1": round(best_cv_f1, 4),
            "val_macro_f1": round(val_macro_f1, 4),
            "pipeline": best_pipe,
        }
        comparison.append(row)
        if best_entry is None or (row["val_macro_f1"], row["cv_macro_f1"]) > (
            best_entry["val_macro_f1"],
            best_entry["cv_macro_f1"],
        ):
            best_entry = row

    assert best_entry is not None
    # Refit winning pipeline on train+val, and ensure calibrated probabilities.
    train_val_rows = train_rows + val_rows
    y_train_val = np.concatenate([y_train, y_val])
    winner = best_entry["pipeline"]

    if best_entry["family"] in {"LogisticRegression", "RandomForest", "HistGradientBoosting"}:
        calibrated_model: Any = CalibratedClassifierCV(winner, cv=3, method="sigmoid")
        calibrated_model.fit(train_val_rows, y_train_val)
    else:
        winner.fit(train_val_rows, y_train_val)
        calibrated_model = winner

    # Held-out test set touched ONLY ONCE here
    test_pred = calibrated_model.predict(test_rows)
    test_macro_f1 = float(f1_score(y_test, test_pred, average="macro", zero_division=0))
    present_ids = sorted(set(y_test.tolist()) | set(test_pred.tolist()))
    present_names = [ID_TO_LABEL[i] for i in present_ids]
    report = classification_report(
        y_test, test_pred, labels=present_ids, target_names=present_names, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, test_pred, labels=present_ids).tolist()

    # Check Unknown-gating behavior on synthetic ambiguous sample
    summary_table = [
        {k: v for k, v in item.items() if k != "pipeline"}
        for item in comparison
    ]

    result = {
        "selected_family": best_entry["family"],
        "selected_config": best_entry["best_config"],
        "confidence_threshold": confidence_threshold,
        "split_strategy": split_strategy,
        "split_sizes": {"train": len(train_rows), "val": len(val_rows), "test": len(test_rows)},
        "validation_comparison": summary_table,
        "test_macro_f1": round(test_macro_f1, 4),
        "test_classification_report": report,
        "test_confusion_matrix": {"labels": present_names, "matrix": cm},
    }

    if artifact_dir is not None:
        artifact_dir.mkdir(parents=True, exist_ok=True)
        model_path = artifact_dir / "activity_classifier_v2.joblib"
        meta_path = artifact_dir / "activity_classifier_v2_meta.json"
        joblib.dump(
            {
                "model": calibrated_model,
                "labels": ACTIVITY_LABELS,
                "confidence_threshold": confidence_threshold,
                "selected_family": best_entry["family"],
                "selected_config": best_entry["best_config"],
            },
            model_path,
        )
        meta_payload = {
            **result,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "model_file": model_path.name,
        }
        meta_path.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")
        result["artifact_path"] = str(model_path)

    result["model"] = calibrated_model
    return result


def predict_activity_with_threshold(
    model_bundle: Any,
    sample: dict[str, Any],
    *,
    confidence_threshold: float | None = None,
) -> dict[str, Any]:
    """Predict 9-class label with calibrated confidence; return 'Unknown' below threshold."""
    if isinstance(model_bundle, dict) and "model" in model_bundle:
        clf = model_bundle["model"]
        thresh = float(
            confidence_threshold
            if confidence_threshold is not None
            else model_bundle.get("confidence_threshold", 0.60)
        )
    else:
        clf = model_bundle
        thresh = float(confidence_threshold if confidence_threshold is not None else 0.60)

    feat_rows = records_to_feature_rows([sample])
    probs = clf.predict_proba(feat_rows)[0]
    classes = getattr(clf, "classes_", np.arange(len(probs)))
    best_idx = int(np.argmax(probs))
    best_class_id = int(classes[best_idx])
    conf = float(probs[best_idx])
    raw_label = ID_TO_LABEL[best_class_id]

    if conf < thresh:
        return {
            "predicted_label": "Unknown",
            "raw_top_label": raw_label,
            "confidence": round(conf, 4),
            "threshold": thresh,
            "gated_to_unknown": True,
        }
    return {
        "predicted_label": raw_label,
        "raw_top_label": raw_label,
        "confidence": round(conf, 4),
        "threshold": thresh,
        "gated_to_unknown": False,
    }
