"""TF-IDF + Logistic Regression activity classifier with versioning and rollback."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from typing import Any
import joblib
from pymongo.database import Database
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

_SERVER_DIR = Path(__file__).resolve().parent.parent.parent
_REPO_ROOT = _SERVER_DIR.parent
_DEFAULT_SEED_CSV = _SERVER_DIR / "data" / "seed" / "classification_seed.csv"
_DEFAULT_MODEL_DIR = _SERVER_DIR / "ml_models"
_DEFAULT_REPORT_PATH = _REPO_ROOT / "docs" / "MODEL_REPORT.md"

_MODEL_CACHE: dict[str, Any] = {"path": None, "mtime": None, "pipeline": None, "version": "unknown"}


def build_feature_text(
    app_name: str | None,
    window_title: str | None,
    domain: str | None,
) -> str:
    """Combine normalized app, window title, and domain into classifier input text."""
    parts = [p.strip() for p in (app_name or "", window_title or "", domain or "") if p and p.strip()]
    return " | ".join(parts)


def _load_training_data(
    db: Database | None = None,
    seed_csv: Path | None = None,
) -> tuple[list[str], list[str], int, int]:
    """Load seed CSV rows plus admin-labeled MongoDB training_samples."""
    csv_path = seed_csv or _DEFAULT_SEED_CSV
    texts: list[str] = []
    labels: list[str] = []

    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                t = (row.get("text") or "").strip()
                lbl = (row.get("label") or "").strip()
                if t and lbl:
                    texts.append(t)
                    labels.append(lbl)
    seed_count = len(texts)

    db_count = 0
    if db is not None:
        for doc in db["training_samples"].find({}):
            t = str(doc.get("text") or "").strip()
            lbl = str(doc.get("label") or "").strip()
            if t and lbl:
                texts.append(t)
                labels.append(lbl)
                db_count += 1

    return texts, labels, seed_count, db_count


def _make_pipeline() -> Pipeline:
    """Create the char+word TF-IDF + LogisticRegression classification pipeline."""
    features = FeatureUnion(
        [
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1)),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
        ]
    )


def train_classifier(
    *,
    db: Database | None = None,
    model_dir: Path | None = None,
    report_path: Path | None = None,
    seed_csv: Path | None = None,
) -> dict[str, Any]:
    """Train, evaluate with stratified split, save versioned joblib, and write MODEL_REPORT.md."""
    texts, labels, seed_count, db_count = _load_training_data(db=db, seed_csv=seed_csv)
    if len(texts) < 20:
        raise ValueError("Insufficient training samples to train classifier.")

    x_train, x_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.2,
        stratify=labels,
        random_state=42,
    )

    eval_pipe = _make_pipeline()
    eval_pipe.fit(x_train, y_train)
    y_pred = eval_pipe.predict(x_test)

    class_names = sorted(set(labels))
    report_dict = classification_report(
        y_test, y_pred, labels=class_names, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, y_pred, labels=class_names)

    # Fit final production artifact on full dataset after recording held-out test metrics.
    final_pipe = _make_pipeline()
    final_pipe.fit(texts, labels)

    target_dir = model_dir or _DEFAULT_MODEL_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    latest_path = target_dir / "classifier_latest.joblib"
    prev_path = target_dir / "classifier_previous.joblib"
    version_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    versioned_path = target_dir / f"classifier_v{version_tag}.joblib"

    if latest_path.exists():
        shutil.copy2(latest_path, prev_path)

    joblib.dump(final_pipe, versioned_path)
    shutil.copy2(versioned_path, latest_path)
    meta_path = target_dir / "classifier_meta.json"
    meta_path.write_text(json.dumps({"version": f"v{version_tag}", "model_file": versioned_path.name}), encoding="utf-8")
    _MODEL_CACHE["path"] = None

    metrics_summary = {
        "version": f"v{version_tag}",
        "total_samples": len(texts),
        "seed_samples": seed_count,
        "admin_samples": db_count,
        "test_samples": len(x_test),
        "accuracy": round(float(report_dict.get("accuracy", 0.0)), 4),
        "macro_f1": round(float(report_dict.get("macro avg", {}).get("f1-score", 0.0)), 4),
        "per_class": {
            c: {
                "precision": round(float(report_dict[c]["precision"]), 4),
                "recall": round(float(report_dict[c]["recall"]), 4),
                "f1": round(float(report_dict[c]["f1-score"]), 4),
                "support": int(report_dict[c]["support"]),
            }
            for c in class_names
        },
        "class_names": class_names,
        "confusion_matrix": cm.tolist(),
        "model_file": str(versioned_path.name),
    }

    target_report = report_path or _DEFAULT_REPORT_PATH
    _write_model_report(target_report, metrics_summary)
    return metrics_summary


def _write_model_report(report_path: Path, m: dict[str, Any]) -> None:
    """Write docs/MODEL_REPORT.md using actual measured evaluation metrics."""
    lines = [
        "# AI Classifier Evaluation Report — Smart Campus Shield AI",
        "",
        f"- **Model Version:** `{m['version']}` (`{m['model_file']}`)",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"- **Dataset Size:** {m['total_samples']} samples ({m['seed_samples']} curated seed + {m['admin_samples']} admin-labeled)",
        f"- **Evaluation Split:** Stratified 80/20 split ({m['test_samples']} held-out test samples)",
        f"- **Measured Test Accuracy:** `{m['accuracy']:.4f}`",
        f"- **Measured Macro F1:** `{m['macro_f1']:.4f}`",
        "",
        "## Per-Class Metrics (Held-Out Test Split)",
        "",
        "| Class | Precision | Recall | F1-Score | Support |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for cls in m["class_names"]:
        row = m["per_class"][cls]
        lines.append(
            f"| `{cls}` | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} | {row['support']} |"
        )

    lines.extend(["", "## Confusion Matrix (Rows = True, Cols = Predicted)", ""])
    header = "| True \\ Pred | " + " | ".join(f"`{c}`" for c in m["class_names"]) + " |"
    sep = "| :--- | " + " | ".join(":---:" for _ in m["class_names"]) + " |"
    lines.extend([header, sep])
    for idx, cls in enumerate(m["class_names"]):
        vals = " | ".join(str(v) for v in m["confusion_matrix"][idx])
        lines.append(f"| `{cls}` | {vals} |")

    lines.extend(
        [
            "",
            "## Honest Limitations",
            "",
            "1. **Small Curated Seed Dataset:** The initial seed contains ~315 template-derived rows and does not capture all real-world window titles or regional sites.",
            "2. **Template Similarity:** High held-out accuracy on a small curated dataset reflects consistency within known patterns; real-world generalization requires ongoing admin-labeled samples in `training_samples`.",
            "3. **Confidence Gate:** Predictions below the configured confidence threshold (default `0.65`) are never escalated to incidents and are instead flagged `needs_review` for human labeling.",
            "4. **Rules Always Run First:** Deterministic domain/app rules take precedence over probabilistic AI predictions.",
            "",
        ]
    )
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")


def _load_latest_pipeline(model_dir: Path | None = None) -> tuple[Pipeline | None, str]:
    """Load classifier_latest.joblib and its version tag with mtime caching."""
    target = model_dir or _DEFAULT_MODEL_DIR
    latest_path = target / "classifier_latest.joblib"
    if not latest_path.exists():
        return None, "unavailable"
    mtime = latest_path.stat().st_mtime
    if _MODEL_CACHE["path"] == str(latest_path) and _MODEL_CACHE["mtime"] == mtime:
        return _MODEL_CACHE["pipeline"], str(_MODEL_CACHE.get("version") or "latest")
    pipe = joblib.load(latest_path)
    version = "latest"
    meta_path = target / "classifier_meta.json"
    if meta_path.exists():
        try:
            version = str(json.loads(meta_path.read_text(encoding="utf-8")).get("version") or "latest")
        except Exception:
            version = "latest"
    _MODEL_CACHE["path"] = str(latest_path)
    _MODEL_CACHE["mtime"] = mtime
    _MODEL_CACHE["pipeline"] = pipe
    _MODEL_CACHE["version"] = version
    return pipe, version


def predict_sample(
    text: str,
    *,
    confidence_threshold: float = 0.65,
    model_dir: Path | None = None,
) -> dict[str, Any]:
    """Predict category, confidence, and model_version; low-confidence predictions are flagged needs_review."""
    pipe, version = _load_latest_pipeline(model_dir=model_dir)
    if pipe is None or not text.strip():
        return {
            "model_available": False,
            "label": "safe",
            "confidence": 0.0,
            "needs_review": False,
            "model_version": version,
        }

    probs = pipe.predict_proba([text])[0]
    classes = list(pipe.classes_)
    best_idx = int(probs.argmax())
    best_label = str(classes[best_idx])
    confidence = float(probs[best_idx])
    needs_review = confidence < confidence_threshold

    return {
        "model_available": True,
        "label": best_label,
        "confidence": round(confidence, 4),
        "needs_review": needs_review,
        "model_version": version,
    }


def rollback_classifier(model_dir: Path | None = None) -> bool:
    """Restore classifier_previous.joblib as classifier_latest.joblib. Return False if none exists."""
    target_dir = model_dir or _DEFAULT_MODEL_DIR
    latest_path = target_dir / "classifier_latest.joblib"
    prev_path = target_dir / "classifier_previous.joblib"
    if not prev_path.exists():
        return False
    shutil.copy2(prev_path, latest_path)
    _MODEL_CACHE["path"] = None
    return True
