"""Train, compare, calibrate, and evaluate Step 2 Activity Classifiers."""

from __future__ import annotations

import json
from pathlib import Path
import sys

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app.ai.activity_classifier import train_and_select_classifier
from app.ai.dataset import generate_bootstrap_dataset


def main() -> int:
    records = generate_bootstrap_dataset(seed=42)
    artifact_dir = _SERVER_DIR / "ml_models"
    res = train_and_select_classifier(
        records,
        split_strategy="device_group",
        confidence_threshold=0.60,
        artifact_dir=artifact_dir,
    )
    printable = {k: v for k, v in res.items() if k != "model"}
    print(json.dumps(printable, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
