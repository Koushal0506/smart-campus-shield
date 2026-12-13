"""Train and compare Step 3 per-lab Anomaly Detection baselines."""

from __future__ import annotations

import json
from pathlib import Path
import sys

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app.ai.anomaly_detector import compare_and_train_lab_anomalies
from app.ai.dataset import generate_bootstrap_dataset


def main() -> int:
    records = generate_bootstrap_dataset(seed=42)
    res = compare_and_train_lab_anomalies(records, window_size=5, artifact_dir=_SERVER_DIR / "ml_models")
    printable = {k: v for k, v in res.items() if k not in {"lab_baselines", "global_scaler", "global_model"}}
    print(json.dumps(printable, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
