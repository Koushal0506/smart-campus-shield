"""Build and verify the Step 1 ML dataset (JSONL + JSON Schema + leakage-free splits)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app.ai.dataset import (
    save_dataset_artifacts,
    split_leakage_free,
    summarize_dataset,
    generate_bootstrap_dataset,
)


def main() -> int:
    records = generate_bootstrap_dataset(seed=42)
    out_dir = _SERVER_DIR / "data" / "ml"
    paths = save_dataset_artifacts(records, out_dir)
    summary = summarize_dataset(records)

    dev_split = split_leakage_free(records, strategy="device_group")
    time_split = split_leakage_free(records, strategy="chronological")

    print("=== Step 1 Dataset Built ===")
    print("Dataset path:", paths["dataset"])
    print("Schema path:", paths["schema"])
    print("Summary:", json.dumps(summary, indent=2))
    print(
        "Device-group split sizes:",
        {k: len(v) for k, v in dev_split.items()},
        "| device overlap train/test:",
        len(
            {r["pseudonymous_device_id"] for r in dev_split["train"]}
            & {r["pseudonymous_device_id"] for r in dev_split["test"]}
        ),
    )
    print(
        "Chronological split sizes:",
        {k: len(v) for k, v in time_split.items()},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
