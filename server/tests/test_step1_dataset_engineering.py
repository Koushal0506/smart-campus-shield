"""Step 1 Tests: Dataset schema, cleaning, deduplication, PII rejection, and leakage-free splits."""

from __future__ import annotations

from datetime import datetime, timezone
import pytest

from app.ai.dataset import (
    ACTIVITY_LABELS,
    compute_balanced_class_weights,
    deduplicate_records,
    encode_labels,
    generate_bootstrap_dataset,
    split_leakage_free,
    validate_and_clean_record,
)


def test_rejects_pii_and_unconsented_records() -> None:
    base = {
        "app_exe": "C:\\Program Files\\Chrome\\chrome.exe",
        "domain": "https://docs.python.org/3/library?q=secret",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duration": 45,
        "lab_id": "lab-1",
        "device_id": "SCS-8AB10358",
        "verified_label": "Educational",
        "label_source": "policy_seed",
        "consent_verified": True,
    }
    cleaned = validate_and_clean_record(base)
    assert cleaned["app_exe"] == "chrome.exe"
    assert cleaned["domain"] == "docs.python.org"
    assert cleaned["pseudonymous_device_id"].startswith("dev_")
    assert "SCS-8AB10358" not in cleaned["pseudonymous_device_id"]
    assert cleaned["anonymized"] is True

    with pytest.raises(ValueError, match="Forbidden PII"):
        validate_and_clean_record({**base, "keystrokes": "abc"})

    with pytest.raises(ValueError, match="consent_verified"):
        validate_and_clean_record({**base, "consent_verified": False})


def test_deduplication_and_label_encoding() -> None:
    ts = datetime(2026, 12, 11, 10, 1, tzinfo=timezone.utc)
    r1 = validate_and_clean_record(
        {
            "app_exe": "chrome.exe",
            "domain": "poki.com",
            "timestamp": ts,
            "duration": 10,
            "lab_id": "LAB-1",
            "device_id": "DEV-1",
            "verified_label": "Gaming",
            "label_source": "policy_seed",
            "consent_verified": True,
        }
    )
    r2 = validate_and_clean_record(
        {
            "app_exe": "chrome.exe",
            "domain": "poki.com",
            "timestamp": ts,
            "duration": 10,
            "lab_id": "LAB-1",
            "device_id": "DEV-1",
            "verified_label": "Gaming",
            "label_source": "policy_seed",
            "consent_verified": True,
        }
    )
    unique, dropped = deduplicate_records([r1, r2])
    assert len(unique) == 1
    assert dropped == 1
    encoded = encode_labels(unique)
    assert encoded == [ACTIVITY_LABELS.index("Gaming")]


def test_bootstrap_dataset_leakage_free_splits_and_class_weights() -> None:
    records = generate_bootstrap_dataset(seed=42)
    assert len(records) >= 300
    assert {r["verified_label"] for r in records} == set(ACTIVITY_LABELS)
    assert all(r["label_source"] in {"policy_seed", "synthetic"} for r in records)

    # Device-group split must have zero device overlap across train/val/test
    g_split = split_leakage_free(records, strategy="device_group")
    tr_devs = {r["pseudonymous_device_id"] for r in g_split["train"]}
    val_devs = {r["pseudonymous_device_id"] for r in g_split["val"]}
    te_devs = {r["pseudonymous_device_id"] for r in g_split["test"]}
    assert tr_devs.isdisjoint(te_devs)
    assert tr_devs.isdisjoint(val_devs)
    assert val_devs.isdisjoint(te_devs)

    # Chronological split must preserve strict time ordering
    t_split = split_leakage_free(records, strategy="chronological")
    assert max(r["timestamp"] for r in t_split["train"]) <= min(r["timestamp"] for r in t_split["val"])
    assert max(r["timestamp"] for r in t_split["val"]) <= min(r["timestamp"] for r in t_split["test"])

    # Minority classes receive higher balanced weights than majority classes
    weights = compute_balanced_class_weights([r["verified_label"] for r in records])
    assert weights["Suspicious"] > weights["Educational"]
