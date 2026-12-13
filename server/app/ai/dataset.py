"""Step 1: Dataset Engineering pipeline for Smart Campus Shield AI.

Collects strictly metadata-only activity features (no keystrokes, screenshots,
page content, clipboard, or passwords), validates & deduplicates records,
pseudonymizes device IDs, handles class imbalance, and performs leakage-free
splits by device group or chronological timestamp.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import random
from typing import Any
from urllib.parse import urlsplit

import numpy as np
from pymongo.database import Database
from sklearn.model_selection import GroupShuffleSplit
from sklearn.utils.class_weight import compute_class_weight

ACTIVITY_LABELS: tuple[str, ...] = (
    "Educational",
    "Programming",
    "Research",
    "General Browsing",
    "Entertainment",
    "Gaming",
    "Restricted",
    "Suspicious",
    "Unknown",
)

LABEL_TO_ID: dict[str, int] = {lbl: idx for idx, lbl in enumerate(ACTIVITY_LABELS)}
ID_TO_LABEL: dict[int, str] = {idx: lbl for idx, lbl in enumerate(ACTIVITY_LABELS)}

VALID_LABEL_SOURCES: frozenset[str] = frozenset({"admin_verified", "policy_seed", "synthetic"})
VALID_SESSION_CONTEXTS: frozenset[str] = frozenset({"scheduled_lab", "open_lab", "off_hours"})

FORBIDDEN_PII_FIELDS: frozenset[str] = frozenset(
    {"keystrokes", "screenshot", "screenshots", "password", "passwords", "clipboard", "page_content", "cookies", "html"}
)

_LEGACY_LABEL_MAP: dict[str, str] = {
    "game": "Gaming",
    "gaming": "Gaming",
    "entertainment": "Entertainment",
    "social": "General Browsing",
    "adult": "Restricted",
    "proxy_vpn": "Restricted",
    "malicious": "Suspicious",
    "safe": "General Browsing",
    "educational": "Educational",
    "programming": "Programming",
    "research": "Research",
    "general browsing": "General Browsing",
    "restricted": "Restricted",
    "suspicious": "Suspicious",
    "unknown": "Unknown",
}

DATASET_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft-07/schema#",
    "title": "SmartCampusShieldActivitySample",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "app_exe",
        "window_category_hint",
        "domain",
        "timestamp",
        "duration",
        "lab_id",
        "pseudonymous_device_id",
        "hour_of_day",
        "day_of_week",
        "session_context",
        "domain_freq_device",
        "app_freq_device",
        "app_switch_count",
        "verified_label",
        "label_source",
        "consent_verified",
        "anonymized",
    ],
    "properties": {
        "app_exe": {"type": "string", "minLength": 1, "maxLength": 64},
        "window_category_hint": {"type": "string", "maxLength": 64},
        "domain": {"type": "string", "maxLength": 253},
        "timestamp": {"type": "string", "format": "date-time"},
        "duration": {"type": "integer", "minimum": 1, "maximum": 86400},
        "lab_id": {"type": "string", "minLength": 1, "maxLength": 64},
        "pseudonymous_device_id": {"type": "string", "pattern": "^dev_[a-f0-9]{16}$"},
        "hour_of_day": {"type": "integer", "minimum": 0, "maximum": 23},
        "day_of_week": {"type": "integer", "minimum": 0, "maximum": 6},
        "session_context": {"type": "string", "enum": sorted(VALID_SESSION_CONTEXTS)},
        "domain_freq_device": {"type": "integer", "minimum": 0},
        "app_freq_device": {"type": "integer", "minimum": 0},
        "app_switch_count": {"type": "integer", "minimum": 0},
        "verified_label": {"type": "string", "enum": list(ACTIVITY_LABELS)},
        "label_source": {"type": "string", "enum": sorted(VALID_LABEL_SOURCES)},
        "consent_verified": {"type": "boolean", "const": True},
        "anonymized": {"type": "boolean", "const": True},
    },
}


def pseudonymize_device_id(device_id: str, *, salt: str | None = None) -> str:
    """Create a deterministic, non-reversible pseudonymous device ID for ML training."""
    raw = str(device_id or "").strip()
    if raw.startswith("dev_") and len(raw) == 20:
        return raw
    secret_salt = (salt or os.environ.get("ML_PSEUDONYM_SALT") or "scs-ml-pseudonym-v1").encode("utf-8")
    digest = hmac.new(secret_salt, raw.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"dev_{digest}"


def _clean_app_exe(value: Any) -> str:
    raw = str(value or "").strip().lower().replace("\\", "/")
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    return raw[:64] or "unknown.exe"


def _clean_domain(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if not raw or raw in {"none", "null", "-"}:
        return ""
    if "://" in raw:
        raw = urlsplit(raw).hostname or ""
    else:
        raw = raw.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    return raw.strip(".")[:253]


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Missing timestamp.")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def normalize_label(raw_label: Any) -> str:
    """Map raw or legacy labels into the canonical 9-class taxonomy."""
    text = str(raw_label or "").strip()
    if text in ACTIVITY_LABELS:
        return text
    mapped = _LEGACY_LABEL_MAP.get(text.lower())
    if mapped is not None:
        return mapped
    raise ValueError(f"Unsupported label: {raw_label!r}")


def validate_and_clean_record(raw: dict[str, Any], *, salt: str | None = None) -> dict[str, Any]:
    """Validate metadata-only constraints, clean fields, and return a normalized dataset row."""
    if not isinstance(raw, dict):
        raise ValueError("Sample record must be a dictionary.")

    bad_keys = FORBIDDEN_PII_FIELDS.intersection({str(k).lower() for k in raw.keys()})
    if bad_keys:
        raise ValueError(f"Forbidden PII/content field(s) rejected: {sorted(bad_keys)}")

    if not bool(raw.get("consent_verified", False)):
        raise ValueError("Record rejected: consent_verified must be True.")

    label_source = str(raw.get("label_source") or "").strip().lower()
    if label_source not in VALID_LABEL_SOURCES:
        raise ValueError(f"Invalid label_source: {label_source!r}")

    verified_label = normalize_label(raw.get("verified_label"))
    ts = _parse_ts(raw.get("timestamp"))

    raw_dev = str(raw.get("pseudonymous_device_id") or raw.get("device_id") or "").strip()
    if not raw_dev:
        raise ValueError("Missing device_id or pseudonymous_device_id.")
    pseudo_dev = pseudonymize_device_id(raw_dev, salt=salt)

    duration = int(raw.get("duration", 10) or 10)
    duration = max(1, min(86400, duration))

    hour = raw.get("hour_of_day")
    hour_int = ts.hour if hour is None else max(0, min(23, int(hour)))
    dow = raw.get("day_of_week")
    dow_int = ts.weekday() if dow is None else max(0, min(6, int(dow)))

    ctx = str(raw.get("session_context") or "scheduled_lab").strip().lower()
    if ctx not in VALID_SESSION_CONTEXTS:
        ctx = "scheduled_lab"

    return {
        "app_exe": _clean_app_exe(raw.get("app_exe") or raw.get("app_name")),
        "window_category_hint": str(raw.get("window_category_hint") or "").strip().lower()[:64],
        "domain": _clean_domain(raw.get("domain")),
        "timestamp": ts.isoformat(),
        "duration": duration,
        "lab_id": str(raw.get("lab_id") or raw.get("lab_code") or "GENERAL").strip().upper()[:64],
        "pseudonymous_device_id": pseudo_dev,
        "hour_of_day": hour_int,
        "day_of_week": dow_int,
        "session_context": ctx,
        "domain_freq_device": max(0, int(raw.get("domain_freq_device", 0) or 0)),
        "app_freq_device": max(0, int(raw.get("app_freq_device", 0) or 0)),
        "app_switch_count": max(0, int(raw.get("app_switch_count", 0) or 0)),
        "verified_label": verified_label,
        "label_source": label_source,
        "consent_verified": True,
        "anonymized": True,
    }


def compute_frequency_features(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Populate per-device domain/app frequency and app-switch counts chronologically."""
    ordered = sorted(records, key=lambda r: r["timestamp"])
    dev_app_counts: dict[tuple[str, str], int] = defaultdict(int)
    dev_dom_counts: dict[tuple[str, str], int] = defaultdict(int)
    dev_prev_app: dict[str, str] = {}
    dev_switches: dict[str, int] = defaultdict(int)

    enriched: list[dict[str, Any]] = []
    for row in ordered:
        dev = row["pseudonymous_device_id"]
        app = row["app_exe"]
        dom = row["domain"]

        dev_app_counts[(dev, app)] += 1
        if dom:
            dev_dom_counts[(dev, dom)] += 1
        prev = dev_prev_app.get(dev)
        if prev is not None and prev != app:
            dev_switches[dev] += 1
        dev_prev_app[dev] = app

        copy_row = dict(row)
        copy_row["app_freq_device"] = dev_app_counts[(dev, app)]
        copy_row["domain_freq_device"] = dev_dom_counts[(dev, dom)] if dom else 0
        copy_row["app_switch_count"] = dev_switches[dev]
        enriched.append(copy_row)
    return enriched


def deduplicate_records(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Remove duplicate samples within the same 5-minute device/app/domain/label bucket."""
    seen: set[tuple[str, str, str, str, int]] = set()
    unique: list[dict[str, Any]] = []
    dropped = 0
    for row in records:
        ts = _parse_ts(row["timestamp"])
        bucket = int(ts.timestamp()) // 300
        key = (
            row["pseudonymous_device_id"],
            row["app_exe"],
            row["domain"],
            row["verified_label"],
            bucket,
        )
        if key in seen:
            dropped += 1
            continue
        seen.add(key)
        unique.append(row)
    return unique, dropped


def encode_labels(records: list[dict[str, Any]]) -> list[int]:
    """Encode verified_label strings into integer class IDs."""
    return [LABEL_TO_ID[r["verified_label"]] for r in records]


def compute_balanced_class_weights(labels: list[str]) -> dict[str, float]:
    """Compute balanced class weights to handle minority classes (e.g. Restricted, Suspicious)."""
    present = sorted(set(labels))
    weights = compute_class_weight(
        class_weight="balanced",
        classes=np.array(present),
        y=np.array(labels),
    )
    return {cls_name: round(float(w), 4) for cls_name, w in zip(present, weights)}


def split_leakage_free(
    records: list[dict[str, Any]],
    *,
    strategy: str = "device_group",
    test_size: float = 0.2,
    val_size: float = 0.15,
    random_state: int = 42,
) -> dict[str, list[dict[str, Any]]]:
    """Split records into train/val/test without device or temporal leakage."""
    if len(records) < 10:
        raise ValueError("Need at least 10 records to split.")

    if strategy == "chronological":
        ordered = sorted(records, key=lambda r: r["timestamp"])
        n = len(ordered)
        test_n = max(1, int(round(n * test_size)))
        val_n = max(1, int(round(n * val_size)))
        train_end = n - test_n - val_n
        if train_end < 1:
            raise ValueError("Dataset too small for chronological split.")
        return {
            "train": ordered[:train_end],
            "val": ordered[train_end : train_end + val_n],
            "test": ordered[train_end + val_n :],
        }

    if strategy != "device_group":
        raise ValueError(f"Unsupported split strategy: {strategy!r}")

    groups = np.array([r["pseudonymous_device_id"] for r in records])
    if len(set(groups)) < 3:
        raise ValueError("Need at least 3 distinct pseudonymous devices for device_group split.")

    gss_test = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_val_idx, test_idx = next(gss_test.split(records, groups=groups))
    train_val_rows = [records[i] for i in train_val_idx]
    test_rows = [records[i] for i in test_idx]

    tv_groups = np.array([r["pseudonymous_device_id"] for r in train_val_rows])
    rel_val = val_size / max(1e-6, (1.0 - test_size))
    gss_val = GroupShuffleSplit(n_splits=1, test_size=min(0.4, max(0.1, rel_val)), random_state=random_state + 1)
    tr_idx, val_idx = next(gss_val.split(train_val_rows, groups=tv_groups))

    return {
        "train": [train_val_rows[i] for i in tr_idx],
        "val": [train_val_rows[i] for i in val_idx],
        "test": test_rows,
    }


def generate_bootstrap_dataset(*, seed: int = 42) -> list[dict[str, Any]]:
    """Generate clearly labeled synthetic/policy_seed bootstrap samples across all 9 classes."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    devices = [f"BOOT-PC-{i:02d}" for i in range(1, 16)]
    labs = ["LAB-1", "LAB-2", "CC-5", "LAB-4"]

    templates: dict[str, list[tuple[str, str, str, str]]] = {
        "Educational": [
            ("chrome.exe", "nptel.ac.in", "lecture_video", "policy_seed"),
            ("chrome.exe", "coursera.org", "course_module", "policy_seed"),
            ("chrome.exe", "geeksforgeeks.org", "tutorial_article", "policy_seed"),
            ("acrobat.exe", "", "lecture_pdf", "synthetic"),
            ("chrome.exe", "docs.python.org", "documentation", "policy_seed"),
        ],
        "Programming": [
            ("code.exe", "", "ide_editor", "policy_seed"),
            ("pycharm64.exe", "", "ide_editor", "policy_seed"),
            ("chrome.exe", "github.com", "code_repo", "policy_seed"),
            ("windowsterminal.exe", "", "cli_shell", "synthetic"),
            ("chrome.exe", "stackoverflow.com", "dev_qa", "policy_seed"),
        ],
        "Research": [
            ("chrome.exe", "scholar.google.com", "paper_search", "policy_seed"),
            ("chrome.exe", "arxiv.org", "preprint_pdf", "policy_seed"),
            ("chrome.exe", "ieeexplore.ieee.org", "journal_article", "policy_seed"),
            ("zotero.exe", "", "reference_manager", "synthetic"),
        ],
        "General Browsing": [
            ("chrome.exe", "google.com", "search_engine", "policy_seed"),
            ("chrome.exe", "mail.google.com", "webmail", "synthetic"),
            ("msedge.exe", "wikipedia.org", "encyclopedia", "synthetic"),
            ("chrome.exe", "linkedin.com", "professional_network", "synthetic"),
        ],
        "Entertainment": [
            ("chrome.exe", "youtube.com", "video_streaming", "policy_seed"),
            ("chrome.exe", "netflix.com", "ott_streaming", "policy_seed"),
            ("spotify.exe", "", "music_player", "synthetic"),
            ("chrome.exe", "instagram.com", "social_media", "policy_seed"),
        ],
        "Gaming": [
            ("chrome.exe", "poki.com", "browser_game", "policy_seed"),
            ("chrome.exe", "krunker.io", "browser_game", "policy_seed"),
            ("valorant.exe", "", "desktop_game", "policy_seed"),
            ("steam.exe", "store.steampowered.com", "game_launcher", "policy_seed"),
            ("robloxplayerbeta.exe", "roblox.com", "desktop_game", "synthetic"),
        ],
        "Restricted": [
            ("chrome.exe", "protonvpn.com", "vpn_proxy", "policy_seed"),
            ("tor.exe", "", "anonymizer_browser", "policy_seed"),
            ("chrome.exe", "1337x.to", "torrent_site", "synthetic"),
        ],
        "Suspicious": [
            ("powershell.exe", "", "encoded_script_shell", "synthetic"),
            ("nmap.exe", "", "network_scanner", "synthetic"),
            ("chrome.exe", "unknown-dropper-test.example", "untrusted_download", "synthetic"),
        ],
        "Unknown": [
            ("customtool.exe", "", "unclassified_binary", "synthetic"),
            ("brave.exe", "internal-portal-99.example", "ambiguous_portal", "synthetic"),
            ("msedge.exe", "portal.example.org", "generic_page", "synthetic"),
        ],
    }

    # Intentional class imbalance (Research/Restricted/Suspicious fewer than Educational/Programming)
    counts_per_class = {
        "Educational": 60,
        "Programming": 60,
        "Research": 35,
        "General Browsing": 45,
        "Entertainment": 40,
        "Gaming": 55,
        "Restricted": 25,
        "Suspicious": 20,
        "Unknown": 25,
    }

    raw_rows: list[dict[str, Any]] = []
    minute_offset = 0
    for label, count in counts_per_class.items():
        choices = templates[label]
        for i in range(count):
            app_exe, domain, hint, src = choices[i % len(choices)]
            dev = devices[(i + len(label)) % len(devices)]
            lab = labs[(i + hash(dev)) % len(labs)]
            ts = base_time + timedelta(minutes=minute_offset)
            minute_offset += rng.randint(6, 15)
            ctx = "off_hours" if label in {"Gaming", "Suspicious"} and i % 3 == 0 else "scheduled_lab"
            raw_rows.append(
                validate_and_clean_record(
                    {
                        "app_exe": app_exe,
                        "window_category_hint": hint,
                        "domain": domain,
                        "timestamp": ts,
                        "duration": rng.randint(15, 600),
                        "lab_id": lab,
                        "device_id": dev,
                        "session_context": ctx,
                        "verified_label": label,
                        "label_source": src,
                        "consent_verified": True,
                    }
                )
            )

    deduped, _ = deduplicate_records(raw_rows)
    return compute_frequency_features(deduped)


def collect_admin_verified_from_db(db: Database) -> list[dict[str, Any]]:
    """Collect real admin-verified samples from MongoDB training_samples."""
    rows: list[dict[str, Any]] = []
    for doc in db["training_samples"].find({}):
        text = str(doc.get("text") or "")
        parts = [p.strip() for p in text.split("|")]
        app_exe = parts[0] if parts else "unknown.exe"
        domain = parts[2] if len(parts) >= 3 else ""
        try:
            cleaned = validate_and_clean_record(
                {
                    "app_exe": app_exe,
                    "window_category_hint": "admin_reviewed",
                    "domain": domain,
                    "timestamp": doc.get("created_at") or datetime.now(timezone.utc),
                    "duration": 30,
                    "lab_id": doc.get("lab_code") or "GENERAL",
                    "device_id": doc.get("device_id") or "ADMIN-CURATED",
                    "session_context": "scheduled_lab",
                    "verified_label": doc.get("label"),
                    "label_source": "admin_verified",
                    "consent_verified": True,
                }
            )
            rows.append(cleaned)
        except ValueError:
            continue
    return rows


def save_dataset_artifacts(records: list[dict[str, Any]], out_dir: Path) -> dict[str, Path]:
    """Write dataset JSONL and JSON Schema to disk."""
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "dataset_v1.jsonl"
    schema_path = out_dir / "dataset_schema.json"

    with jsonl_path.open("w", encoding="utf-8") as fh:
        for row in records:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    schema_path.write_text(json.dumps(DATASET_JSON_SCHEMA, indent=2), encoding="utf-8")
    return {"dataset": jsonl_path, "schema": schema_path}


def summarize_dataset(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Return class distribution, source distribution, and unique device count."""
    return {
        "total_records": len(records),
        "unique_devices": len({r["pseudonymous_device_id"] for r in records}),
        "labels": dict(Counter(r["verified_label"] for r in records)),
        "label_sources": dict(Counter(r["label_source"] for r in records)),
        "class_weights": compute_balanced_class_weights([r["verified_label"] for r in records]),
    }
