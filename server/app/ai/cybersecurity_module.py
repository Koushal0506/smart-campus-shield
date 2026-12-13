"""Step 4: Separate Cybersecurity Module for collected endpoint network/system metadata.

Strictly separated from the 9-class Activity Classifier.
Evaluates ONLY metadata actually collected by the Windows Agent & Chrome extension
(app_exe, domain, burst_rate, tamper_flags, off_hours, duration).
Includes a documented UNSW-NB15 / CICIDS2017 research baseline comparison.
"""

from __future__ import annotations

import random
from typing import Any

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

CYBER_FEATURE_NAMES: tuple[str, ...] = (
    "is_security_or_admin_tool",
    "has_tamper_flag",
    "burst_rate_per_min",
    "unique_domains_per_min",
    "is_off_hours",
    "duration_sec",
)

_SECURITY_OR_ADMIN_TOOLS: frozenset[str] = frozenset(
    {"nmap.exe", "wireshark.exe", "nc.exe", "netcat.exe", "powershell.exe", "cmd.exe", "tor.exe", "proxifier.exe"}
)

RESEARCH_BASELINES: dict[str, dict[str, Any]] = {
    "UNSW-NB15": {
        "domain": "Network packet/flow intrusion detection (Fuzzers, DoS, Exploits, Reconnaissance)",
        "requires_packet_flow_features": ["dur", "proto", "sbytes", "dbytes", "sttl", "dttl", "sloss", "dloss"],
        "collected_by_scs_agent": False,
        "can_classify_gaming_or_educational": False,
        "reason": (
            "UNSW-NB15 operates on raw L3/L4 packet & NetFlow statistics. It has zero visibility into "
            "application names or browser domains and CANNOT classify gaming or educational behavior."
        ),
    },
    "CICIDS2017": {
        "domain": "Network flow intrusion detection (PortScan, DDoS, BruteForce, Botnet)",
        "requires_packet_flow_features": ["Flow Duration", "Total Fwd Packets", "Fwd Packet Length Mean", "Flow Bytes/s"],
        "collected_by_scs_agent": False,
        "can_classify_gaming_or_educational": False,
        "reason": (
            "CICIDS2017 relies on CICFlowMeter TCP/UDP packet timing and byte-length distributions. "
            "Smart Campus Shield AI does not perform deep packet inspection (DPI) and CICIDS2017 "
            "CANNOT classify gaming or educational behavior."
        ),
    },
}


def extract_cyber_metadata_features(event: dict[str, Any]) -> list[float]:
    """Extract numeric vector strictly from collected endpoint system/network metadata."""
    app_exe = str(event.get("app_exe") or event.get("app_name") or "").strip().lower()
    tamper_flags = event.get("tamper_flags") or []
    has_tamper = 1.0 if (bool(event.get("tamper_suspected")) or len(tamper_flags) > 0) else 0.0
    burst_rate = float(event.get("burst_rate_per_min", 1.0) or 1.0)
    unique_doms = float(event.get("unique_domains_per_min", 1.0) or 1.0)
    hour = int(event.get("hour_of_day", 12))
    is_off = 1.0 if (hour < 7 or hour >= 20 or event.get("session_context") == "off_hours") else 0.0
    duration = float(max(1, int(event.get("duration", 10) or 10)))

    return [
        1.0 if app_exe in _SECURITY_OR_ADMIN_TOOLS else 0.0,
        has_tamper,
        burst_rate,
        unique_doms,
        is_off,
        duration,
    ]


def generate_synthetic_cyber_telemetry(n_samples: int = 240, *, seed: int = 42) -> list[dict[str, Any]]:
    """Generate clearly marked synthetic endpoint-metadata telemetry for cybersecurity baseline testing."""
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    normal_apps = ["chrome.exe", "code.exe", "msedge.exe", "acrobat.exe", "python.exe"]
    threat_apps = ["nmap.exe", "wireshark.exe", "powershell.exe", "tor.exe"]

    for i in range(n_samples):
        is_threat = i % 4 == 0  # 25% positive class
        if is_threat:
            app = threat_apps[i % len(threat_apps)]
            tamper = ["extension_inactive"] if i % 2 == 0 else []
            burst = round(rng.uniform(8.0, 25.0), 2)
            udoms = round(rng.uniform(4.0, 15.0), 2)
            hr = rng.choice([21, 22, 23, 1, 14])
            dur = rng.randint(5, 60)
            threat_type = "tamper_evasion" if tamper else "recon_or_tool_burst"
        else:
            app = normal_apps[i % len(normal_apps)]
            tamper = []
            burst = round(rng.uniform(0.5, 4.0), 2)
            udoms = round(rng.uniform(0.5, 3.0), 2)
            hr = rng.randint(9, 17)
            dur = rng.randint(20, 300)
            threat_type = "normal_telemetry"

        rows.append(
            {
                "app_exe": app,
                "tamper_flags": tamper,
                "tamper_suspected": bool(tamper),
                "burst_rate_per_min": burst,
                "unique_domains_per_min": udoms,
                "hour_of_day": hr,
                "duration": dur,
                "is_cyber_threat": int(is_threat),
                "threat_type": threat_type,
                "source": "synthetic",
            }
        )
    return rows


class EndpointCybersecurityDetector:
    """Calibrated logistic detector on collected endpoint system/network metadata."""

    def __init__(self) -> None:
        self.scaler = StandardScaler()
        self.clf = LogisticRegression(class_weight="balanced", random_state=42)
        self.fitted_ = False

    def fit_and_evaluate(self, telemetry: list[dict[str, Any]]) -> dict[str, Any]:
        X = np.array([extract_cyber_metadata_features(r) for r in telemetry], dtype=np.float64)
        y = np.array([int(r["is_cyber_threat"]) for r in telemetry], dtype=int)

        X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
        X_tr_s = self.scaler.fit_transform(X_tr)
        X_te_s = self.scaler.transform(X_te)
        self.clf.fit(X_tr_s, y_tr)
        self.fitted_ = True

        y_pred = self.clf.predict(X_te_s)
        y_prob = self.clf.predict_proba(X_te_s)[:, 1]
        report = classification_report(y_te, y_pred, output_dict=True, zero_division=0)
        return {
            "test_size": len(y_te),
            "macro_f1": round(float(f1_score(y_te, y_pred, average="macro")), 4),
            "roc_auc": round(float(roc_auc_score(y_te, y_prob)), 4),
            "classification_report": report,
            "research_baselines": RESEARCH_BASELINES,
        }

    def predict(self, event: dict[str, Any], *, threshold: float = 0.65) -> dict[str, Any]:
        if not self.fitted_:
            raise RuntimeError("EndpointCybersecurityDetector must be fitted before predict().")
        vec = np.array([extract_cyber_metadata_features(event)], dtype=np.float64)
        prob = float(self.clf.predict_proba(self.scaler.transform(vec))[0][1])
        detected = prob >= threshold
        app_exe = str(event.get("app_exe") or event.get("app_name") or "").lower()
        tamper = bool(event.get("tamper_suspected")) or bool(event.get("tamper_flags"))
        threat_type = (
            "tamper_evasion"
            if (detected and tamper)
            else "recon_or_tool_burst"
            if (detected and app_exe in _SECURITY_OR_ADMIN_TOOLS)
            else "anomalous_burst"
            if detected
            else "normal_telemetry"
        )
        return {
            "cyber_threat_detected": detected,
            "cyber_risk_probability": round(prob, 4),
            "threat_type": threat_type,
            "requires_human_verification": True,
            "scope_disclaimer": "Covers collected endpoint metadata only; never classifies gaming or educational browsing.",
        }
