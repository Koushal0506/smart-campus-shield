"""Step 7: Lightweight Typed Multi-Agent Orchestrator (No Heavy Framework).

10 real agent classes with typed dataclass I/O, calling real Step 1-6 models
and MongoDB services, with routing, failure isolation, duplicate-event
prevention, execution logs, timing, confidence gates, and human-verification gates.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import time
from typing import Any

from pymongo.database import Database

from app.ai.anomaly_detector import score_window_against_lab_baseline
from app.ai.cybersecurity_module import EndpointCybersecurityDetector, generate_synthetic_cyber_telemetry
from app.ai.model_lifecycle import predict_and_log
from app.ai.risk_engine import calculate_transparent_risk
from app.models.db import get_db
from app.services.activity_service import extract_registrable_domain
from app.services.timetable_service import get_active_entry


# ---------------------------------------------------------------------------
# Typed Inputs & Outputs
# ---------------------------------------------------------------------------


@dataclass
class AgentExecutionRecord:
    agent: str
    ok: bool
    duration_ms: float
    summary: str
    error: str | None = None


@dataclass
class MonitoringOutput:
    event_id: str
    device_id: str
    lab_id: str
    branch: str
    section: str
    app_exe: str
    domain: str
    registrable_domain: str
    duration: int
    timestamp: datetime


@dataclass
class ClassificationOutput:
    predicted_label: str
    raw_top_label: str
    confidence: float
    gated_to_unknown: bool
    model_version: str
    prediction_id: str | None = None


@dataclass
class CybersecurityOutput:
    cyber_threat_detected: bool
    cyber_risk_probability: float
    threat_type: str


@dataclass
class PolicyOutput:
    whitelisted: bool
    policy_match: bool
    matched_rule: str | None
    category: str | None


@dataclass
class AnomalyOutput:
    is_anomaly: bool
    anomaly_score: float
    top_contributing_factors: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class RiskOutput:
    risk_score: int
    risk_level: str
    confidence: float
    factors: list[dict[str, Any]] = field(default_factory=list)
    requires_human_verification: bool = True


@dataclass
class TimetableOutput:
    status: str
    faculty_id: str | None = None
    subject: str | None = None


@dataclass
class NotificationOutput:
    queued: bool
    reason: str


@dataclass
class InvestigationOutput:
    incident_created: bool
    incident_id: str | None
    requires_human_verification: bool
    review_queued: bool


@dataclass
class ReportingOutput:
    summary_text: str
    duplicate_skipped: bool
    execution_log: list[AgentExecutionRecord] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 10 Real Agent Classes
# ---------------------------------------------------------------------------


class MonitoringAgent:
    """Validates and normalizes endpoint metadata without collecting PII."""

    def run(self, raw_event: dict[str, Any]) -> MonitoringOutput:
        dev_id = str(raw_event.get("device_id") or "").strip()
        if not dev_id:
            raise ValueError("Missing device_id.")
        ts_raw = raw_event.get("timestamp")
        ts = ts_raw if isinstance(ts_raw, datetime) else datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        app_exe = str(raw_event.get("app_exe") or raw_event.get("app_name") or "unknown.exe").strip().lower()
        dom = str(raw_event.get("domain") or "").strip().lower()
        reg_dom = extract_registrable_domain(dom) or ""
        eid = str(
            raw_event.get("idempotency_key")
            or hashlib.sha256(f"{dev_id}|{ts.isoformat()}|{app_exe}|{dom}".encode("utf-8")).hexdigest()[:24]
        )
        return MonitoringOutput(
            event_id=eid,
            device_id=dev_id,
            lab_id=str(raw_event.get("lab_id") or raw_event.get("lab_code") or "GENERAL").upper(),
            branch=str(raw_event.get("branch") or ""),
            section=str(raw_event.get("section") or ""),
            app_exe=app_exe,
            domain=dom,
            registrable_domain=reg_dom,
            duration=max(1, int(raw_event.get("duration") or raw_event.get("interval_seconds") or 10)),
            timestamp=ts,
        )


class ClassificationAgent:
    """Calls Step 6/Step 2 calibrated 9-class classifier with Unknown threshold gating."""

    def run(self, mon: MonitoringOutput, *, db: Database, confidence_threshold: float = 0.60) -> ClassificationOutput:
        res = predict_and_log(
            {
                "device_id": mon.device_id,
                "lab_id": mon.lab_id,
                "app_exe": mon.app_exe,
                "domain": mon.domain,
                "hour_of_day": mon.timestamp.hour,
                "day_of_week": mon.timestamp.weekday(),
                "duration": mon.duration,
            },
            db=db,
            confidence_threshold=confidence_threshold,
        )
        return ClassificationOutput(
            predicted_label=str(res.get("predicted_label", "Unknown")),
            raw_top_label=str(res.get("raw_top_label", "Unknown")),
            confidence=float(res.get("confidence", 0.0)),
            gated_to_unknown=bool(res.get("gated_to_unknown", True)),
            model_version=str(res.get("model_version", "unavailable")),
            prediction_id=res.get("prediction_id"),
        )


class CybersecurityAgent:
    """Evaluates collected endpoint system/network metadata via Step 4 detector."""

    def __init__(self) -> None:
        self._detector = EndpointCybersecurityDetector()
        self._detector.fit_and_evaluate(generate_synthetic_cyber_telemetry(n_samples=120, seed=42))

    def run(self, mon: MonitoringOutput, raw_event: dict[str, Any]) -> CybersecurityOutput:
        res = self._detector.predict(
            {
                "app_exe": mon.app_exe,
                "tamper_flags": raw_event.get("tamper_flags") or [],
                "tamper_suspected": bool(raw_event.get("tamper_suspected")),
                "burst_rate_per_min": float(raw_event.get("burst_rate_per_min", 1.0) or 1.0),
                "unique_domains_per_min": float(raw_event.get("unique_domains_per_min", 1.0) or 1.0),
                "hour_of_day": mon.timestamp.hour,
                "duration": mon.duration,
            }
        )
        return CybersecurityOutput(
            cyber_threat_detected=bool(res["cyber_threat_detected"]),
            cyber_risk_probability=float(res["cyber_risk_probability"]),
            threat_type=str(res["threat_type"]),
        )


class PolicyGamingAgent:
    """Checks lab whitelists and restricted domain/app rules in MongoDB."""

    def run(self, mon: MonitoringOutput, *, db: Database) -> PolicyOutput:
        if mon.registrable_domain:
            wl = db["lab_whitelists"].find_one(
                {"lab_code": mon.lab_id, "item_type": "domain", "value": mon.registrable_domain}
            )
            if wl is not None:
                return PolicyOutput(whitelisted=True, policy_match=False, matched_rule=None, category=None)
        wl_app = db["lab_whitelists"].find_one({"lab_code": mon.lab_id, "item_type": "app", "value": mon.app_exe})
        if wl_app is not None:
            return PolicyOutput(whitelisted=True, policy_match=False, matched_rule=None, category=None)

        if mon.registrable_domain:
            dom_rule = db["restricted_domains"].find_one(
                {"domain": mon.registrable_domain, "enabled": {"$ne": False}}
            )
            if dom_rule is not None:
                return PolicyOutput(
                    whitelisted=False,
                    policy_match=True,
                    matched_rule=f"domain:{mon.registrable_domain}",
                    category=str(dom_rule.get("category") or "game"),
                )
        app_rule = db["restricted_apps"].find_one({"app_name": mon.app_exe, "enabled": {"$ne": False}})
        if app_rule is not None:
            return PolicyOutput(
                whitelisted=False,
                policy_match=True,
                matched_rule=f"app:{mon.app_exe}",
                category=str(app_rule.get("category") or "game"),
            )
        return PolicyOutput(whitelisted=False, policy_match=False, matched_rule=None, category=None)


class AnomalyAgent:
    """Scores behavioral window against Step 3 per-lab baseline when available."""

    def __init__(self, baseline_bundle: dict[str, Any] | None = None) -> None:
        self._bundle = baseline_bundle

    def run(self, mon: MonitoringOutput, window: list[dict[str, Any]]) -> AnomalyOutput:
        if self._bundle is None:
            return AnomalyOutput(is_anomaly=False, anomaly_score=0.0, top_contributing_factors=[])
        res = score_window_against_lab_baseline(self._bundle, lab_id=mon.lab_id, window=window)
        return AnomalyOutput(
            is_anomaly=bool(res["is_anomaly"]),
            anomaly_score=float(res["anomaly_score"]),
            top_contributing_factors=list(res["top_contributing_factors"]),
        )


class RiskAgent:
    """Computes transparent 0-100 risk score via Step 5 Risk Engine."""

    def run(
        self,
        *,
        cls_out: ClassificationOutput,
        pol_out: PolicyOutput,
        anom_out: AnomalyOutput,
        mon: MonitoringOutput,
        db: Database,
    ) -> RiskOutput:
        if pol_out.whitelisted:
            return RiskOutput(risk_score=0, risk_level="Low", confidence=1.0, factors=[], requires_human_verification=False)

        priors = db["incidents"].count_documents(
            {"device_id": mon.device_id, "status": {"$in": ["resolved", "confirmed"]}}
        )
        res = calculate_transparent_risk(
            predicted_class=cls_out.predicted_label,
            calibrated_confidence=cls_out.confidence,
            policy_match=pol_out.policy_match,
            matched_rule=pol_out.matched_rule,
            anomaly_score=anom_out.anomaly_score,
            repeat_count=1,
            duration_seconds=mon.duration,
            prior_verified_incidents=priors,
        )
        return RiskOutput(
            risk_score=int(res["risk_score"]),
            risk_level=str(res["risk_level"]),
            confidence=float(res["confidence"]),
            factors=list(res["factors"]),
            requires_human_verification=bool(res["requires_human_verification"]),
        )


class TimetableAgent:
    """Resolves scheduled class & assigned faculty from MongoDB timetables."""

    def run(self, mon: MonitoringOutput, *, db: Database) -> TimetableOutput:
        if not (mon.branch and mon.section and mon.lab_id):
            return TimetableOutput(status="unmatched")
        entry = get_active_entry(mon.branch, mon.section, mon.lab_id, mon.timestamp, db=db)
        fid = entry.get("faculty_id")
        return TimetableOutput(
            status=str(entry.get("status") or "unmatched"),
            faculty_id=str(fid) if fid else None,
            subject=entry.get("subject_code") or entry.get("subject_name"),
        )


class NotificationAgent:
    """Queues scoped faculty notifications only when human-gated thresholds are met."""

    def run(self, *, risk_out: RiskOutput, pol_out: PolicyOutput, tt_out: TimetableOutput) -> NotificationOutput:
        if not (pol_out.policy_match or risk_out.risk_score >= 50):
            return NotificationOutput(queued=False, reason="below_notification_threshold")
        if not tt_out.faculty_id:
            return NotificationOutput(queued=False, reason="no_faculty_mapping_pending_review")
        return NotificationOutput(queued=True, reason=f"eligible_for_faculty:{tt_out.faculty_id}")


class InvestigationAgent:
    """Persists separate incident or review-queue records with human-verification gates."""

    def run(
        self,
        *,
        mon: MonitoringOutput,
        cls_out: ClassificationOutput,
        pol_out: PolicyOutput,
        risk_out: RiskOutput,
        db: Database,
    ) -> InvestigationOutput:
        if pol_out.whitelisted or (not pol_out.policy_match and risk_out.risk_score < 25):
            return InvestigationOutput(
                incident_created=False,
                incident_id=None,
                requires_human_verification=False,
                review_queued=False,
            )

        now = datetime.now(timezone.utc)
        inc_doc = {
            "device_id": mon.device_id,
            "lab_code": mon.lab_id,
            "branch": mon.branch,
            "section": mon.section,
            "app_name": mon.app_exe,
            "domain": mon.domain or None,
            "category": pol_out.category or cls_out.predicted_label,
            "matched_rule": pol_out.matched_rule or f"ai:{cls_out.predicted_label}",
            "ml_confidence": cls_out.confidence,
            "ml_model_version": cls_out.model_version,
            "ai_prediction_id": cls_out.prediction_id,
            "risk_score": risk_out.risk_score,
            "risk_level": risk_out.risk_level,
            "risk_factors": risk_out.factors,
            "requires_human_verification": True,
            "status": "open",
            "processed_event_ids": [mon.event_id],
            "created_at": now,
            "updated_at": now,
        }
        res = db["incidents"].insert_one(inc_doc)
        return InvestigationOutput(
            incident_created=True,
            incident_id=str(res.inserted_id),
            requires_human_verification=True,
            review_queued=cls_out.gated_to_unknown,
        )


class ReportingAgent:
    """Generates structured execution & advisory summary."""

    def run(
        self,
        *,
        mon: MonitoringOutput,
        cls_out: ClassificationOutput,
        risk_out: RiskOutput,
        inv_out: InvestigationOutput,
        execution_log: list[AgentExecutionRecord],
        duplicate_skipped: bool = False,
    ) -> ReportingOutput:
        text = (
            f"Device {mon.device_id} ({mon.lab_id}) | {mon.app_exe} / {mon.domain or '-'} | "
            f"Class={cls_out.predicted_label} ({cls_out.confidence:.2f}) | "
            f"Risk={risk_out.risk_score}/100 ({risk_out.risk_level}) | "
            f"Incident={inv_out.incident_id or 'none'} | HumanVerify={inv_out.requires_human_verification}"
        )
        return ReportingOutput(
            summary_text=text,
            duplicate_skipped=duplicate_skipped,
            execution_log=execution_log,
        )


# ---------------------------------------------------------------------------
# Lightweight Orchestrator
# ---------------------------------------------------------------------------


class MultiAgentOrchestrator:
    """Coordinates all 10 typed agents with dedupe, failure handling, timing, and human gates."""

    def __init__(
        self,
        *,
        anomaly_bundle: dict[str, Any] | None = None,
        confidence_threshold: float = 0.60,
    ) -> None:
        self.confidence_threshold = confidence_threshold
        self.monitoring = MonitoringAgent()
        self.classification = ClassificationAgent()
        self.cybersecurity = CybersecurityAgent()
        self.policy = PolicyGamingAgent()
        self.anomaly = AnomalyAgent(baseline_bundle=anomaly_bundle)
        self.risk = RiskAgent()
        self.timetable = TimetableAgent()
        self.notification = NotificationAgent()
        self.investigation = InvestigationAgent()
        self.reporting = ReportingAgent()
        self._seen_event_ids: set[str] = set()

    def _timed(self, name: str, log: list[AgentExecutionRecord], fn, default_val):
        t0 = time.perf_counter()
        try:
            out = fn()
            ms = round((time.perf_counter() - t0) * 1000, 2)
            log.append(AgentExecutionRecord(agent=name, ok=True, duration_ms=ms, summary="ok"))
            return out
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 2)
            log.append(AgentExecutionRecord(agent=name, ok=False, duration_ms=ms, summary="fallback", error=str(exc)))
            return default_val

    def process_event(
        self,
        raw_event: dict[str, Any],
        *,
        window: list[dict[str, Any]] | None = None,
        db: Database | None = None,
    ) -> dict[str, Any]:
        target_db = db if db is not None else get_db()
        log: list[AgentExecutionRecord] = []

        mon = self._timed("MonitoringAgent", log, lambda: self.monitoring.run(raw_event), None)
        if mon is None:
            return {"ok": False, "error": "MonitoringAgent validation failed.", "execution_log": [asdict(x) for x in log]}

        # Duplicate-event prevention (in-memory + MongoDB)
        if mon.event_id in self._seen_event_ids or target_db["incidents"].find_one({"processed_event_ids": mon.event_id}) is not None:
            return {
                "ok": True,
                "duplicate_skipped": True,
                "event_id": mon.event_id,
                "execution_log": [asdict(x) for x in log],
            }
        self._seen_event_ids.add(mon.event_id)

        cls_out = self._timed(
            "ClassificationAgent",
            log,
            lambda: self.classification.run(mon, db=target_db, confidence_threshold=self.confidence_threshold),
            ClassificationOutput("Unknown", "Unknown", 0.0, True, "fallback"),
        )
        cyber_out = self._timed(
            "CybersecurityAgent",
            log,
            lambda: self.cybersecurity.run(mon, raw_event),
            CybersecurityOutput(False, 0.0, "unavailable"),
        )
        pol_out = self._timed(
            "PolicyGamingAgent",
            log,
            lambda: self.policy.run(mon, db=target_db),
            PolicyOutput(False, False, None, None),
        )
        anom_out = self._timed(
            "AnomalyAgent",
            log,
            lambda: self.anomaly.run(mon, window or [raw_event]),
            AnomalyOutput(False, 0.0, []),
        )
        risk_out = self._timed(
            "RiskAgent",
            log,
            lambda: self.risk.run(cls_out=cls_out, pol_out=pol_out, anom_out=anom_out, mon=mon, db=target_db),
            RiskOutput(0, "Low", 0.0, [], True),
        )
        tt_out = self._timed(
            "TimetableAgent",
            log,
            lambda: self.timetable.run(mon, db=target_db),
            TimetableOutput("unmatched"),
        )
        notif_out = self._timed(
            "NotificationAgent",
            log,
            lambda: self.notification.run(risk_out=risk_out, pol_out=pol_out, tt_out=tt_out),
            NotificationOutput(False, "skipped_on_error"),
        )
        inv_out = self._timed(
            "InvestigationAgent",
            log,
            lambda: self.investigation.run(mon=mon, cls_out=cls_out, pol_out=pol_out, risk_out=risk_out, db=target_db),
            InvestigationOutput(False, None, True, False),
        )
        rep_out = self._timed(
            "ReportingAgent",
            log,
            lambda: self.reporting.run(
                mon=mon, cls_out=cls_out, risk_out=risk_out, inv_out=inv_out, execution_log=log
            ),
            ReportingOutput("report_failed", False, log),
        )

        return {
            "ok": True,
            "duplicate_skipped": False,
            "event_id": mon.event_id,
            "monitoring": asdict(mon),
            "classification": asdict(cls_out),
            "cybersecurity": asdict(cyber_out),
            "policy": asdict(pol_out),
            "anomaly": asdict(anom_out),
            "risk": asdict(risk_out),
            "timetable": asdict(tt_out),
            "notification": asdict(notif_out),
            "investigation": asdict(inv_out),
            "report": rep_out.summary_text,
            "execution_log": [asdict(x) for x in log],
        }
