# Detection Engine & Risk Scoring — Smart Campus Shield AI

This document defines the deterministic rule engine, immediate real-time evaluation with event-ID deduplication and cooldown, AI classification fallback, IsolationForest anomaly check, and 0–100 risk-score formula.

---

## 1. Evaluation Order (Rules Always Run Before AI)

1. **Lab Whitelists (`lab_whitelists`):** If the sample's `app_name` or `domain` is whitelisted for its `lab_code`, the sample is immediately marked **allowed** (`safe`).
2. **Deterministic Rules (`restricted_apps`, `restricted_domains`):** Exact match on `app_name` or `domain` / `registrable_domain` across the six categories (`game`, `entertainment`, `social`, `adult`, `proxy_vpn`, `malicious`).
3. **AI Classifier Fallback (`server/app/ai/classifier.py`):** Only samples not decided by whitelists or rules are passed to the TF-IDF (word + char n-grams) + Logistic Regression pipeline.
   - Predictions below `ai_confidence_threshold` (default `0.65`) are **never escalated** to incidents and are instead stored in `ai_review_queue` (`status: "needs_review"`) for human labeling.

---

## 2. Immediate Real-Time Detection, Deduplication & Cooldown

Qualifying restricted activity is evaluated immediately as soon as samples arrive (no 120-second wait):

- Incoming batches are **sorted chronologically by `timestamp`** so late or out-of-order offline-queue uploads are evaluated accurately.
- **Event-ID Deduplication:** Each sample carries a deterministic `idempotency_key` (`device_id + timestamp + app_name`); already-processed `event_id`s in `incidents.processed_event_ids` are ignored.
- **Cooldown & Ongoing Activity Grouping:** If an `open` incident or active cooldown (`cooldown_minutes`, default **10 min**) exists for `(device_id, category)`, the sample attaches to that incident (`sample_count += 1`) without creating a duplicate.
- Otherwise, **one** new incident is created immediately with timetable-based faculty attribution (`faculty -> lab_admin -> unassigned`).
- Optional external LLM explanations (`gemini`/`groq`) run asynchronously so external API latency never delays detection.

---

## 3. IsolationForest Behavioral Anomaly Detection

- Features per 5-sample window: `unique_apps_per_hour`, `switch_rate`, `restricted_time_ratio`, `off_hours_ratio`.
- **Minimum Data Requirement:** `MIN_ANOMALY_SAMPLES = 20`. When fewer than 20 samples exist for a device, IsolationForest does nothing (`anomaly=False, reason="insufficient_data"`).

---

## 4. Risk Score Formula (0–100)

| Factor | Points | Condition |
| :--- | :---: | :--- |
| Category Severity | +15 to +45 | `malicious` (+45), `adult` (+40), `proxy_vpn` (+35), `game` (+25), `social` (+20), `entertainment` (+15) |
| Continuous Duration | +0 to +20 | `min(20, int((accumulated_seconds / 120) * 10))` |
| Repetition (24h) | +0 to +15 | `min(15, prior_incidents_24h * 5)` |
| Off-Hours Usage | +10 | Sample hour outside `08:00–18:00` UTC (configurable) |
| Practical Session | +10 | Lab is in `practical_mode_labs` |
| Behavioral Anomaly | +15 | IsolationForest flagged anomaly |

Total score is clamped to `[0, 100]` and every contributing factor is recorded in `incidents.risk_factors[]`.
