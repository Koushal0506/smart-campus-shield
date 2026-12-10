# AI Integration Plan & Project Audit — Smart Campus Shield AI

**Audit Date:** 2026-12-11  
**Scope:** Complete codebase audit prior to the Phase 27–38 AI & automation upgrade track.  
**Constraint:** Audit and planning only; no application code modified in this step.

---

## 1. Existing Architecture

- **Central Server (`server/app/`):** Flask application factory (`create_app`), PyMongo (23 collections), Flask-SocketIO, Flask-WTF (CSRF), Flask-Limiter, Argon2id (`argon2-cffi`), Bootstrap 5 + Chart.js.
- **Windows Agent (`agent/src/scs_agent/`):** User-session `pystray` tray app, `pywin32` + `psutil` 10s sampler, privacy sanitizer, DPAPI (`CryptProtectData`) config & SQLite `OfflineQueue`, `AgentApiClient` (`requests.Session`), 7-command `CommandExecutor`, `127.0.0.1` `LocalBridgeServer`, `TamperMonitor`, and visible `watchdog`.
- **Chrome Extension (`agent/extension/`):** Manifest V3 (`tabs`, `storage`, `declarativeNetRequest`, `alarms`) communicating solely with `127.0.0.1` via `X-Bridge-Token`, tracking `tab_id -> domain`, syncing `/blocklist`, and executing `/tab-actions` (`chrome.tabs.remove`).

---

## 2. Existing Working AI, ML, OCR & Detection Functionality

| Component | Location | Current Status |
| :--- | :--- | :--- |
| **Rule Engine** | `server/app/services/detection_service.py` | Evaluates lab whitelists (`lab_whitelists`), `restricted_apps`, and `restricted_domains` before AI. |
| **Immediate Detection & Cooldown** | `server/app/services/detection_service.py` | The legacy 120-second `streak_threshold_seconds` / `device_streaks` wait was already removed (`7f9d245`). Each qualifying sample triggers immediate incident creation with `idempotency_key` deduplication and configurable `cooldown_minutes` (default 10). Legacy `device_streaks` index remains in `models/indexes.py`. |
| **TF-IDF + Logistic Regression** | `server/app/ai/classifier.py` | Word (1–2) + Char (3–5) `TfidfVectorizer` + `LogisticRegression`, trained on `classification_seed.csv` + `training_samples` (`v20261210_193824`, 317 samples, 64 held-out, `1.0000` on curated seed). |
| **Title & Search-Term Analyzer** | `server/app/ai/title_analyzer.py` | Strips browser/search suffixes, extracts keywords, routes ambiguous/search-only hits to `ai_review_queue` (`needs_review`). |
| **IsolationForest Anomaly Detector** | `server/app/ai/anomaly.py` | Computes session features (unique apps/hour, switch rate, restricted ratio, off-hours ratio) when `>= 20` activity docs exist. |
| **AI Orchestrator & Optional LLM** | `server/app/ai/orchestrator.py`, `llm_explainer.py` | Coordinates local ML and optional Gemini/Groq explanations for significant incidents (`risk_score >= 60`). |
| **Risk Scoring (0–100)** | `server/app/services/detection_service.py` | Transparent additive formula (`category`, `interval`, `prior_incidents_24h`, `off_hours`, `practical_session`, `anomaly_flagged`). |
| **Tesseract OCR + RapidFuzz** | `server/app/services/ocr_service.py` | PyMuPDF + Pillow preprocessing + `pytesseract.image_to_data` + `rapidfuzz` matching with High/Medium/Low confidence flags and Draft-only saving. |
| **Device Commands & Bridge** | `command_service.py`, `executor.py`, `bridge/server.py`, `service_worker.js` | Contract v3 supports 7 constrained commands (`warn`, `kill_process`, `lock`, `unlock`, `block_domain`, `unblock_domain`, `close_tab`). |

---

## 3. Missing AI Functionality & Integration Gaps (Target for Phases 27–38)

1. **Legacy Cleanup:** Remove unused `device_streaks` index/references in `models/indexes.py` and `demo_service.py`, and remove remaining 2-minute references in older docs (`ARCHITECTURE.md`, `DETECTION.md`).
2. **Real-Time SocketIO AI Telemetry:** Emit live AI classification, `needs_review` alerts, and `close_tab` completion updates over Flask-SocketIO to the Admin/Faculty dashboards (currently `tab_close_result` updates in MongoDB and requires page refresh/polling).
3. **IsolationForest Persistence & UI Visibility:** Persist anomaly scores/feature vectors (`anomaly_score`, `session_features`) and surface an Anomaly Insights panel on Device Detail & Admin Dashboard.
4. **Richer ML Dataset & Active Learning Loop:** Expand `classification_seed.csv` with diverse real-world browser titles/search terms, add bulk review/retrain feedback metrics in `/detection/ai`, and track model precision/recall drift over time.
5. **LLM Explanation Caching, Audit & Rate Limits:** Cache LLM explanations per `(category, domain, normalized_title)` to avoid repeat API calls, log LLM usage in `audit_logs`, and add an admin "Test LLM Explainer" check.
6. **AI-Assisted OCR Post-Processing:** Improve multi-column timetable cell parsing and teacher/subject disambiguation in `ocr_service.py` while keeping Draft-only human approval.
7. **Live Chrome Extension E2E Verification:** Add automated/scripted verification harness for `tab_id` tracking and `close_tab` round-trip.

---

## 4. Files Identified for Modification (Next Phases)

- **Server:** `server/app/models/indexes.py`, `server/app/services/demo_service.py`, `server/app/services/detection_service.py`, `server/app/ai/anomaly.py`, `server/app/ai/llm_explainer.py`, `server/app/ai/classifier.py`, `server/app/services/ocr_service.py`, `server/app/routes/realtime.py`, `server/app/routes/detection.py`, `server/app/templates/detection/ai_review.html`, `server/app/templates/dashboard/admin.html`.
- **Docs:** `docs/ARCHITECTURE.md`, `docs/DETECTION.md`, `docs/PROGRESS.md`.

---

## 5. Proposed Integration Architecture & Dependencies

- **Architecture:** Keep existing monorepo, Contract v3 (`docs/API_CONTRACT.md`), rule-before-AI ordering, and privacy whitelist. Extend `detection_service.py` → `realtime.py` SocketIO events and persist IsolationForest metrics alongside incidents/device health.
- **Dependencies:** **No new paid services or third-party packages required.** Continue using `scikit-learn`, `joblib`, `rapidfuzz`, `pytesseract`, `Pillow`, `PyMuPDF`, and stdlib `urllib.request` for optional Gemini/Groq.
- **API Contract Changes:** **None required** (Contract v3 `close_tab` is already in place; any future change will be proposed for approval first).

---

## 6. Recommended Implementation Sequence (Phases 27–38)

1. **Cleanup & SocketIO Live AI Events:** Clean legacy `device_streaks` references; push live AI/tab-close events to dashboards.
2. **ML Dataset & Active Learning Upgrade:** Expand seed examples, add `/detection/ai` metrics & drift/confusion-matrix UI.
3. **IsolationForest Insights & Risk Tuning:** Persist anomaly feature breakdowns and surface them in Device Health.
4. **LLM Explainer Hardening:** Add explanation caching, audit logging, and safe fallback tests.
5. **OCR Table-Parsing Enhancement:** Improve row/column heuristic parsing without relaxing Draft-only approval.
6. **Full Regression & Live Browser Walkthrough:** Verify end-to-end latency, false-positive loop, and stability.

---

## 7. Potential Risks

1. **Alert Fatigue on Immediate Detection:** Without the 120s buffer, misconfigured `cooldown_minutes=0` or overly broad keywords could flood incidents; keep default `cooldown_minutes=10` and `ai_confidence_threshold >= 0.65`.
2. **False-Positive Tab Closures:** Mitigated by requiring either a deterministic rule match or high-confidence ML (`>= threshold`) + `domain` presence + `needs_review` gating on search queries.
3. **MongoDB Atlas Latency in Tests:** Synchronous/background detection threads in `pytest` require clean deterministic waits.
