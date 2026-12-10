# Smart Campus Shield AI — Multi-AI Architecture, Security & Verification Guide (Phases 26–39)

## 1. Complete AI Architecture

Smart Campus Shield AI uses a **local-first, privacy-preserving hybrid AI architecture** coordinated by a single centralized router (`server/app/ai/orchestrator.py`):

```text
Windows Agent + Chrome Extension
        │  (Sanitized metadata over API Contract v3)
        ▼
Flask Detection Engine (services/detection_service.py)
        ├── Rules + Immediate Policy Engine (always local, synchronous)
        └── AIOrchestrator (server/app/ai/orchestrator.py)
              ├── classify_activity          ──▶ TF-IDF + Logistic Regression (local)
              ├── detect_anomaly             ──▶ Isolation Forest (local)
              ├── risk_analysis              ──▶ Weighted 0–100 Risk Engine (local)
              ├── ocr_postprocess            ──▶ Tesseract OCR + rapidfuzz (local)
              ├── immediate_security_decision──▶ Local Rules + ML (never external LLM)
              └── Advisory Narrative Tasks (only for significant events / reports / Q&A)
                    ├── Primary External LLM (Gemini or Groq, admin-configured)
                    ├── Fallback External LLM (Groq or Gemini, admin-configured)
                    └── Deterministic Local Fallback (always available)
```

External LLMs **never** block activity ingestion, **never** override verified detection outcomes, and **never** execute device commands.

---

## 2. Integrated AI/ML Models & Purpose

| Component | Module | Purpose |
| :--- | :--- | :--- |
| **TF-IDF + Logistic Regression** | `server/app/ai/classifier.py`, `title_analyzer.py` | Classifies sanitized app name, window title, and domain into safe/restricted categories with confidence scores and model versioning. |
| **Isolation Forest** | `server/app/ai/anomaly.py` | Detects behavioral anomalies (app switching, bursts, off-hours/outside-schedule activity) when sufficient samples (`MIN_ANOMALY_SAMPLES = 20`) exist. |
| **0–100 Risk Engine** | `server/app/services/detection_service.py` | Combines rule hits, ML confidence, anomaly flags, off-hours, and practical-session context into transparent risk scores and contributing factors. |
| **Tesseract OCR + rapidfuzz** | `server/app/services/ocr_service.py` | Extracts timetable entries (Branch, Section, Day, 12h/24h Time, Subject, Faculty, Lab) from PNG/JPEG/PDF uploads and flags missing/ambiguous cells for manual admin approval. |
| **Google Gemini (`google-genai`)** | `server/app/ai/gemini_provider.py` | Optional advisory LLM (`gemini-3.5-flash-lite` default) for incident explanations, security summaries, report narratives, recommendations, and admin Q&A. |
| **Groq (`requests` Chat Completions)** | `server/app/ai/groq_provider.py` | Optional low-latency LLM (`openai/gpt-oss-20b` default) following the identical `GeminiProvider` interface, used as primary or fallback LLM. |
| **AI Orchestrator** | `server/app/ai/orchestrator.py` | Routes every AI task, enforces provider toggles, manages primary→fallback→local chains, caches repeatable requests (SHA-256 LRU), and records `generated_by` provider attribution. |

---

## 3. API Keys & Configuration Instructions

All external AI credentials live **only** in `server/.env` (never committed to Git, never exposed to frontend bundles):

```env
# Optional Google Gemini AI provider
GEMINI_API_KEY=
GEMINI_MODEL=gemini-3.5-flash-lite
GEMINI_TIMEOUT_SECONDS=10
GEMINI_MAX_RETRIES=1

# Optional Groq AI provider
GROQ_API_KEY=
GROQ_MODEL=openai/gpt-oss-20b
GROQ_TIMEOUT_SECONDS=10
GROQ_MAX_RETRIES=1
```

Administrators select **Preferred LLM** (`none`, `gemini`, `groq`) and **Fallback LLM** (`none`, `gemini`, `groq`) in `/detection/rules`.

---

## 4. Key Files Created & Modified (Phases 26–39)

- **AI Core:** `server/app/ai/orchestrator.py`, `server/app/ai/gemini_provider.py`, `server/app/ai/groq_provider.py`, `server/app/ai/llm_explainer.py`, `server/app/ai/classifier.py`, `server/app/ai/anomaly.py`, `server/app/ai/title_analyzer.py`
- **Services:** `server/app/services/detection_service.py`, `server/app/services/assistant_service.py`, `server/app/services/report_service.py`, `server/app/services/ocr_service.py`, `server/app/services/dashboard_service.py`
- **Routes & Templates:** `server/app/routes/detection.py`, `server/app/routes/dashboard.py`, `server/app/routes/reports.py`, `server/app/templates/detection/rules.html`, `server/app/templates/incidents/detail.html`, `server/app/templates/dashboards/admin.html`, `server/app/templates/dashboards/faculty.html`, `server/app/templates/components/ai_insights_panel.html`, `server/app/templates/reports/index.html`, `server/app/templates/timetables/ocr_review.html`
- **Agent & Extension:** `agent/src/scs_agent/bridge/server.py`, `agent/src/scs_agent/commands/executor.py`, `agent/extension/background.js`
- **Tools & Tests:** `server/tools/test_gemini_live.py`, `server/tests/test_phase26_realtime_tab.py` through `server/tests/test_phase39_privacy_security_reliability.py`, `agent/tests/test_phase26_tab_response.py`, `agent/tests/test_phase29_tab_isolation.py`

---

## 5. API Contract & Database Changes

- **API Contract (`v3`):** Added `close_tab` command type (`{"domain": ..., "tab_id": ...}`) to the authorized command pipeline (`GET /api/agent/commands`, `POST /api/agent/commands/<id>/result`) so only the specific violating Chrome tab is closed.
- **Database (`incidents`):** Added advisory explanation fields (`ai_explanation_provider`, `ai_explanation_status`, `ai_next_steps`, `ai_next_steps_provider`) and auto-response tracking (`auto_response_status`, `auto_command_id`, `tab_close_result`).
- **Database (`settings.detection_config`):** Added `ai_confidence_threshold`, `auto_close_tabs_enabled`, `warn_before_close`, `llm_provider`, `llm_fallback_provider`.
- **Database (`ocr_jobs`):** Added `ocr_review_summary`, `requires_human_approval: True`, and per-entry `missing_fields` / `ambiguous_fields` / `needs_review`.
- **Database (`audit_logs`):** Added `admin_assistant_query`, `auto_tab_close_succeeded`, `auto_tab_close_failed`.

---

## 6. Actual Verified Test Results

- **Server Full Suite (`server/`):**
  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests/ -q
  ```
  **Result:** `124 passed, 1 warning in 621.42s` (real MongoDB Atlas test DB `smart_campus_shield_test` + offline mocked external LLM tests).
- **Agent Full Suite (`agent/`):**
  ```powershell
  $env:PYTHONPATH="src"; ..\server\.venv\Scripts\python.exe -m pytest tests/ -q
  ```
  **Result:** `30 passed in 7.40s`.
- **Live External API Verification (Separate from Offline Tests):**
  - Verified live Groq API key against `openai/gpt-oss-20b` for both `admin_qa` and `explain_incident` (`provider: 'groq'`, `fallback_used: False`).

---

## 7. How to Run & Demonstrate

1. **Start Flask Server:**
   ```powershell
   cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\server
   .\.venv\Scripts\python.exe run.py
   ```
2. **Start Windows Agent:**
   ```powershell
   cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
   $env:PYTHONPATH="src"; ..\server\.venv\Scripts\python.exe -m scs_agent
   ```
3. **Demo Flow:**
   - Open `http://127.0.0.1:5000/detection/rules` → confirm **AI Provider Availability** and set Preferred/Fallback LLM.
   - Visit a restricted domain in Chrome → immediate incident creation + automatic single-tab closure (`close_tab`) + advisory AI explanation & next steps on `/incidents/<id>`.
   - Open `/admin/dashboard` → test **Administrator AI Assistant** preset questions and **AI Insights** panel.
   - Open `/reports` → preview **Weekly**, **Category-Wise**, **Lab-Wise Risk**, or **Repeated Incidents** with **AI Security Summary** and export PDF/CSV.
   - Open `/timetables/ocr` → upload a timetable image, review highlighted missing/ambiguous cells, save as Draft, and manually approve.

---

## 8. Known Limitations & Estimated API Costs

- **Known Limitations:** External LLM explanations depend on internet connectivity and valid API keys (falling back locally when unavailable); Tesseract OCR accuracy depends on scan resolution/contrast (mitigated by mandatory human review); Chrome extension tab closure applies to the active browser profile where the extension is loaded.
- **Estimated API Costs:** Both Google AI Studio (Gemini free tier) and Groq offer free/low-cost developer tiers. Because external LLMs are invoked **only** for significant incident explanations (`risk_score >= 60`), on-demand admin Q&A, and report previews (never per 10-second activity heartbeat), typical lab usage remains well within free/minimal-cost quotas (< \$1–\$5/month even under heavy demo/lab traffic).
