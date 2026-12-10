# Technical Documentation — Smart Campus Shield AI

---

## 1. Architecture Diagrams (Verified Against Codebase)

### 1.1 Overall Single-Laptop Architecture
```mermaid
flowchart LR
    CHROME["Chrome + MV3 Extension"] -->|"127.0.0.1 + X-Bridge-Token"| BRIDGE["LocalBridgeServer (127.0.0.1)"]
    BRIDGE -->|"BrowserContextState"| COL["ActivityCollector (10s)"]
    COL -->|"DPAPI SQLite"| Q["OfflineQueue"]
    Q -->|"POST /api/agent/activity"| API["Flask Agent API (127.0.0.1:5000)"]
    API -->|"Validate + Store"| DB[("MongoDB")]
    API -->|"Background Hook"| DET["Rule Engine + 2-Min Streak + AI"]
    DET --> INC["Incident + Faculty Assignment + Email"]
    WEB["Bootstrap 5 + Chart.js + SocketIO UI"] <--> DB
    CMD["CommandExecutor (6 Commands)"] <-->|"GET /api/agent/commands"| API
```

### 1.2 Flask Server Layers (`server/app/`)
```mermaid
flowchart TB
    R["routes/ (auth, dashboard, devices, timetables, ocr, incidents, commands, reports, agent_api, realtime)"] --> SEC["security/ (Argon2id, RBAC decorators, CSRF, Limiter, validators, agent_auth)"]
    SEC --> SVC["services/ (detection, timetable, ocr, incident, email, command, report, retention, demo)"]
    SVC --> AI["ai/ (TF-IDF + LogisticRegression, IsolationForest)"]
    SVC --> MOD["models/ (PyMongo CRUD + indexes)"]
```

### 1.3 Windows Agent Layers (`agent/src/scs_agent/`)
```mermaid
flowchart TB
    MAIN["main.py (SingleInstanceGuard + Consent + Tray)"] --> CFG["config/ (DPAPI CryptProtectData + scrypt)"]
    MAIN --> COL["collector/ (win_sampler + sanitizer + 10s batcher)"]
    MAIN --> NET["network/ (AgentApiClient + DPAPI SQLite OfflineQueue + 3 Workers)"]
    MAIN --> CMD["commands/ (CommandStateStore + 6-Command Executor + SoftLockManager)"]
    MAIN --> BR["bridge/ (127.0.0.1 LocalBridgeServer)"]
    MAIN --> INT["integrity/ (TamperMonitor SHA-256 + extension_inactive + watchdog)"]
```

### 1.4 Chrome Extension & Local Bridge
```mermaid
sequenceDiagram
    participant Chrome as Chrome MV3 Service Worker
    participant Bridge as LocalBridgeServer (127.0.0.1)
    participant Agent as ActivityCollector / StateStore
    Chrome->>Bridge: POST /browser-event (X-Bridge-Token, sanitized URL)
    Bridge->>Agent: Update BrowserContextState
    Chrome->>Bridge: GET /blocklist (X-Bridge-Token)
    Bridge-->>Chrome: {"ok": true, "domains": [...]}
    Chrome->>Chrome: declarativeNetRequest updateDynamicRules (main_frame)
```

### 1.5 Activity Detection & Two-Minute Rule (`services/detection_service.py`)
```mermaid
flowchart TD
    S["Normalized Sample"] --> WL{"Lab/Subject Whitelist?"}
    WL -- Yes --> SAFE["Ignore"]
    WL -- No --> RULE{"Matches restricted_domains / restricted_apps?"}
    RULE -- Yes --> STREAK["Update device_streaks (gap <= 30s)"]
    STREAK --> TWO{"accumulated_seconds >= 120?"}
    TWO -- Yes --> COOL{"Cooldown (10 min) active?"}
    COOL -- No --> INC["Create Incident + Risk Score (0-100)"]
    RULE -- No --> AI["TF-IDF + LogisticRegression (conf >= 0.65?)"]
    AI -- Low Conf --> REV["ai_review_queue (needs_review)"]
    AI -- High Conf Restricted --> STREAK
```

### 1.6 Incident & Faculty Assignment (`services/incident_service.py`)
```mermaid
flowchart LR
    INC["New Incident (started_at)"] --> TT["get_active_entry(branch, section, lab, started_at)"]
    TT -->|"Approved Timetable + Exceptions (Holiday > Cancel > Sub)"| FAC["Assign Faculty (assignment_source=faculty)"]
    TT -->|"No Match"| LA["Lab Administrator Fallback (lab_admin)"]
    LA -->|"No Lab Admin"| UN["Unassigned (unassigned)"]
```

---

## 2. MongoDB Collections (23 Collections)
`users`, `devices`, `labs`, `activity` (TTL index 7–365d), `incidents`, `commands`, `faculty`, `subjects`, `timetables`, `timetable_entries`, `timetable_exceptions`, `ocr_jobs`, `restricted_domains`, `restricted_apps`, `lab_whitelists`, `device_streaks`, `device_events`, `ai_review_queue`, `training_samples`, `email_logs`, `audit_logs`, `login_attempts`, `settings`.

---

## 3. API Contract v2 & AI Detection
- **Contract v2 (`docs/API_CONTRACT.md`):** Frozen across all phases (`POST /api/agent/heartbeat`, `POST /api/agent/activity`, `POST /api/agent/event`, `GET /api/agent/commands`, `POST /api/agent/commands/<id>/result` with `X-Device-Id` + `X-Api-Key`).
- **AI Classifier (`docs/MODEL_REPORT.md`):** Latest trained model `v20261210_193824` (`TF-IDF` + `LogisticRegression`) on 317 samples (315 curated seed + 2 admin-labeled), stratified 80/20 split (64 held-out samples): measured test accuracy `1.0000`, macro F1 `1.0000`. *Honest limitation:* reflects consistency on a small template-derived seed; real-world generalization requires ongoing admin labeling via `training_samples`. `IsolationForest` flags anomalous session behavior only when sufficient session data exists.

---

## 4. Security Model & Data Retention
- **Web Auth:** Argon2id (`argon2-cffi`), 5-attempt/15-min lockout, `HttpOnly`/`SameSite=Lax` cookies, 30-min idle timeout, CSRF (`Flask-WTF`), `Flask-Limiter`, NoSQL type validators (`validators.py`), HTTP security headers (`CSP`, `nosniff`, `SAMEORIGIN`, `Referrer-Policy`, `HSTS`).
- **Agent Auth & Storage:** `secrets.token_urlsafe(32+)` API keys hashed with HMAC-SHA256/SHA-256 (`hmac.compare_digest`); Windows DPAPI (`CryptProtectData`, user scope) for `config.dpapi` and SQLite `queue.db`; `hashlib.scrypt` for emergency unlock.
- **Retention:** `activity.timestamp` MongoDB TTL index (default 30 days, admin-configurable 7–365 days), orphaned upload cleanup (`flask cleanup-retention`, 90 days).

---

## 5. Future Scope
1. **HTTPS Certificate Pinning:** Pin the institutional TLS leaf/CA fingerprint in `AgentApiClient`.
2. **Authenticode Code Signing:** Sign `SmartCampusShieldAgent.exe` with an institutional certificate to eliminate SmartScreen warnings.
3. **SIEM Integration:** Stream `audit_logs` and `incidents` via syslog/webhook/CEF to an institutional SIEM.
4. **Multi-College Tenancy:** Partition collections by `tenant_id` / `college_id` for multi-campus SaaS hosting.
5. **Expanded ML Dataset:** Collect real anonymized lab telemetry labels via `training_samples` to replace template seed rows.
6. **Edge & Firefox Extensions:** Port the MV3 `service_worker.js` + `managed_schema.json` to Microsoft Edge Add-ons and Firefox WebExtensions.
7. **Institutional SSO:** Integrate SAML 2.0 / OIDC (Google Workspace / Microsoft Entra ID) for faculty/admin login.
8. **Advanced Analytics:** Cross-semester trend forecasting and automated anomaly baselining per lab.
