# System Architecture — Smart Campus Shield AI

This document describes the high-level architecture, data flows, deployment topology, database collections, and security boundaries of **Smart Campus Shield AI**.

---

## 1. Architectural Principles

- **Agent-Initiated Communication:** The Windows agent initiates all HTTP/S requests to the Central Server. The server never connects into the college LAN or initiates inbound connections to workstations.
- **Localhost-Only Extension Bridge:** The Chrome Manifest V3 extension communicates exclusively with the agent's local HTTP bridge bound to `127.0.0.1` using a shared local token.
- **Server-Side Intelligence:** The agent collects minimized telemetry and executes approved commands; the server performs all rule evaluation, AI classification, risk scoring (0–100), and faculty identification.
- **Rules Before AI:** Deterministic rule-based detection runs before probabilistic AI classification (TF-IDF + Logistic Regression and IsolationForest).
- **Approved Timetables Only:** Faculty attribution uses only timetables explicitly reviewed and approved by an authorized administrator.
- **Strict Command Whitelist:** Device control supports exactly six command types (`warn`, `kill_process`, `lock`, `unlock`, `block_domain`, `unblock_domain`). Arbitrary shell execution is forbidden.

---

## 2. Layered Architecture

### 2.1 Central Server (Laptop 1)
1. **Presentation Layer:** Jinja2 templates, Bootstrap 5 responsive UI, Chart.js visualizations, and live Flask-SocketIO dashboard updates.
2. **Application Layer (`app/routes/`):** Flask Blueprints for web views, admin APIs, and the frozen Agent API (`/api/agent/*`).
3. **Security Layer (`app/security/`):** Argon2id password hashing, session/CSRF protection (Flask-WTF), rate limiting (Flask-Limiter), RBAC decorators, and hashed device API key verification.
4. **Business Logic Layer (`app/services/`):** Device registration, rule-based detection, two-minute continuous-activity evaluator, deduplication/cooldown, risk scoring, timetable OCR parsing, faculty identification, and command lifecycle management.
5. **AI Layer (`app/ai/`):** Feature extraction, TF-IDF + Logistic Regression activity classifier, IsolationForest anomaly detector, and model evaluation metrics.
6. **Data Layer (`app/models/`):** PyMongo collection wrappers, schema validation, indexes, and seed data loaders.
7. **Communication Layer:** Flask-SocketIO real-time event emitter for dashboard alerts and device status changes.
8. **Notification Layer (`app/tasks/`):** Outbound SMTP email alerts to identified faculty or lab administrators with delivery logging.

### 2.2 Windows Agent + Chrome Extension (Laptop 2)
1. **Desktop UI Layer:** Visible `pystray` system tray icon, status/consent window, warning dialogs, and full-screen Tkinter/Win32 soft-lock overlay.
2. **Collection Layer:** Foreground process (`psutil`) and trimmed window title (`pywin32`) sampler running on a 10-second cadence.
3. **Secure Config Layer:** Windows DPAPI (`CryptProtectData`) storage for `device_id`, `api_key`, server URL, and local bridge token.
4. **Server Communication Layer:** `requests` HTTP client with `X-Device-Id` and `X-Api-Key` headers, timeouts, and exponential backoff.
5. **Offline Queue Layer:** Local persistent buffer (SQLite) that stores unsent activity samples during network outages and flushes them when connectivity returns.
6. **Command Execution Layer:** Dispatcher enforcing the six-command whitelist, single-execution tracking per `command_id`, and result reporting.
7. **Local Bridge Layer:** Embedded HTTP server bound strictly to `127.0.0.1` exposing `POST /browser-event` and `GET /blocklist`.
8. **Browser Extension Layer:** Chrome Manifest V3 extension that strips query strings, forwards active tab domains/URLs to `127.0.0.1`, and enforces the local domain blocklist.
9. **Integrity Monitoring Layer:** Transparently emits `agent_started`, `agent_stopping`, `tamper_suspected`, and `lock_overridden` events to `/api/agent/event`.

---

## 3. Architecture Diagrams

### 3.1 Overall System Architecture
```mermaid
flowchart LR
    subgraph L2["Laptop 2: Lab Workstation (Windows)"]
        EXT["Chrome Extension (MV3)"] -->|"127.0.0.1 + Token"| BRIDGE["Local Bridge (127.0.0.1)"]
        BRIDGE --> COLLECT["Activity Collector"]
        COLLECT --> QUEUE["Offline Queue (SQLite)"]
        QUEUE --> CLIENT["Agent HTTP Client"]
        CMD_EXEC["Command Executor (6 Commands)"] --> UI["Tray Notice / Soft-Lock Overlay"]
        CLIENT --> CMD_EXEC
    end

    subgraph L1["Laptop 1: Central Server (Flask)"]
        API["Agent API (/api/agent/*)"] --> SEC["Auth & Rate Limiter"]
        SEC --> SVC["Detection, Risk & Faculty Services"]
        SVC --> AI["AI Classifier & Anomaly Detector"]
        SVC --> DB[("MongoDB")]
        SVC --> SMTP["SMTP Notifier"]
        SVC --> WS["Flask-SocketIO"]
        WEB["Admin Web UI (Bootstrap 5 + Chart.js)"] <--> WS
        WEB <--> DB
    end

    CLIENT -->|"HTTPS/HTTP Outbound Only"| API
```
The Windows agent on Laptop 2 collects minimized OS and browser telemetry (via the `127.0.0.1` local bridge) and buffers it in an offline queue before sending it outbound to Laptop 1. The Central Server authenticates each device request, runs deterministic rules and AI models, persists records in MongoDB, and pushes live updates to the Admin Web UI via Flask-SocketIO. No inbound connections are ever opened into Laptop 2.

---

### 3.2 Deployment Across Two Laptops (LAN)
```mermaid
flowchart TB
    subgraph LAN["College Lab LAN (192.168.x.x)"]
        subgraph LP1["Laptop 1: Central Server"]
            FLASK["Flask + SocketIO (0.0.0.0:5000)"]
            MONGO["MongoDB (127.0.0.1:27017)"]
            TESS["Tesseract OCR Binary"]
            FLASK --- MONGO
            FLASK --- TESS
        end

        subgraph LP2["Laptop 2: Student Workstation"]
            AGENT["Windows Agent Tray App (PyInstaller)"]
            CHROME["Chrome Browser + MV3 Extension"]
            CHROME <-->|"127.0.0.1"| AGENT
        end

        AGENT -->|"POST/GET http://Laptop1-IP:5000/api/agent/*"| FLASK
    end
```
During local development and academic demonstration, Laptop 1 binds the Flask-SocketIO server to `0.0.0.0:5000` alongside a local MongoDB instance and the Tesseract OCR binary. Laptop 2 runs the packaged Windows agent and Chrome extension, connecting over the LAN to Laptop 1's IP address on port 5000. Both machines remain isolated on the trusted lab subnet without requiring external cloud exposure.

---

### 3.3 Activity Data Flow
```mermaid
flowchart LR
    OS["Foreground Window & Process"] --> COL["Collector (10s)"]
    EXT["Chrome Extension"] -->|"POST /browser-event"| BR["127.0.0.1 Bridge"]
    BR --> COL
    COL --> Q["Offline Queue"]
    Q -->|"POST /api/agent/activity"| API["Server Agent API"]
    API --> VAL["Schema Validation"]
    VAL --> STORE[("MongoDB: activity")]
    VAL --> RULES["Rule Engine"]
    RULES --> AI["AI Classifier & IsolationForest"]
    AI --> RISK["Risk Scoring (0-100)"]
```
Every 10 seconds, the collector combines the active process name, trimmed window title, and sanitized browser domain/URL into a minimized sample. Samples enter the offline queue and are transmitted in batches to `POST /api/agent/activity`, where the server validates the payload and stores it in MongoDB. Validated samples then pass through the rule engine, AI models, and risk-scoring pipeline.

---

### 3.4 Suspicious-Incident Processing
```mermaid
flowchart TD
    ACT["Validated Activity Sample"] --> RULE{"Matches Restricted Rule?"}
    RULE -->|"Yes"| DUR{"Continuous >= 2 Minutes?"}
    RULE -->|"No"| AI_CHECK["Run AI Classifier & IsolationForest"]
    AI_CHECK --> ANOM{"High Risk / Anomaly?"}
    ANOM -->|"No"| DONE["Log Activity Only"]
    ANOM -->|"Yes"| DEDUP
    DUR -->|"No (Under 2 min)"| ACC["Update Continuous Timer"]
    DUR -->|"Yes (>= 2 min)"| DEDUP{"Active Incident or Cooldown?"}
    DEDUP -->|"Yes"| SUPPRESS["Attach Sample to Existing Incident"]
    DEDUP -->|"No"| CREATE["Create New Incident + Trigger Faculty Lookup & Alert"]
```
Restricted activity is evaluated against deterministic rules first, requiring **at least two minutes of continuous restricted activity** before escalating so brief accidental clicks do not flood alerts. Non-rule samples are scored by the AI classifier and IsolationForest anomaly detector. Before creating a new incident, the server checks deduplication and cooldown windows to group repeated occurrences and avoid duplicate notifications.

---

### 3.5 Device Command Lifecycle
```mermaid
flowchart LR
    ADMIN["Authorized User"] -->|"Select Command"| RBAC{"Backend RBAC Check"}
    RBAC -->|"Denied"| ERR["403 Forbidden + Audit"]
    RBAC -->|"Allowed"| AUDIT["Write audit_logs & commands (pending)"]
    AUDIT --> POLL["Agent Polls GET /api/agent/commands (5s)"]
    POLL --> EXEC["Execute Once per command_id"]
    EXEC --> RES["POST /api/agent/commands/{id}/result"]
    RES --> UPDATE["Mark done/failed + Emit SocketIO Update"]
```
When an admin or faculty member issues one of the six allowed device commands, the backend validates their role and writes both a pending command record and an immutable audit log entry. The agent polls `GET /api/agent/commands` every 5 seconds, executes each `command_id` at most once, and reports `"done"` or `"failed"` back to the server. The server updates the command state idempotently and notifies the live dashboard.

---

### 3.6 Timetable-Based Faculty Identification
```mermaid
flowchart TD
    INC["New Incident (Lab ID + UTC Timestamp)"] --> EXC{"Approved Exception Exists?"}
    EXC -->|"Yes"| EXC_FAC["Use Exception Faculty"]
    EXC -->|"No"| TT{"Approved Timetable Slot Match?"}
    TT -->|"Yes"| FAC["Assign Scheduled Faculty"]
    TT -->|"No"| LAB_ADMIN{"Lab Has Assigned Lab Administrator?"}
    LAB_ADMIN -->|"Yes"| LADM["Assign Lab Administrator"]
    LAB_ADMIN -->|"No"| UNASSIGNED["Mark Incident: Unassigned"]
    EXC_FAC --> NOTIFY["Send Email & Log to email_logs"]
    FAC --> NOTIFY
    LADM --> NOTIFY
```
When an incident is created, the server converts the timestamp to the lab's local schedule and checks only **approved** timetable exceptions and regular timetable slots. If a scheduled faculty member is found, they are assigned and notified via SMTP; otherwise, the system falls back to the lab's designated Lab Administrator. If neither is configured, the incident is explicitly marked `unassigned` for Super Admin / College Admin review.

---

## 4. Planned MongoDB Collections

Detailed document schemas, types, indexes, and retention policies are defined in [docs/DATABASE_SCHEMA.md](DATABASE_SCHEMA.md). Collections:

| Collection | One-Line Purpose |
| :--- | :--- |
| `users` | Stores admin, faculty, and lab administrator accounts with Argon2id password hashes and roles. |
| `devices` | Stores registered lab computers, lab bindings, status, and hashed device API keys. |
| `labs` | Stores physical computer lab metadata, locations, and assigned lab administrators. |
| `activity` | Stores validated, minimized activity samples submitted by lab agents. |
| `incidents` | Stores detected policy/AI incidents, risk scores, cooldown metadata, and assigned responders. |
| `commands` | Stores queued, delivered, and completed device control commands per workstation. |
| `faculty` | Stores faculty profiles, department mappings, and notification email addresses. |
| `timetables` | Stores OCR-extracted and human-approved lab class schedule documents. |
| `timetable_entries` | Stores individual weekly schedule slots linked to an approved `timetables` record. |
| `timetable_exceptions` | Stores approved schedule overrides, substitutions, and holiday cancellations. |
| `email_logs` | Stores outbound SMTP notification attempts, recipients, and delivery status. |
| `audit_logs` | Stores immutable security and administrative action records (logins, commands, approvals). |
| `training_samples` | Stores labeled activity text samples used to train and evaluate the AI classifier. |
| `settings` | Stores global platform settings such as polling intervals, cooldowns, and consent notice text. |
| `login_attempts` | Stores recent login attempt records for brute-force protection and lockout tracking. |

---

## 5. Roles and Draft Permission Matrix

Roles:
- **Super Admin:** Full system configuration, user/role management, audit log access, and all lab operations.
- **College Admin:** Campus-wide lab, device, timetable, and incident oversight across departments.
- **Faculty:** Views incidents and activity for assigned labs/classes and issues classroom-level interventions.
- **Lab Administrator:** Manages lab hardware, device registration, and responds to fallback incidents in assigned labs.

### Command Permission Matrix
*(Finalized in Phase 3; see [docs/PERMISSIONS.md](PERMISSIONS.md) for the complete RBAC matrix covering all 15 permissions.)*

| Command | Super Admin | College Admin | Faculty | Lab Administrator |
| :--- | :---: | :---: | :---: | :---: |
| `warn` | Yes | Yes | Yes (assigned lab) | Yes (assigned lab) |
| `kill_process` | Yes | Yes | Yes (assigned lab) | Yes (assigned lab) |
| `lock` | Yes | Yes | Yes (during own slot) | Yes (assigned lab) |
| `unlock` | Yes | Yes | Yes (during own slot) | Yes (assigned lab) |
| `block_domain` | Yes | Yes | No | Yes (assigned lab) |
| `unblock_domain` | Yes | Yes | No | Yes (assigned lab) |

### Authentication & Web Security Architecture
- **Web UI Session Auth vs. Agent API Keys:** The browser dashboard uses server-side Flask sessions (`HttpOnly`, `SameSite=Lax`, `Secure` in production, 30-minute idle timeout) protected by Flask-WTF CSRF tokens and Argon2id password hashing. Agents use stateless `X-Device-Id` + `X-Api-Key` headers (DPAPI-protected on Windows, hashed on the server) because agents are non-browser clients that do not hold cookies or CSRF tokens.
- **Brute-Force & Injection Defense:** `POST /login` enforces a 10/minute IP rate limit, 5-failure 15-minute account lockout, constant-time dummy Argon2id checks for unknown emails, and strict string-only input validation to block NoSQL operator injection (`{"$ne": ...}`).
- **Audit Trail:** All logins, failures, lockouts, logouts, password changes, user updates, and 403 permission denials are recorded in `audit_logs`.

---

## 6. Technology Stack and Cost Breakdown

| Component | Technology | Cost Tier |
| :--- | :--- | :--- |
| Web Backend & Real-Time | Python 3.11+, Flask, Flask-SocketIO, Flask-WTF, Flask-Limiter | Free (Open Source) |
| Database | MongoDB Community Server (local) or MongoDB Atlas M0 | Free (Optional paid Atlas tiers) |
| Security | `argon2-cffi`, Windows DPAPI (`pywin32`), `pip-audit` | Free (Open Source / OS-native) |
| AI / ML | `scikit-learn` (TF-IDF, Logistic Regression, IsolationForest), `joblib` | Free (Open Source) |
| OCR & PDF | `pytesseract`, Tesseract OCR binary, `PyMuPDF`, `Pillow`, `rapidfuzz` | Free (Open Source) |
| Reports & UI | `reportlab`, Bootstrap 5, Chart.js | Free (Open Source) |
| Windows Agent & Extension | `psutil`, `pystray`, `requests`, `pyinstaller`, Chrome MV3 | Free (Open Source) |
| Email Notifications | Standard SMTP (local/college relay or Gmail App Password) | Free (Optional paid SMTP relay) |

---

## 7. Local Execution vs. Cloud Execution

| Aspect | Local Execution (LAN Testing) | Cloud Execution (Hosted Server) |
| :--- | :--- | :--- |
| **Network Exposure** | Server runs on `0.0.0.0:5000` inside private college LAN; no public internet exposure. | Server exposed on public HTTPS domain; requires TLS certificates and firewall rules. |
| **Transport Security** | HTTP acceptable only on isolated lab/test LAN; HTTPS recommended for production LAN. | **HTTPS mandatory** (`SESSION_COOKIE_SECURE=true`, HSTS, reverse proxy like Nginx/Caddy). |
| **Database Security** | Local MongoDB bound to `127.0.0.1` with auth enabled. | Managed MongoDB Atlas with IP allowlisting, TLS, and strong credentials. |
| **Agent Connectivity** | Agents reach server via LAN IP (`http://192.168.x.x:5000`). | Agents reach server via public `https://` URL; still outbound-only from lab PCs. |
| **Rate Limiting & Brute Force** | Lower external attack surface, but internal LAN rate limiting still required. | Strict rate limiting (`Flask-Limiter`) and strong secret rotation mandatory. |

---

## 8. Deployment Notes

1. **Flask-SocketIO Production Worker:** The built-in Flask development server is not suitable for production WebSockets. Production deployments must use an async-capable worker (such as `eventlet`, `gevent`, or `gunicorn` with an async worker class) behind a WebSocket-capable reverse proxy.
2. **Tesseract OCR Binary:** `pytesseract` is only a Python wrapper. The native **Tesseract OCR** OS binary (`tesseract.exe` on Windows, `tesseract-ocr` on Linux) must be installed separately and available on `PATH`.
3. **Outbound SMTP Restrictions:** Some free cloud hosting tiers block outbound TCP ports `25`, `465`, or `587` by default to prevent spam. Verify host SMTP egress policies or use an allowed HTTPS email API/relay in cloud deployments.
