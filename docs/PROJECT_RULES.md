# Project Rules and Governance — Smart Campus Shield AI

This document defines the mandatory ethical, security, engineering, and operational rules for **Smart Campus Shield AI**. Every contributor and every implementation phase must comply with these rules before writing or accepting code.

---

## 1. Mission and Scope

1.1 **Authorized College-Owned Hardware Only:** Smart Campus Shield AI is built exclusively for college-owned, institutionally managed Windows lab computers. It must never be deployed on personal, student-owned, or unauthorized devices.

1.2 **Written Institutional Authorization:** Deployment in any computer lab requires prior written authorization from the college administration / Head of Department, stored alongside lab records.

1.3 **Visible Consent Notice:** Every monitored workstation must display a clear, persistent, human-readable consent notice (via the system tray application and login/session banner) informing users that lab activity is monitored for academic integrity, cybersecurity, and lab management.

1.4 **Transparent Monitoring:** The agent runs as a visible user-space system tray application with an accessible status window showing connection state, monitored lab name, and the institutional notice.

---

## 2. Mandatory Prohibitions

The following capabilities are **strictly prohibited** in all phases of this project:

2.1 **No Hidden or Stealth Monitoring:** Do not hide the tray icon, disguise process names, or suppress the consent notice.

2.2 **No Keylogging:** Never capture keystrokes, keyboard hooks, or raw input buffers.

2.3 **No Screenshots or Screen Recording:** Never capture screen pixels, desktop frames, or webcam/microphone streams.

2.4 **No Clipboard Collection:** Never read or transmit OS clipboard contents.

2.5 **No Password or Credential Harvesting:** Never collect, log, or inspect user passwords, browser-saved credentials, cookies, or session tokens.

2.6 **No Private-Message Collection:** Never scrape, parse, or store personal emails, chat messages, or social media direct messages.

2.7 **No Arbitrary Shell Execution:** The server must never send arbitrary shell, PowerShell, or command-line payloads to an agent. Only the six explicitly defined device commands are permitted.

2.8 **No Unrestricted Remote Access:** Do not implement VNC, RDP tunneling, reverse shells, or unrestricted remote file-system browsing.

2.9 **No Stealth Persistence:** Do not use rootkits, hidden scheduled tasks, or undocumented registry hooks to resist authorized local administrator removal. Standard, documented lab startup configuration only.

2.10 **No Unnecessary Personal-Data Collection:** Collect only the minimal technical telemetry listed in Section 3.

---

## 3. Data Minimization

The Windows agent and Chrome extension may collect **only** the following fields:

1. **Device ID** (`X-Device-Id` / registered lab asset identifier)
2. **Hostname** (Windows machine name)
3. **IP Address** (local LAN IPv4 address)
4. **Windows Username** (active OS session account name)
5. **Process Name** (executable name of the foreground application, e.g., `chrome.exe`, `code.exe`)
6. **Trimmed Window Title** (active window title truncated to a safe maximum length, stripped of sensitive query parameters)
7. **Usage Duration** (`interval_seconds` spent on the sample)
8. **Browser Domain** (hostname extracted from active tab, e.g., `github.com`)
9. **URL with Query String Removed** (scheme + host + path only; `?query` and `#fragment` stripped before leaving the device)

No additional telemetry fields may be added without updating this rulebook and the frozen API contract.

---

## 4. Engineering Rules

4.1 **Validate All Input:** Every HTTP endpoint, form, file upload, OCR output, and configuration file must validate types, required fields, lengths, and allowed values on the server.

4.2 **Handle Exceptions Explicitly:** Never use bare `except:` or silently swallow errors. Catch specific exceptions, log structured context (without secrets), and return clean error responses.

4.3 **Secrets Only via Environment Variables:** Never hardcode secret keys, database URIs, SMTP passwords, or API keys in source files. Use `.env` locally (ignored by Git) and `.env.example` for documentation.

4.4 **Hash Passwords and API Keys:** User passwords must be hashed using `argon2-cffi` (Argon2id). Device API keys must be stored hashed on the server and protected via Windows DPAPI on the agent.

4.5 **Enforce Permissions in the Backend:** Role-based access control (RBAC) must be enforced on every server route and SocketIO event, never solely by hiding UI buttons.

4.6 **Never Display Fabricated Statistics:** Dashboards, charts, and reports must reflect real database records or clearly labeled empty states—never hardcoded dummy numbers presented as live data.

4.7 **Never Present Fake or Placeholder Code as Working:** Stubs or deferred functions must raise `NotImplementedError` or be clearly marked as unimplemented; never fake a passing result.

4.8 **Preserve Previously Working Features:** Changes in later phases must not break earlier phases. Existing unit and integration tests must continue to pass.

4.9 **Comments Explain WHY:** Write clear, concise docstrings for modules/functions and inline comments that explain *why* a non-obvious decision or constraint exists, not *what* obvious syntax does.

4.10 **Minimal Dependencies:** Only use the approved libraries listed in `server/requirements.txt` and `agent/requirements.txt`. Any new dependency requires justification and owner approval.

4.11 **No Duplicate Files:** Do not create backup copies (`_v2`, `_old`, `_copy`) or duplicate modules. Refactor in place.

4.12 **Update `PROGRESS.md` Every Phase:** Every completed or implemented phase must update `docs/PROGRESS.md` with status, working modules, test results, and change log entries.

---

## 5. Definition of Done

A phase is considered **Done** only when all three conditions are met:

1. **Implementation:** All code, configuration, and documentation specified for the phase are implemented cleanly without violating Section 2 or Section 4.
2. **Automated Tests:** Relevant unit and integration tests exist and pass locally (`pytest`).
3. **User-Reported Verification Evidence:** The project developer/owner has run the verification steps and confirmed the expected behavior works in their environment.

Until verification evidence is confirmed, a phase must be marked `"Implemented, awaiting verification"` in `docs/PROGRESS.md`.

---

## 6. Honest Limitations

This project must document and communicate its technical boundaries honestly during academic reviews:

6.1 **HTTPS Content Is Opaque to IP Monitoring:** Network/IP-level observation cannot inspect encrypted HTTPS payloads, page bodies, or search queries inside TLS traffic.

6.2 **Exact URLs Only via the Authorized Extension:** Without the Chrome Manifest V3 extension running and paired with the local bridge, the agent only sees the browser process name and window title, not the exact domain or URL path.

6.3 **Soft Lock Is Not Windows Security:** The agent's full-screen soft-lock overlay is a classroom-management deterrent, not an OS-level lock screen. It does not replace Windows `Win+L` or Active Directory Group Policy.

6.4 **Local Administrators Can Disable the Agent:** Anyone with local Windows Administrator privileges can stop the agent process, remove the extension, or uninstall the software.

6.5 **Extension Blocking Does Not Cover All Applications or Browsers:** Domain blocking via the Chrome extension applies only to that browser; other browsers, desktop apps, or raw IP connections are not blocked by the extension alone.

6.6 **OCR Requires Human Verification:** Timetable extraction using Tesseract OCR and PyMuPDF is subject to layout/font errors. Extracted schedules must be reviewed and explicitly approved by an admin before being used for faculty identification.

6.7 **AI Classification Is Imperfect:** TF-IDF + Logistic Regression and IsolationForest models are probabilistic aids, not ground truth. Model performance must be evaluated with real precision, recall, F1, and confusion-matrix metrics, and flagged incidents remain subject to human review.

---

## 7. Coding Conventions

7.1 **Style:** Follow PEP 8 (4-space indentation, `snake_case` for functions/variables/modules, `PascalCase` for classes, `UPPER_SNAKE_CASE` for constants).

7.2 **Blueprint & Service Separation (Server):**
- `app/routes/` handles HTTP/SocketIO request parsing, auth decorators, and response formatting only.
- `app/services/` contains business logic.
- `app/models/` contains database access helpers and schema validation.
- `app/security/` handles hashing, RBAC, rate limiting, and API key verification.
- `app/ai/` handles feature extraction, training, and inference.

7.3 **Type Hints:** Use Python 3.11+ type annotations on function signatures and service interfaces where they improve clarity.

7.4 **Commit Message Format:** Use `Phase <N>: <concise summary>` (e.g., `Phase 1: project foundation and documentation`).

7.5 **Branch Naming:** Use `main` for verified releases and `phase-<N>-<short-slug>` (e.g., `phase-2-db-models`) for active development if branching.

---

## 8. Change Control

8.1 **Frozen API Contract:** `docs/API_CONTRACT.md` (Contract v2) is frozen. Neither the Server (Laptop 1) nor the Agent (Laptop 2) may alter endpoint paths, required headers, payload schemas, or command semantics unilaterally.

8.2 **Documentation Change Log:** Any approved update to `PROJECT_RULES.md`, `ARCHITECTURE.md`, or `API_CONTRACT.md` must be recorded in the Change Log table in `docs/PROGRESS.md` with date, phase, summary, and author.

---

## 9. Demo Data Policy

9.1 **CLI-Only Seeding:** Demo data may only be seeded or cleared via `flask seed-demo`, `flask clear-demo`, and `flask demo-status` (see `docs/DEMO_DATA.md`). Web routes and automatic startup seeding are prohibited.

9.2 **Production & DB Guardrails:** Demo commands must refuse to execute in `production` or against databases not ending in `_dev`, `_demo`, or `_test` without explicit `--i-understand-this-is-not-production` confirmation.

9.3 **No Hardcoded Secrets & Ephemeral Output:** Passwords and API keys are generated at runtime via `secrets` (or `--password-prompt`), written once to git-ignored `server/demo_credentials.txt`, and never committed.

9.4 **Strict Isolation & Honest UI Labeling:** Every demo record carries `is_demo: true` and `demo_batch_id`. `clear-demo` deletes only `is_demo: true` records. Whenever demo records exist, the UI displays a persistent `DEMO DATA PRESENT` banner, table rows show a `DEMO` badge, and reports/exports include a `Contains demo data` notice.
