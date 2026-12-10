# Security Review — Smart Campus Shield AI (Server / Part 1)

**Review Date:** 2026-12-10  
**Scope:** Phases 1–15 (Flask central server, MongoDB layer, authentication/RBAC, Agent API v2, detection/AI, timetable/OCR, incidents, email notifications, commands, reports, retention, and dependencies).

---

## 1. Security Checks Conducted

### 1.1 Dependency Vulnerability Scan (`pip-audit`)
- **`pip-audit -r server/requirements.txt`**: **No known vulnerabilities found** across all pinned server dependencies.
- **`pip-audit --local`** (inspecting the local `.venv`): **Found 12 known vulnerabilities in 1 package (`pip 25.0.1`)**, with fix versions `25.3`–`26.2.0` (`PYSEC-2026-1795`, `PYSEC-2026-1796`, `PYSEC-2026-196`, `PYSEC-2026-2875`, `PYSEC-2026-2876`, `PYSEC-2026-3721`). No application runtime dependencies in `server/requirements.txt` had advisories.

### 1.2 Repository Secret Scan (`git grep`)
- Scanned tracked repository files for MongoDB connection strings, API keys, and tokens (`mongodb+srv://`, `sk-...`, `AIza...`).
- **Result:** Only a documentation placeholder in `docs/DATABASE_SCHEMA.md` was matched; no real credentials, API keys, or `.env` files are tracked in Git.

### 1.3 Manual & Automated Control Review
- Verified security headers, cookie flags, CSRF exemption scope, rate limiting, NoSQL injection defenses, upload validation, password/API-key hashing, CSV formula neutralization, audit logging, and data retention.

---

## 2. Findings & Fixes Implemented

| Area | Finding / Risk | Fix Implemented |
| :--- | :--- | :--- |
| **HTTP Security Headers** | Missing baseline browser defense headers on web and API responses. | Added `@app.after_request` in `server/app/__init__.py` setting `Content-Security-Policy` (`default-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Strict-Transport-Security` (when `SESSION_COOKIE_SECURE` is enabled in non-debug/non-testing mode). |
| **CSV Formula Injection** | Exported CSV cells starting with `=`, `+`, `-`, `@`, tab, or carriage return can execute formulas in Excel/LibreOffice. | Implemented `sanitize_csv_cell()` in `server/app/services/report_service.py` to prefix dangerous leading characters with `'` and stream large CSV responses. |
| **Password & API Key Storage** | Plaintext or weak hashing exposes credentials if the database is compromised. | User passwords use `argon2-cffi` (Argon2id) with server-side complexity policy; Agent API keys use `secrets.token_urlsafe(32+)` stored as HMAC-SHA256 hashes and verified in constant time (`hmac.compare_digest`). |
| **Authentication & Session Fixation** | Brute-force login, user enumeration, open redirects, and session fixation. | Generic `"Invalid email or password"` with dummy hash timing equalization, 5-attempt / 15-minute lockout, Flask-Limiter on `/login`, `session.clear()` regeneration on login, 30-minute idle timeout, `HttpOnly` / `SameSite=Lax` / configurable `Secure` cookies, and same-site `next` validation. |
| **RBAC & Data Scoping** | Horizontal or vertical privilege escalation in UI/APIs. | Server-side `@permission_required` / `@roles_required` decorators, scoped queries for `faculty` and `lab_admin` in incidents, devices, commands, and reports, and audit logging on denials and administrative actions. |
| **NoSQL Injection & Input Validation** | Dict/list JSON payloads (`{"$ne": ...}`) passed into MongoDB queries. | `server/app/security/validators.py` enforces strict string types, length limits, email/domain/process validation, and explicit rejection of dict/list values where strings are expected. |
| **Upload Security (Timetable OCR)** | Spoofed extensions, oversized files, path traversal, or public exposure. | Validates extensions, MIME types, and file magic bytes; enforces ~10 MB limit and PDF page limits; stores randomized filenames in `server/uploads/` outside `static/`; rate-limits uploads. |
| **CORS & Production Debug** | Permissive CORS or debug mode in production leaks internals. | CORS is disabled by default; `ProductionConfig` refuses to start with a missing/weak `SECRET_KEY` and disables `DEBUG`. |
| **Data Retention & Upload Cleanup** | Unbounded growth of activity logs and orphaned upload files. | MongoDB TTL index on `activity.timestamp` (configurable 7–365 days), long-term `audit_logs` retention, and `cleanup_orphaned_uploads()` in `server/app/services/retention_service.py` + `flask cleanup-retention` CLI (preserving referenced timetable/OCR audit files). |

---

## 3. Remaining Risks & Operational Mitigations

1. **Local `.venv` `pip 25.0.1` Advisories (Low/Local Tooling):** Upgrade `pip` inside the virtual environment (`python -m pip install --upgrade pip`) before packaging or running untrusted wheels.
2. **External OS Dependencies / SMTP Configuration:** Gmail SMTP credentials are not configured in the current development environment; live email delivery degrades gracefully (`smtp_not_configured`) until configured. OCR relies on the OS-level `tesseract` binary (`C:\Program Files\Tesseract-OCR\tesseract.exe`).
3. **Agent / Endpoint Trust Boundary (Part 2 Scope):** Once the Windows agent is built (Phases 16–22), a user with local Windows Administrator privileges on a lab PC could still stop or tamper with the agent process; server-side `tamper_suspected` flags and heartbeat staleness alerts mitigate but cannot prevent physical/local-admin bypass.
4. **HTTPS / Reverse Proxy in Production:** `Strict-Transport-Security` and `SESSION_COOKIE_SECURE=True` require terminating TLS at a reverse proxy (e.g., Nginx/Caddy/cloud load balancer) in production deployments; local LAN HTTP testing keeps `SESSION_COOKIE_SECURE=False`.
5. **Cloud Hosting SMTP & SocketIO Workers:** Free cloud tiers may block outbound SMTP ports (587/465) and require an async worker (e.g., `eventlet`/`gevent`) for production Flask-SocketIO deployments.
