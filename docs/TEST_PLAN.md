# End-to-End Test Plan — Smart Campus Shield AI (Phase 24)

**Environment:** Single Windows 11 laptop (`127.0.0.1:5000` Flask server, `127.0.0.1` local browser bridge, MongoDB Atlas test database, Python 3.12.10).

---

## 1. Test Scope

| Area | Coverage | Automated Suite |
| :--- | :--- | :--- |
| **15-Step Full Workflow** | Admin login → device registration → agent heartbeat → online dashboard → activity → 2-min incident → faculty assignment → email log → acknowledge → `warn`/`lock`/`unlock` → resolve → CSV/PDF report | `server/tests/test_phase24_e2e_boundaries.py`, `test_reports_security_e2e.py` |
| **Two-Minute Rule** | 119s (0 incidents), 120s (1 incident), 150s (1 incident), gaps >30s, 10-min cooldown, whitelists, practical-session rules | `server/tests/test_detection_ai.py`, `test_phase24_e2e_boundaries.py` |
| **Timetable & OCR** | Manual CRUD, overlap prevention, Tesseract/PyMuPDF OCR, review/draft-only approval, substitution, cancellation, holiday, missing timetable & lab_admin fallback | `server/tests/test_timetables.py`, `test_ocr.py`, `test_incidents.py` |
| **Email Notifications** | Mocked SMTP success, failure + exponential retry, `smtp_not_configured`, duplicate prevention, hourly rate limit | `server/tests/test_email_notifications.py` |
| **Windows Agent & Bridge** | DPAPI config, `scrypt` emergency unlock + cooldown, SQLite offline queue recovery, duplicate command protection, protected-process denylist, lock expiry, `127.0.0.1` bridge auth & DNR rules, watchdog | `agent/tests/test_phase16..22*.py` |
| **Security Controls** | RBAC 403 per role, CSRF rejection, rate-limit 429, invalid API key 401, NoSQL injection rejection, upload extension/MIME/magic-byte checks, bridge `Host`/`Origin` defense, unauthorized command rejection | `server/tests/test_auth_rbac.py`, `test_agent_api.py`, `test_ocr.py`, `test_commands_faculty.py`, `agent/tests/test_phase20_bridge_extension.py` |
| **Multi-Device Simulation** | 3 independent simulated devices in parallel/sequence against the server | `server/tests/test_phase24_e2e_boundaries.py` |
| **Dependencies & JS Syntax** | `pip-audit` on server & agent requirements; JS syntax verification | CLI (`pip-audit`, `node --check` if available) |
