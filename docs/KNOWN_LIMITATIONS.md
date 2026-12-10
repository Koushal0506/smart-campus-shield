# Known Limitations — Smart Campus Shield AI

1. **HTTPS Payload Opacity:** The agent does not intercept or decrypt TLS traffic; it observes only foreground process names, trimmed window titles, and sanitized tab URLs/domains from the authorized Chrome extension.
2. **Chrome-Only Extension Scope:** `declarativeNetRequest` domain blocking and exact URL reporting work only in Google Chrome (or Chromium browsers where `agent/extension/` is loaded). Other browsers, desktop apps, and raw IP connections are not blocked by the extension.
3. **Incognito Mode:** Extensions do not run in Chrome Incognito windows unless explicitly permitted by Chrome Enterprise Policy (`Allow in Incognito`).
4. **Soft-Lock vs. OS Security:** The full-screen `tkinter` soft-lock overlay is a classroom deterrent only; it does not block `Ctrl+Alt+Del` or replace Windows `Win+L` / Active Directory Group Policy.
5. **Local Administrator Privileges:** A user with local Windows Administrator rights can terminate the agent, remove the `SCS Agent` Task Scheduler task, or disable unpacked extensions.
6. **Timetable OCR Accuracy:** Tesseract OCR + `rapidfuzz` matching can misread complex table layouts; all OCR extractions save strictly as **Draft** and require manual admin approval.
7. **ML Generalization:** The bundled `classification_seed.csv` (315 seed + 2 admin rows in the latest report) is small and template-derived; low-confidence predictions (`< 0.65`) are routed to `needs_review` rather than auto-escalated.
8. **Unsigned Windows Executable:** Without a commercial Authenticode certificate, `SmartCampusShieldAgent.exe` triggers Windows SmartScreen *"Unknown publisher"* prompts.
9. **Local SMTP Configuration:** Live email delivery requires valid `SMTP_*` credentials in `server/.env`; otherwise notifications are logged as `skipped:smtp_not_configured`.
