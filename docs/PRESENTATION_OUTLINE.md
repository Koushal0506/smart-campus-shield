# College Presentation Outline (18 Slides) — Smart Campus Shield AI

1. **Title Slide** — *Smart Campus Shield AI: Privacy-Preserving Lab Cybersecurity & Device Management Platform* (Speaker: Project overview, BTech final-year project).
2. **Problem Statement** — Unmonitored college lab PCs face gaming, unauthorized proxies/VPNs, and distracting web use during practicals without timely faculty visibility.
3. **Limitations of Existing Solutions** — Heavy enterprise spyware captures screenshots/keystrokes (violating student privacy); static firewall rules lack timetable-aware faculty attribution.
4. **Objectives** — Build a transparent, consent-first monitoring and classroom-management platform with server-side AI/rule detection and zero stealth surveillance.
5. **Proposed Solution** — Two-component architecture (Central Flask+MongoDB Server + User-Session Windows Agent & Chrome MV3 Extension) integrated via frozen API Contract v2.
6. **System Architecture** — Agent-initiated outbound HTTP/S only; `127.0.0.1`-only browser bridge; server-side intelligence.
7. **Technology Stack** — Python 3.12, Flask, MongoDB Atlas, SocketIO, Bootstrap 5, Chart.js, scikit-learn, Tesseract/PyMuPDF, `pywin32`, `psutil`, `pystray`, Chrome MV3, PyInstaller.
8. **Privacy-by-Design & Consent** — Explicit first-run consent notice, visible tray icon, 9-field whitelist, query/fragment stripping, idle/lock pause, automated forbidden-API source scan.
9. **Security Engineering** — Argon2id passwords, HMAC-SHA256 API keys, Windows DPAPI (`CryptProtectData`), `scrypt` emergency unlock, RBAC, CSRF, NoSQL injection defense, CSP headers.
10. **Two-Minute Rule & Risk Scoring** — Consecutive 120s restricted-activity streak (`<=30s` gap tolerance, 10-min cooldown), transparent 0–100 risk formula, rules always run before AI.
11. **AI Classification & Anomaly Detection** — TF-IDF + LogisticRegression (`v20261210_193824`: 317 curated samples, 64 held-out, `1.0000` on seed; honest note on small template dataset & `0.65` confidence gate) + IsolationForest.
12. **Timetable Management & OCR** — Manual grid + overlap checks + Tesseract/PyMuPDF OCR with `rapidfuzz` confidence flags (`High`/`Medium`/`Low`), saved strictly as Draft until admin approval.
13. **Incident Lifecycle & Faculty Identification** — Automatic `timetable -> lab_admin -> unassigned` attribution with exception priority (`Holiday > Cancellation > Substitution`), SocketIO alerts, and SMTP email logging.
14. **Whitelisted 6-Command Device Control** — `warn`, `kill_process` (protected-process denylist), `lock` (soft-lock + scrypt Emergency Unlock), `unlock`, `block_domain`, `unblock_domain`; zero arbitrary shell execution.
15. **Testing & Verification Results** — Agent suite: **27/27 passed**; Server suite: **78/80 passed** initially, 2 test-script defects fixed and re-verified (**3/3 passed**); Contract v2 self-test: **6/6 passed**; `pip-audit`: **0 vulnerabilities**; JS syntax: **5/5 OK**.
16. **Live Demo Walkthrough** — Highlighting single-laptop integration (Server + Agent + Chrome MV3 + Reports).
17. **Honest Limitations** — HTTPS opacity, Chrome-only extension blocking, soft-lock vs. OS security, local admin privileges, unsigned `.exe` SmartScreen warning, small ML seed.
18. **Future Scope & Conclusion** — Authenticode signing, Edge/Firefox support, institutional SSO, SIEM integration, richer labeled ML datasets.
