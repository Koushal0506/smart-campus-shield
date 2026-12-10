# Viva Preparation: 42 Questions & Grounded Answers — Smart Campus Shield AI

### Flask & Architecture
1. **Why did you choose a monorepo with two independent components?** Server (`server/`) and Agent (`agent/`) evolve independently and integrate solely via frozen `docs/API_CONTRACT.md` (v2).
2. **Why does the agent initiate all communication?** So the server never needs inbound firewall holes into lab workstations; works cleanly on NAT/LAN/single laptop.
3. **How is the Flask app structured?** Application factory `create_app()` in `server/app/__init__.py` with Blueprints (`routes/`), business logic (`services/`), data access (`models/`), security (`security/`), and ML (`ai/`).
4. **Why session cookies for Web UI and API keys for agents?** Browsers support `HttpOnly`/`SameSite=Lax` sessions + CSRF, while headless agents authenticate statelessly via `X-Device-Id` + `X-Api-Key`.

### MongoDB & Data Safety
5. **Why MongoDB?** Flexible document storage for heterogeneous activity samples, nested risk factors, and variable timetable/OCR payloads.
6. **What indexes are created by `flask ensure-indexes`?** Unique `users.email`, unique `devices.device_id`, compound `(device_id, timestamp)`, `(lab_code, timestamp)`, `(domain, timestamp)`, and TTL on `activity.timestamp`.
7. **How does the `activity` TTL index work?** Configured via `ACTIVITY_RETENTION_DAYS` (7–365 days, default 30); MongoDB automatically purges expired samples.
8. **How is activity ingestion made idempotent?** Each sample computes an `idempotency_key` (`device_id + timestamp + app_name`) with `ordered=False` bulk inserts so offline-queue replays never duplicate rows.

### Security & Cryptography
9. **How are user passwords hashed?** `argon2-cffi` (Argon2id, memory-hard) with a 12+ char complexity policy and timing-equalized dummy hash on unknown emails.
10. **How are device API keys stored and verified?** Generated via `secrets.token_urlsafe(32+)`, shown once, stored as HMAC-SHA256/SHA-256 hashes, and compared with `hmac.compare_digest`.
11. **How does Windows DPAPI protect agent secrets?** `win32crypt.CryptProtectData(..., flags=0)` encrypts `config.dpapi` and SQLite `queue.db` payloads bound to the logged-in Windows user profile.
12. **How is the emergency unlock password protected?** `hashlib.scrypt` (`N=16384`, `r=8`, `p=1`, 16-byte random salt) verified in constant time with a 5-attempt / 60s cooldown.
13. **How do you prevent NoSQL injection?** `server/app/security/validators.py` enforces strict string types and rejects `dict`/`list` payloads (`{"$ne": ...}`) before any MongoDB query.
14. **How is CSRF handled?** `Flask-WTF` `CSRFProtect` protects all web forms/AJAX; `/api/agent/*` is explicitly exempted because it uses API key headers, not cookies.
15. **How is RBAC enforced?** Server-side `@permission_required` / `@roles_required` decorators plus query scoping for `faculty` and `lab_admin` in services.
16. **How do you prevent CSV formula injection?** `sanitize_csv_cell()` in `report_service.py` prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'`.
17. **What HTTP security headers are applied?** `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`, and `HSTS` in secure production mode.
18. **How are timetable uploads secured?** Extension allow-list, MIME + file magic-byte validation, 10 MB size cap, PDF page limit, randomized filenames stored outside `static/`.

### Detection & AI
19. **Why do rules always run before AI?** Deterministic policy rules (`restricted_domains`/`restricted_apps` + lab whitelists) are explainable and zero-ambiguity; AI handles only unclassified samples.
20. **Explain the two-minute continuous activity rule.** `device_streaks` accumulates `interval_seconds` per `(device_id, category)` while consecutive restricted gaps are `<= 30s`. At `>= 120s`, exactly one incident is created, followed by a 10-min cooldown.
21. **What happens for 119s vs 120s?** 119s creates 0 incidents; 120s creates 1 incident (verified in `test_phase24_e2e_boundaries.py`).
22. **How does the risk score (0–100) work?** Transparent weighted sum of category severity, duration, repetition, off-hours, anomaly flag, and practical-session context with readable `risk_factors`.
23. **Why TF-IDF + Logistic Regression?** Fast, lightweight, interpretable text classification over `app_name + window_title + domain` with char+word n-grams and calibrated probabilities.
24. **What happens to low-confidence AI predictions?** Predictions below `0.65` are NOT escalated to incidents; they go to `ai_review_queue` (`needs_review`) for human labeling.
25. **What does IsolationForest do?** Evaluates per-session behavioral features (unique apps/hour, switch rate, restricted ratio, off-hours ratio) and stays inactive when data is insufficient.
26. **What are your actual measured AI metrics?** Model `v20261210_193824` achieved `1.0000` accuracy/macro-F1 on 64 held-out samples from 317 curated/seed rows—which reflects template consistency and requires real admin-labeled samples for broader generalization.

### Timetable, OCR & Incidents
27. **How does `get_active_entry()` resolve faculty?** Queries **approved** timetables only in college timezone (`Asia/Kolkata`) and applies exceptions in priority `Holiday > Cancellation > Substitution > Normal`.
28. **What happens if no timetable matches?** Falls back to assigned `lab_admin`, or `unassigned`, recording `assignment_reason`.
29. **Why are OCR results never auto-approved?** Tesseract + `rapidfuzz` can misread merged cells or fonts; OCR saves strictly as **Draft** with High/Medium/Low confidence flags for human review.
30. **How do email notifications handle missing SMTP?** Gracefully marks `email_logs` as `skipped:smtp_not_configured` and displays an admin dashboard warning without crashing.

### Agent, Bridge & Extension
31. **How is single-instance enforced?** Windows named mutex `Local\SmartCampusShieldAgentMutex` via `pywin32`.
32. **How does the agent handle idle or locked sessions?** `GetLastInputInfo` skips idle > 5 min (without capturing input) and `OpenInputDesktop` skips locked screens; sleep/clock jumps > 60s are dropped.
33. **Why SQLite for the offline queue?** ACID transactions survive crashes/reboots, `AUTOINCREMENT` preserves FIFO order, and DPAPI encrypts each row's JSON payload.
34. **Why is the browser bridge bound only to `127.0.0.1`?** Prevents LAN access; `Host` + `Origin` checks block DNS rebinding and webpage requests, and `X-Bridge-Token` uses `hmac.compare_digest`.
35. **How does the Chrome extension strip sensitive URLs?** `service_worker.js` removes `?query` and `#hash` before leaving the browser and reduces `chrome://` and `file://` to safe labels.
36. **How does domain blocking avoid lookalike domains?** `declarativeNetRequest` uses `requestDomains: [dom]` on `main_frame`, matching exact domain + subdomains only.
37. **Why is arbitrary shell execution forbidden?** Only 6 whitelisted commands (`warn`, `kill_process`, `lock`, `unlock`, `block_domain`, `unblock_domain`) exist, and `kill_process` blocks system/antivirus/explorer/agent processes.
38. **How is the soft lock different from Windows security?** It is a topmost `tkinter` classroom deterrent; it never blocks `Ctrl+Alt+Del` or `Win+L`.
39. **How does the visible watchdog distinguish crashes from user Exit?** Tray Exit writes `intentional_exit.flag`; the `SCS Agent` Task Scheduler watchdog restarts only when that flag is absent and consent is valid.
40. **Why choose a PyInstaller one-folder build?** Faster startup without temp extraction, fewer AV false positives, and per-file SHA-256 verification (`build_manifest.json`).
41. **How do you guarantee demo data never mixes with real data?** CLI-only `seed-demo` tags every doc `is_demo: true`, UI shows `DEMO DATA PRESENT`, and `clear-demo` deletes only `is_demo: true`.
42. **How would the system scale to 500+ lab PCs?** Run Flask-SocketIO behind Gunicorn/Waitress + eventlet/gevent workers, index MongoDB sharded/replica cluster, and provision Chrome GPO + signed `.exe` builds.
