# Demo Data Seeder Guide — Smart Campus Shield AI

**Scope:** Development and academic presentation rehearsal only (`flask seed-demo`, `flask clear-demo`, `flask demo-status`).

---

## 1. Safety Rules

1. **CLI-Only:** Demo seeding and clearing exist strictly as Flask CLI commands (`seed-demo`, `clear-demo`, `demo-status`). There is no web route and no automatic startup seeding.
2. **Production Refusal:** Commands refuse to run if `FLASK_ENV=production` or `ProductionConfig` (`FAIL_FAST_ON_DB_ERROR=True`) is active.
3. **Database Name Allow-List:** Commands refuse to run unless the MongoDB database name ends with `_dev`, `_demo`, or `_test`, unless `--i-understand-this-is-not-production` is explicitly passed.
4. **No Hardcoded Passwords or API Keys:** Unique strong passwords are generated per user at seed time via Python `secrets` (or provided once via `--password-prompt`), printed once to console, and written to `server/demo_credentials.txt` (git-ignored). Delete `server/demo_credentials.txt` after your demo.
5. **Isolated Tagging (`is_demo: true`):** Every seeded document across all collections carries `is_demo: true` and `demo_batch_id`. `flask clear-demo` deletes **only** `is_demo: true` documents and never touches real data or `create-super-admin` accounts.
6. **Honest Labeling:** Whenever any `is_demo: true` record exists, the web UI displays a persistent **`DEMO DATA PRESENT`** banner in the top bar, table rows display a **`DEMO`** badge, and reports/CSV/PDF exports include a **`Contains demo data`** notice.

---

## 2. What Is Seeded

- **Users (8 accounts, `@demo.invalid`):**
  - 1 `super_admin`, 1 `college_admin`, 4 `faculty` (linked to faculty master records), 2 `lab_admin` (scoped to assigned labs).
- **Labs & Devices:**
  - 3 labs (`Demo Lab A`, `Demo Lab B`, `Demo Lab C`) and 12 devices across `CSE`, `ECE`, and `MECH` (`A`/`B` sections).
  - First 3 devices have raw API keys printed once to `server/demo_credentials.txt` for `tools/agent_simulator.py`.
  - Health/status variety: 4 devices recently seen (`last_seen_at` 5s ago — *note: online status expires naturally after 30s unless `agent_simulator.py` runs*), 6 offline, 1 outdated agent version (`0.1.0`), and 1 with `tamper_suspected`.
- **Faculty, Subjects, Approved Timetables & Exceptions:**
  - 4 faculty master records, 8 subjects (theory/practical/both), approved weekly timetables covering the current college-timezone day and time window, plus 1 substitution, 1 cancellation, and 1 holiday exception.
- **Detection Rules & Real Pipeline Scenarios:**
  - Curated restricted domains/apps loaded idempotently + 1 lab whitelist (`github.com` for `CS801` in Demo Lab A).
  - Real `validate_activity_samples` → `store_activity_samples` → `process_activity_batch` pipeline run on:
    - 3 continuous `game` scenarios (150s each) → **1 incident each**
    - 1 short `game` scenario (100s) → **0 incidents** (below 2-minute threshold)
    - 1 `social` scenario (150s) → **1 incident**
    - 1 off-hours `game` scenario (150s at `02:00` local) → **1 incident**
    - 1 `proxy_vpn` scenario (150s) → **1 incident**
    - Safe educational activity (`code.exe`, `docs.python.org`) over the last 7 days
  - Incident lifecycle states (`open`, `acknowledged`, `resolved`, `false_positive`), sample commands (`done` and `expired`), and real `email_logs` (`skipped` when SMTP is unconfigured).
  - **ML Note:** No fake ML metrics are generated; if `server/ml_models/` has no trained model, run `flask train-model` separately.

---

## 3. Windows PowerShell Commands

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\server

# Check current demo status
.\.venv\Scripts\flask.exe --app run.py demo-status

# Seed demo data (pass --i-understand-this-is-not-production if DB name doesn't end with _dev/_demo/_test)
.\.venv\Scripts\flask.exe --app run.py seed-demo --i-understand-this-is-not-production

# Optional: use a single shared password via prompt, reproducible RNG seed, and map 1 faculty email for SMTP testing
.\.venv\Scripts\flask.exe --app run.py seed-demo --password-prompt --seed 42 --faculty-email yourname@example.com --i-understand-this-is-not-production

# Re-seed cleanly
.\.venv\Scripts\flask.exe --app run.py seed-demo --reset --i-understand-this-is-not-production

# Remove all demo data (preserves real users/devices)
.\.venv\Scripts\flask.exe --app run.py clear-demo --i-understand-this-is-not-production
```

---

## 4. Role Walkthrough & Simulator Commands

1. **Super Admin / College Admin (`superadmin@demo.invalid` / `collegeadmin@demo.invalid`):**
   - View `/admin/dashboard` (real counts, charts, live incidents), `/devices`, `/incidents`, `/timetables`, `/reports` (CSV/PDF with `Contains demo data` notice), and `/audit-logs`.
2. **Faculty (`faculty1@demo.invalid` or your `--faculty-email`):**
   - View `/faculty/dashboard` to see the active class in Demo Lab A, lab computers, and assigned incidents; acknowledge/resolve an incident or issue a `warn` command.
3. **Lab Admin (`labadmin1@demo.invalid`):**
   - View `/lab/dashboard` scoped to Demo Lab A devices and incidents.
4. **Live Agent Simulator (use one of the first 3 devices from `server/demo_credentials.txt`):**
   ```powershell
   cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield
   .\server\.venv\Scripts\python.exe tools\agent_simulator.py --server http://127.0.0.1:5000 --device-id <DEVICE_ID_1> --api-key <API_KEY_1> --mode normal
   .\server\.venv\Scripts\python.exe tools\agent_simulator.py --server http://127.0.0.1:5000 --device-id <DEVICE_ID_2> --api-key <API_KEY_2> --mode game
   ```
