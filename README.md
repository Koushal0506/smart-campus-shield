# Smart Campus Shield AI

**Smart Campus Shield AI** is an AI-assisted cybersecurity and device-management platform designed for **authorized, college-owned computer labs**. It combines lightweight workstation telemetry, deterministic policy rules, machine learning classification, timetable-based faculty attribution, and real-time classroom intervention into a transparent, auditable system.

---

## Ethical Use & Authorization Statement

This platform is built **exclusively for institutionally owned computer lab hardware** operating with:
- Written authorization from college administration.
- A visible, persistent consent notice displayed to every lab user.
- Strict data minimization (no keylogging, no screenshots, no clipboard reading, no password harvesting, and no arbitrary shell execution).

See [docs/PROJECT_RULES.md](docs/PROJECT_RULES.md) for the complete governance rulebook.

---

## Feature Overview

- **Central Server (Laptop 1 — Flask + MongoDB + SocketIO):**
  - Role-based access control (`Super Admin`, `College Admin`, `Faculty`, `Lab Administrator`) with Argon2id password hashing.
  - Frozen Agent API with hashed per-device API key authentication.
  - Rule-based detection (including a 2-minute continuous restricted-activity threshold), incident deduplication, cooldown, and 0–100 risk scoring.
  - AI activity classification (TF-IDF + Logistic Regression) and anomaly detection (IsolationForest).
  - Timetable PDF/image OCR (`pytesseract` + `PyMuPDF`) with mandatory admin approval before faculty attribution.
  - Automated SMTP email notifications with fallback routing (`Faculty -> Lab Administrator -> Unassigned`).
  - Live Bootstrap 5 + Chart.js dashboard and `reportlab` PDF/CSV reporting.
- **Windows Agent + Chrome Extension (Laptop 2):**
  - Visible system tray application with institutional consent notice.
  - Minimized activity collector (`psutil` + `pywin32` trimmed window titles) and DPAPI-protected configuration.
  - Offline SQLite queue with retry/backoff for network resilience.
  - `127.0.0.1`-only local bridge for the Chrome Manifest V3 extension (query-string stripping + domain blocklist).
  - Six whitelisted device commands (`warn`, `kill_process`, `lock`, `unlock`, `block_domain`, `unblock_domain`).

---

## Architecture Summary

The Windows agent initiates all communication outbound to the Central Server; the server never initiates connections into the lab LAN. The Chrome extension talks only to the agent's local `127.0.0.1` bridge.

- [System Architecture & Diagrams](docs/ARCHITECTURE.md)
- [Frozen Agent API Contract (v2)](docs/API_CONTRACT.md)
- [Project Rules & Governance](docs/PROJECT_RULES.md)
- [Development Progress Tracker](docs/PROGRESS.md)

---

## Repository Structure

```text
smart-campus-shield/
├── docs/                  # Governance, architecture, frozen API contract, progress tracker
├── server/                # Central Server (Flask, MongoDB, AI, OCR, Dashboard)
│   ├── app/               # Application package (models, routes, services, security, ai, tasks)
│   ├── data/seed/         # Seed datasets (added in later phases)
│   ├── ml_models/         # Saved .joblib models (gitignored)
│   ├── uploads/           # Uploaded timetables (gitignored)
│   ├── tests/             # Server unit & integration tests
│   ├── .env.example       # Environment variable template
│   └── requirements.txt   # Pinned server dependencies
├── agent/                 # Windows Agent + Chrome MV3 Extension
│   ├── src/               # Agent Python modules (added in later phases)
│   ├── extension/         # Chrome Manifest V3 extension (added in later phases)
│   ├── scripts/           # Packaging & helper scripts (added in later phases)
│   ├── tests/             # Agent unit tests
│   └── requirements.txt   # Pinned agent dependencies
├── .gitignore
└── README.md
```

---

## Prerequisites

- **Python:** 3.11 or higher (verified on Python 3.12)
- **Git:** Installed and available on `PATH`
- **MongoDB:** Community Server or Atlas URI (required starting Phase 2)
- **Tesseract OCR:** OS binary installed separately (required starting Phase 10)
- **OS:** Windows 10/11 for Laptop 2 (Agent + DPAPI + `pywin32`)

---

## Setup (Central Server on Windows PowerShell)

1. **Create & populate virtual environment (`server/`):**
   ```powershell
   cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\server
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   Copy-Item .env.example .env
   ```
2. **Configure `server/.env`:**
   Set `SECRET_KEY` (32+ random chars), `MONGO_URI` (local MongoDB or MongoDB Atlas), `MONGO_DB_NAME`, and optional `TESSERACT_CMD` / `SMTP_*` values.
3. **Initialize database indexes, seed rules, AI model, and Super Admin:**
   ```powershell
   .\.venv\Scripts\flask.exe --app run.py ensure-indexes
   .\.venv\Scripts\flask.exe --app run.py seed-rules
   .\.venv\Scripts\flask.exe --app run.py train-model
   .\.venv\Scripts\flask.exe --app run.py create-super-admin
   ```
4. **Run the server and test suite:**
   ```powershell
   .\.venv\Scripts\python.exe run.py
   .\.venv\Scripts\python.exe -m pytest -v
   ```
   *(Windows Agent setup in `agent/` will be added in Phases 16–22.)*

---

## Roadmap

This project is built sequentially across **25 phases**. Track current status, completed work, and upcoming milestones in [docs/PROGRESS.md](docs/PROGRESS.md).

---

## License

*License placeholder — to be selected by the project owner prior to final submission (e.g., MIT or institutional academic license).*
