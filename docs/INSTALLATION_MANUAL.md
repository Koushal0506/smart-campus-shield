# Installation & Single-Laptop Demo Manual — Smart Campus Shield AI

---

## 1. Prerequisites (Single Windows 11 Laptop)
- **Python 3.11+** (tested on Python `3.12.10`)
- **MongoDB** (MongoDB Atlas M0 URI or local MongoDB Community Server)
- **Git** and **Google Chrome** (for Manifest V3 extension)
- **Tesseract OCR** (optional for timetable OCR: `C:\Program Files\Tesseract-OCR\tesseract.exe`)

---

## 2. Environment Variables (`server/.env`)
Copy `server/.env.example` to `server/.env` and configure:
- `SECRET_KEY` (32+ random characters; required in production)
- `MONGO_URI` (MongoDB Atlas or `mongodb://localhost:27017/`)
- `MONGO_DB_NAME` (e.g., `smart_campus_shield` or `smart_campus_shield_dev`)
- `FLASK_ENV=development`
- `SESSION_COOKIE_SECURE=False` (set `True` behind HTTPS in production)
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` (optional Gmail App Password; if unset, emails log `skipped:smtp_not_configured`)
- `TESSERACT_CMD` (optional path to `tesseract.exe`)

---

## 3. Central Server Setup & Startup (`http://127.0.0.1:5000`)

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\server
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Initialize MongoDB indexes, detection rules, ML model, and super admin (or demo data)
.\.venv\Scripts\flask.exe --app run.py ensure-indexes
.\.venv\Scripts\flask.exe --app run.py seed-rules
.\.venv\Scripts\flask.exe --app run.py train-model
.\.venv\Scripts\flask.exe --app run.py create-super-admin
# Optional presentation data:
# .\.venv\Scripts\flask.exe --app run.py seed-demo --i-understand-this-is-not-production

# Start Flask + SocketIO server
.\.venv\Scripts\python.exe run.py
```
Access the Admin Dashboard at **`http://127.0.0.1:5000`**.

---

## 4. Windows Agent & Local Bridge Setup

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Run from source in the logged-in user session
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m scs_agent
```
On first run:
1. Enter Server URL (`http://127.0.0.1:5000`), Device ID (`SCS-...`), API Key (from `/devices`), Emergency Password (12+ chars), and Bridge Port (`47821`).
2. Click **Test Connection** → **Save & Continue**.
3. Read and accept the **Monitoring Consent Notice**.

---

## 5. Chrome Extension Loading (`agent/extension/`)
1. Open `chrome://extensions` in Google Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select `d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent\extension`.
3. Right-click the Windows Agent tray icon → **Bridge Info (Testing)** → click **Copy Token**.
4. Open the extension popup → **Testing Options**, paste the token and port (`47821`), and click **Save Testing Settings**.
5. The toolbar badge turns green (**`ON`**).

---

## 6. Future College Lab Rollout
For multi-PC institutional deployment using the one-folder PyInstaller bundle (`agent\scripts\build.ps1`), `install.ps1`, and Chrome Enterprise GPO (`ExtensionInstallForcelist` + `managed_schema.json`), see `docs/INSTALL_GUIDE.md`, `docs/CHROME_DEPLOYMENT.md`, and `docs/LAB_ROLLOUT.md`.

---

## 7. Troubleshooting Summary
- **PowerShell script blocked:** Run `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1`.
- **Extension shows `ERR` (`401`):** Re-copy token via Tray → **Bridge Info (Testing)** → **Copy Token** and re-save in Extension Options.
- **SmartScreen warning on `.exe`:** Expected for unsigned academic builds; verify SHA-256 against `build_manifest.json` (see `docs/AGENT_TROUBLESHOOTING.md`).
