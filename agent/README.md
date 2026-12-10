# Smart Campus Shield AI — Windows Agent (Part 2)

Transparent, user-session Windows system tray application for authorized college-owned lab workstations.

---

## Architecture & Ethics
- Runs **only** in the logged-in Windows user session (never as a hidden service).
- Displays a persistent visible system tray icon (`pystray`) and requires explicit consent on first run.
- Protects `server_url`, `device_id`, `api_key`, `emergency_password_hash`, `bridge_port`, and `bridge_token` at rest using **Windows DPAPI** (`CryptProtectData` with current-user scope) in `%LOCALAPPDATA%\SmartCampusShield\Agent\config.dpapi`.
- Hashes the emergency password with `hashlib.scrypt` (`N=16384`, `r=8`, `p=1`, random 16-byte salt) and verifies in constant time (`hmac.compare_digest`).
- Soft-lock overlay is a classroom-management deterrent only; it is **not** a replacement for Windows security (`Win+L` / `Ctrl+Alt+Del` remain intact).

---

## Windows Setup

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

---

## Run the Agent

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m scs_agent
```

---

## Run Tests

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Build Standalone Executable (PyInstaller)

*(Full Windows packaging & tamper checks are finalized in Phase 22.)*

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
.\.venv\Scripts\pyinstaller.exe --noconfirm --onefile --windowed --paths src --name SmartCampusShieldAgent src\scs_agent\__main__.py
```
