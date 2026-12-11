# Smart Campus Shield AI – Production Deployment Guide

## Architecture Overview
- **GitHub**: Source code repository (never commit `.env`, DPAPI files, or `.joblib` models).
- **Railway (Web Service)**: Flask + Gunicorn (`server/wsgi.py`) serving Jinja2 UI + REST API + Socket.IO over HTTPS (`$PORT`).
- **Railway (Worker Service)**: Standalone Multi-Agent AI & Email worker (`server/worker.py`) with no public HTTP port.
- **Vercel**: Public HTTPS edge proxy (`vercel.json`) routing to the Railway Web Service (update `REPLACE_WITH_YOUR_RAILWAY_DOMAIN.up.railway.app` after Railway provisions your domain).
- **MongoDB Atlas**: Production database (`smart_campus_shield`) with unique indexes and TLS.
- **Windows Agent EXE**: Built via `agent/scripts/build.ps1` using PyInstaller; connects to `https://<your-domain>` (never `localhost` in lab production).

---

## 1. Railway Setup (2 Services from `server/` Root Directory)

### Service A: `scs-web` (Flask Backend + UI)
- **Root Directory**: `server`
- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120`
- **Healthcheck Path**: `/api/health`

### Service B: `scs-worker` (Multi-Agent AI & Email Worker)
- **Root Directory**: `server`
- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `python worker.py`
- **Public Networking**: Disabled (internal background worker only)

### Required Railway Environment Variables (Both Services)
| Variable | Description | Example / Notes |
|---|---|---|
| `FLASK_ENV` | Runtime mode | `production` |
| `SECRET_KEY` | Strong random signing key | 32+ random bytes |
| `API_KEY_PEPPER` | HMAC pepper for device API keys | 32+ random bytes |
| `MONGO_URI` | MongoDB Atlas connection string | `mongodb+srv://...` |
| `MONGO_DB_NAME` | Production database name | `smart_campus_shield` |
| `APP_BASE_URL` | Public HTTPS URL (no trailing slash) | `https://your-app.vercel.app` |
| `CORS_ALLOWED_ORIGINS` | Allowed frontend origins | `https://your-app.vercel.app` |
| `SESSION_COOKIE_SECURE` | HTTPS-only session cookies | `true` |
| `SMTP_HOST` | Gmail SMTP host | `smtp.gmail.com` |
| `SMTP_PORT` | STARTTLS port | `587` |
| `SMTP_USER` | Gmail sender address | Configured in Railway |
| `SMTP_PASSWORD` | Gmail App Password (16 chars) | Configured in Railway |
| `SMTP_FROM` | Sender display address | Configured in Railway |
| `GEMINI_API_KEY` | Optional Gemini API key | Leave blank for local ML fallback |
| `GROQ_API_KEY` | Optional Groq API key | Leave blank for local ML fallback |
| `WORKER_POLL_INTERVAL_SECONDS` | Worker poll interval | `10` |

---

## 2. Vercel Setup
1. Update `vercel.json` with your Railway Web Service HTTPS domain (`https://<scs-web>.up.railway.app/$1`).
2. Import the GitHub repository into Vercel (Root Directory: `.`).
3. Deploy and verify `https://<your-vercel-app>.vercel.app/api/health` returns `{"ok": true, ...}`.

---

## 3. Windows Agent Production Build & Enrollment
1. Build the standalone EXE:
   ```powershell
   cd agent
   .\scripts\build.ps1
   ```
2. During first-run setup on a lab computer, enter:
   - **Server URL**: `https://<your-production-domain>` (HTTPS required in production)
   - **Device ID** & **API Key** (or enroll via `SC_ENROLL_*` credential from student registration).
3. Offline events are buffered in `%LOCALAPPDATA%\SmartCampusShield\Agent\` and retried automatically when connectivity returns.
