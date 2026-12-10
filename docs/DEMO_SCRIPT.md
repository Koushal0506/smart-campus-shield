# 10–12 Minute One-Laptop Demonstration Script — Smart Campus Shield AI

---

## Pre-Demo Checklist (5 Minutes Before Viva)
1. Seed fresh demo data: `cd server && .\.venv\Scripts\flask.exe --app run.py seed-demo --i-understand-this-is-not-production`.
2. Start Flask server: `.\.venv\Scripts\python.exe run.py` (open `http://127.0.0.1:5000`).
3. Start Windows Agent (`$env:PYTHONPATH="src"; .\.venv\Scripts\python.exe -m scs_agent`) configured with one of the first 3 demo devices from `server/demo_credentials.txt`.
4. Load `agent/extension` in Chrome (`chrome://extensions`) and confirm badge is green (**`ON`**).
5. Keep `tools/agent_simulator.py` ready as backup.

---

## Timed Walkthrough (11 Minutes)

| Time | Step | Action | Expected Output |
| :--- | :--- | :--- | :--- |
| **0:00–1:00** | **1–2. MongoDB & Flask** | Show running `run.py` terminal and log in at `http://127.0.0.1:5000` as `superadmin@demo.invalid`. | Admin dashboard loads with `DEMO DATA PRESENT` banner and real device/incident counts. |
| **1:00–2:00** | **3–4. Agent & Chrome** | Point to visible Windows tray icon (`Connected`), **Show last sample**, and Chrome **`ON`** badge. | Tray shows real foreground app + sanitized URL; no keylogging/screenshots. |
| **2:00–3:30** | **5–6. Dashboard & Heartbeat** | Open **Devices & Labs** and click **View** on your connected demo device. | Status shows **Online**, `last_seen_at` within 30s, and **Health: Healthy**. |
| **3:30–5:00** | **7–8. Activity & Restricted Site** | Browse a educational site (`docs.python.org`), then open a restricted test domain/app (or run `agent_simulator.py --mode game` on a second demo device). | Activity tab displays normalized domain + stripped URL (`?query` removed). |
| **5:00–6:30** | **9–10. 2-Min Incident & Faculty** | After 120s continuous restricted activity, open **Incidents**. | Exactly 1 incident created, risk score 0–100, assigned to active timetable faculty. |
| **6:30–8:30** | **11–12. Warn, Lock & Unlock** | From device detail, issue **`warn`**, then **`lock` (2 min)**, then test **`unlock`** (or Emergency Unlock). | Topmost warning popup appears; full-screen soft-lock overlay appears with countdown and dismisses cleanly. |
| **8:30–10:00** | **13. Reports & Demo Cleanup** | Open **Reports** (`/reports`), preview Weekly Summary, and export **PDF**. | PDF downloads with `Contains demo data` notice, tables, and `Page X of Y`. |
| **10:00–11:00** | **Wrap-up & Q&A** | Mention `flask clear-demo` and honest limitations (`docs/KNOWN_LIMITATIONS.md`). | Clean, professional academic close. |

---

## Backup Plan (If Chrome or Internet/Atlas Has Issues)
- **If Chrome extension fails:** Use `tools/agent_simulator.py --mode game` against a demo device ID/key to demonstrate live heartbeat, 2-minute detection, incident creation, and command polling.
- **If MongoDB Atlas is unreachable:** Point `MONGO_URI` in `server/.env` to local `mongodb://localhost:27017/` and run `flask ensure-indexes`, `flask seed-rules`, `flask seed-demo`.
- **If Flask server is down during agent demo:** Run `tools/mock_server.py --mode 429` or `normal` to demonstrate offline SQLite queueing and backoff recovery.
