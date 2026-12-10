# Privacy and Consent Policy — Smart Campus Shield AI

---

## 1. Authorized Scope & Visible Consent
- Built strictly for **college-owned, institutionally authorized** lab computers.
- Runs **only** in the logged-in Windows user session with a persistent visible `pystray` tray icon (no hidden/stealth mode).
- On first run, the agent displays an explicit **Monitoring Consent Notice** (`CONSENT_NOTICE_VERSION = "1.0"`) and records `consent_accepted`, `consent_timestamp` (UTC), and `consent_version` inside DPAPI-encrypted config. Monitoring refuses to start without consent.
- Users can inspect **View Notice** and **Show last sample** at any time from the tray menu.

---

## 2. Data Minimization (Exact Allowed Fields)
The agent's central privacy sanitizer (`agent/src/scs_agent/collector/sanitizer.py`) and server privacy guard (`server/app/services/activity_service.py`) enforce a strict field whitelist:
1. `device_id` (`X-Device-Id`)
2. `hostname`
3. `ip_address` (local LAN IPv4)
4. `username` (Windows session username)
5. `app_name` (foreground executable name)
6. `window_title` (normalized, trimmed to **≤ 200 characters**)
7. `interval_seconds` (1–300s)
8. `domain` (lowercase hostname)
9. `url` (query string `?` and fragment `#` stripped; `chrome://` and `file://` reduced to `chrome://internal` and `file://local`)

---

## 3. Strictly Prohibited Data & Source Scan
Never collected: keystrokes, screenshots, webcam/mic, clipboard contents, saved passwords/cookies, or private messages. Automated test `test_no_forbidden_surveillance_apis_in_agent_source` scans `agent/src/scs_agent/` to verify prohibited APIs (`SetWindowsHookEx`, `GetAsyncKeyState`, `ImageGrab`, `OpenClipboard`, `pynput`, etc.) are absent.

---

## 4. Idle/Lock Pause, Security & Retention
- Collection automatically pauses when the Windows session is **locked** (`OpenInputDesktop`) or user **idle > 5 minutes** (`GetLastInputInfo` duration only).
- Secrets at rest: user passwords hashed with **Argon2id**, device API keys hashed with **HMAC-SHA256 / SHA-256**, agent config & offline SQLite queue encrypted with **Windows DPAPI** (`CryptProtectData`, current-user scope).
- **Data Retention:** MongoDB TTL index on `activity.timestamp` (configurable `7–365` days, default `30` days); `audit_logs` retained for accountability; orphaned uploads cleaned after 90 days (`flask cleanup-retention`).
