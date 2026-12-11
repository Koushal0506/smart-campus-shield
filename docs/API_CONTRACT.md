# API Contract — Smart Campus Shield AI

**Contract Version: v3 (updated from v2 with explicit owner approval in Phase 26 to add constrained `close_tab` command).**

This document defines the exact HTTP/JSON interface between the **Windows Agent (Laptop 2)** and the **Central Server (Laptop 1)**. The agent initiates all connections; the server never initiates connections into the college LAN.

---

## 1. Global Contract Rules

### 1.1 Authentication Headers
Every Agent API request **must** include both headers:

| Header | Type | Description |
| :--- | :--- | :--- |
| `X-Device-Id` | string | Unique registered device identifier assigned during device onboarding. |
| `X-Api-Key` | string | Per-device secret API key (stored DPAPI-encrypted on agent, hashed on server). |

Requests must also include `Content-Type: application/json` for `POST` endpoints.

### 1.2 Standard Error Format
All error responses (4xx and 5xx) **must** return JSON in this exact envelope:

```json
{
  "ok": false,
  "error": "<human-readable error description>"
}
```

### 1.3 Timestamp Format
All timestamps **must** be ISO 8601 UTC strings ending in `Z` (e.g., `"2026-12-10T13:15:00Z"`).

---

## 2. Server Agent Endpoints

### 2.1 `POST /api/agent/heartbeat`
Sent every **10 seconds** to report device liveness and receive active polling/notice settings.

- **Request Body Fields:**
  - `hostname` (string, required)
  - `ip_address` (string, required)
  - `username` (string, required)
  - `agent_version` (string, required)

**Request Example:**
```json
{
  "hostname": "LAB3-PC12",
  "ip_address": "192.168.10.42",
  "username": "student01",
  "agent_version": "1.0.0"
}
```

**Success Response Example (`200 OK`):**
```json
{
  "ok": true,
  "server_time": "2026-12-10T13:15:00Z",
  "settings": {
    "sample_interval_seconds": 10,
    "command_poll_seconds": 5,
    "notice_text": "This college lab computer is monitored for academic integrity and cybersecurity."
  }
}
```

**Error Response Example (`401 Unauthorized`):**
```json
{
  "ok": false,
  "error": "Invalid or missing device credentials."
}
```

---

### 2.2 `POST /api/agent/activity`
Sent every **10 seconds** (or flushed from the offline queue upon reconnect) containing minimized activity samples.

- **Request Body Fields:**
  - `samples` (array of objects, required):
    - `timestamp` (string, ISO 8601 UTC)
    - `app_name` (string, process executable name)
    - `window_title` (string, trimmed window title)
    - `domain` (string or `null`, browser domain when active)
    - `url` (string or `null`, URL with query string and fragment removed)
    - `interval_seconds` (integer, duration represented by sample)

**Request Example:**
```json
{
  "samples": [
    {
      "timestamp": "2026-12-10T13:14:50Z",
      "app_name": "chrome.exe",
      "window_title": "Python Documentation - Google Chrome",
      "domain": "docs.python.org",
      "url": "https://docs.python.org/3/library/index.html",
      "interval_seconds": 10
    }
  ]
}
```

**Success Response Example (`200 OK`):**
```json
{
  "ok": true,
  "accepted": 1
}
```

**Error Response Example (`400 Bad Request`):**
```json
{
  "ok": false,
  "error": "Field 'samples' must be a non-empty list of valid activity objects."
}
```

---

### 2.3 `POST /api/agent/event`
Sent on lifecycle, integrity, or lock-override events.

- **Allowed `type` values:** `agent_started`, `agent_stopping`, `tamper_suspected`, `lock_overridden`
- **Request Body Fields:**
  - `type` (string, required, one of the four allowed types)
  - `detail` (string, required)
  - `timestamp` (string, ISO 8601 UTC, required)

**Request Example:**
```json
{
  "type": "agent_started",
  "detail": "Agent initialized in Lab 3 under user student01.",
  "timestamp": "2026-12-10T13:00:05Z"
}
```

**Success Response Example (`200 OK`):**
```json
{
  "ok": true
}
```

**Error Response Example (`400 Bad Request`):**
```json
{
  "ok": false,
  "error": "Unsupported event type."
}
```

---

### 2.4 `GET /api/agent/commands`
Polled every **5 seconds** to fetch pending commands queued for this device.

- **Request Body:** None (`GET` request with `X-Device-Id` and `X-Api-Key` headers).

**Request Example (`GET /api/agent/commands`):**
```json
{}
```
*(No HTTP body; authenticated via `X-Device-Id` and `X-Api-Key` headers.)*

**Success Response Example (`200 OK`):**
```json
{
  "ok": true,
  "commands": [
    {
      "command_id": "cmd_675842a1b9c2",
      "type": "warn",
      "params": {
        "message": "Please close unauthorized game clients during lab hours."
      }
    }
  ]
}
```

**Error Response Example (`401 Unauthorized`):**
```json
{
  "ok": false,
  "error": "Device authentication failed."
}
```

---

### 2.5 `POST /api/agent/commands/<command_id>/result`
Sent immediately after the agent executes (or fails to execute) a polled command.

- **Request Body Fields:**
  - `status` (string, required: `"done"` or `"failed"`)
  - `detail` (string, required)

**Request Example:**
```json
{
  "status": "done",
  "detail": "Warning dialog displayed to user student01."
}
```

**Success Response Example (`200 OK`):**
```json
{
  "ok": true
}
```

**Error Response Example (`404 Not Found`):**
```json
{
  "ok": false,
  "error": "Command not found for this device."
}
```

---

## 3. Supported Device Commands

*Label: **Proposed within Contract v2: to be confirmed at integration (Phase 23)**.*

Arbitrary shell execution is **strictly forbidden**. Only these seven constrained command types exist:

| Command `type` | `params` Schema | Description |
| :--- | :--- | :--- |
| `warn` | `{"message": "<string>"}` | Displays a visible warning banner/dialog on the workstation. |
| `kill_process` | `{"process_name": "<exact executable name>"}` | Terminates matching non-system user process (e.g., `notepad.exe`). |
| `lock` | `{"duration_minutes": <integer>}` | Activates the full-screen soft-lock overlay for the specified duration. |
| `unlock` | `{}` | Dismisses an active soft-lock overlay immediately. |
| `block_domain` | `{"domain": "<hostname>"}` | Adds domain to the local bridge blocklist enforced by the Chrome extension. |
| `unblock_domain` | `{"domain": "<hostname>"}` | Removes domain from the local bridge blocklist. |
| `close_tab` | `{"domain": "<hostname>", "incident_id": "<str>", "tab_id": <int\|null>, "warn_before_close": <bool>, "reason": "<str>"}` | Closes only the matching browser tab via the Chrome extension (never kills `chrome.exe`). |

---

## 4. Agent-Local Bridge (Not Part of the Server Contract)

The Chrome Manifest V3 extension communicates **only** with a lightweight HTTP server embedded inside the Windows agent, bound strictly to `127.0.0.1` (loopback only; never `0.0.0.0`).

- **Authentication:** Shared local token header (e.g., `X-Bridge-Token`) generated locally and configured during extension setup.
- **`POST /browser-event`:** Extension sends active tab navigation `{event_type, timestamp, domain, url, tab_id?}` (with query string already stripped by the extension) to the agent collector.
- **`GET /blocklist`:** Extension polls or fetches the current list of blocked domains (`{"ok": true, "domains": [...]}`) maintained by the agent from `block_domain` / `unblock_domain` commands.
- **`GET /tab-actions`:** Extension polls pending `close_tab` actions (`{"ok": true, "actions": [{command_id, domain, tab_id, warn_before_close, reason}]}`).
- **`POST /tab-actions/<command_id>/result`:** Extension reports actual tab closure outcome (`{"status": "done"|"failed", "closed_tab_id": <int|null>, "detail": "<str>"}`) so the agent reports the true result to `POST /api/agent/commands/<command_id>/result`.

---

## 5. Conventions

### 5.1 HTTP Status Codes
| Code | Meaning |
| :--- | :--- |
| `200` | Request succeeded (`"ok": true`). |
| `400` | Malformed JSON, missing required fields, or invalid field values. |
| `401` | Missing or invalid `X-Device-Id` / `X-Api-Key`. |
| `403` | Device is deactivated, revoked, or forbidden from accessing the resource. |
| `404` | Referenced resource (e.g., `command_id`) does not exist for this device. |
| `429` | Rate limit exceeded; agent should back off before retrying. |
| `500` | Unexpected server error; logged on server with generic error message returned. |

### 5.2 Idempotency of Command Results
- Each command is executed **at most once** per `command_id` on the agent.
- If the agent retries `POST /api/agent/commands/<command_id>/result` due to a transient network failure, the server must treat duplicate result submissions for an already completed `command_id` idempotently (return `200 OK` without duplicating audit state).

### 5.3 Timeout and Retry Expectations
- **HTTP Request Timeout:** Agent requests use a short connect/read timeout (e.g., 5 seconds connect, 10 seconds read) so UI and collection threads never block.
- **Offline Queue & Retry:** If `/api/agent/activity` fails due to network outage or `5xx`/`429`, samples are persisted to the agent's local SQLite/file offline queue and retried in batches with exponential backoff when connectivity resumes.
- **Heartbeat & Command Polling:** Transient failures on `heartbeat` or `commands` are logged and retried on the next scheduled tick (10 s / 5 s) without crashing the agent.

---

## 6. User & Service API v1 (`SC_API_*` Credentials)

Platform/user API keys (`SC_API_<32_hex_chars>`) are stored hashed in `api_credentials`, kept separate from device credentials (`devices`), and authenticated via `Authorization: Bearer SC_API_...` or `X-Api-Key: SC_API_...`.

- **`GET /api/v1/whoami`**: Returns the authenticated user's `user_id`, `name`, `email`, `role`, and `credential` metadata (`200 OK`, `401` if invalid/revoked).
- **`GET /api/v1/users`**: Requires `users.manage` permission; returns active user directory (`403` if the key's user lacks permission).

---

## 7. Student Device Enrollment (`POST /api/agent/enroll`)

Public endpoint (rate-limited, CSRF-exempt) used by freshly installed agents to exchange a time-limited `SC_ENROLL_*` student credential for permanent device credentials:

- **Request Body:** `{"enrollment_token": "SC_ENROLL_...", "hostname": "STUDENT-PC", "os_platform": "windows|linux", "lab_code": "GENERAL"}`
- **Success (`201 Created`):** `{"ok": true, "device_id": "SCS-...", "api_key": "...", "user_id": "SCU-...", "lab_code": "GENERAL"}`
- **Failure (`401 Unauthorized`):** Invalid, expired, revoked, or exhausted enrollment credential.
