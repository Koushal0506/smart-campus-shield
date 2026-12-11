# Database Schema — Smart Campus Shield AI

This document defines the MongoDB collections, field schemas, indexes, retention policies, and setup instructions for **Smart Campus Shield AI**.

**Global Schema Conventions:**
- All timestamps are stored as **timezone-aware UTC datetimes** (`datetime` with `tzinfo=timezone.utc`).
- `device_id` is a permanent unique string assigned during device registration.
- `api_key` is **never** stored in plaintext; only `api_key_hash` is persisted.
- No seed users or dummy records are created automatically in Phase 2.

---

## 1. Collections

### 1.1 `users`
Stores dashboard and administrative user accounts.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `user_id` | string | Yes | Unique monotonic ID (`SCU-0001`, `SCU-0002`, ...) — never reused |
| `name` | string | Yes | Full display name |
| `username` | string | No | Optional unique login handle (sparse index) |
| `email` | string | Yes | Unique institutional email address |
| `password_hash` | string | Yes | Argon2id hash (`argon2-cffi`) |
| `role` | string | Yes | `super_admin`, `college_admin`, `faculty`, `lab_admin`, or `user` |
| `assigned_labs` | array[string] | No | List of `lab_code` values for faculty/lab_admin scope |
| `is_active` | bool | Yes | Account enabled flag |
| `is_deleted` | bool | No | Soft-delete flag (preserves `user_id` history) |
| `deleted_at` | datetime (UTC) | No | Soft-delete timestamp |
| `failed_login_count` | int | Yes | Consecutive failed login attempts (default `0`) |
| `locked_until` | datetime (UTC) | No | Account lockout expiration (`null` if unlocked) |
| `last_login_at` | datetime (UTC) | No | Last successful login timestamp |
| `last_activity_at` | datetime (UTC) | No | Last recorded session/API activity timestamp |
| `must_change_password` | bool | Yes | Forces password change on next login |
| `created_at` | datetime (UTC) | Yes | Creation timestamp |
| `updated_at` | datetime (UTC) | Yes | Last update timestamp |

### 1.2 `devices`
Stores registered college-owned lab workstations.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `device_id` | string | Yes | Permanent unique identifier (`X-Device-Id`) |
| `api_key_hash` | string | Yes | Hashed device API key (plaintext shown once at onboarding) |
| `lab_code` | string | Yes | Reference to `labs.lab_code` |
| `hostname` | string | No | Latest reported Windows hostname |
| `ip_address` | string | No | Latest reported LAN IPv4 address |
| `username` | string | No | Latest reported Windows session username |
| `agent_version` | string | No | Latest reported agent version |
| `status` | string | Yes | `active`, `revoked`, or `offline` |
| `is_deleted` | bool | Yes | Soft-delete flag (default `false`) |
| `tamper_suspected` | bool | Yes | Set `true` when `tamper_suspected` event is received |
| `tamper_last_at` | datetime (UTC) | No | Timestamp of latest tamper event |
| `last_seen_at` | datetime (UTC) | No | Updated on heartbeat |
| `created_at` | datetime (UTC) | Yes | Registration timestamp |

### 1.3 `labs`
Stores physical computer lab metadata and fallback administrators.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `lab_code` | string | Yes | Unique lab identifier (e.g., `CS-LAB-3`) |
| `name` | string | Yes | Human-readable lab name |
| `department` | string | Yes | Owning academic department |
| `lab_admin_user_id` | ObjectId | No | Fallback `users._id` when no timetable faculty matches |
| `created_at` | datetime (UTC) | Yes | Creation timestamp |

### 1.4 `activity`
Stores minimized telemetry samples submitted by agents via `POST /api/agent/activity`.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `device_id` | string | Yes | Originating device (`devices.device_id`) |
| `lab_code` | string | Yes | Resolved lab code |
| `timestamp` | datetime (UTC) | Yes | Sample timestamp (used by TTL index) |
| `app_name` | string | Yes | Foreground executable name |
| `window_title` | string | Yes | Trimmed window title |
| `domain` | string | No | Browser domain (`null` if non-browser or no extension) |
| `url` | string | No | Sanitized URL without query string/fragment |
| `interval_seconds` | int | Yes | Duration represented by this sample |
| `rule_matched` | string | No | Matched rule ID if any |
| `ai_label` | string | No | Predicted AI category |
| `risk_score` | int | No | Computed risk score (0–100) |

### 1.5 `incidents`
Stores escalated policy or AI incidents after 2-minute continuous rule / anomaly checks and deduplication.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `device_id` | string | Yes | Target workstation |
| `lab_code` | string | Yes | Target lab |
| `category` | string | Yes | Rule or AI incident category |
| `severity` | string | Yes | `low`, `medium`, `high`, or `critical` |
| `risk_score` | int | Yes | 0–100 |
| `status` | string | Yes | `open`, `acknowledged`, `resolved`, or `dismissed` |
| `assigned_to` | ObjectId | No | Identified faculty or lab admin (`null` if unassigned) |
| `assignment_source` | string | Yes | `faculty`, `lab_admin`, or `unassigned` |
| `cooldown_until` | datetime (UTC) | No | Deduplication cooldown expiration |
| `created_at` | datetime (UTC) | Yes | First detection timestamp |
| `updated_at` | datetime (UTC) | Yes | Last occurrence/update timestamp |

### 1.6 `commands`
Stores device control commands issued by authorized users.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `command_id` | string | Yes | Unique command identifier |
| `device_id` | string | Yes | Target device (`devices.device_id`) |
| `type` | string | Yes | `warn`, `kill_process`, `lock`, `unlock`, `block_domain`, `unblock_domain` |
| `params` | object | Yes | Command-specific parameters |
| `status` | string | Yes | `pending`, `delivered`, `done`, `failed`, or `expired` |
| `created_by` | ObjectId | Yes | Issuing `users._id` |
| `result_detail` | string | No | Outcome text reported by agent |
| `created_at` | datetime (UTC) | Yes | Creation timestamp |
| `expires_at` | datetime (UTC) | Yes | Expiration timestamp |
| `completed_at` | datetime (UTC) | No | Completion timestamp |

### 1.7 `faculty`
Stores faculty directory records used for timetable matching and email alerts.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `name` | string | Yes | Full name (used for OCR fuzzy matching) |
| `email` | string | Yes | Notification email address |
| `department` | string | Yes | Academic department |
| `user_id` | ObjectId | No | Linked `users._id` if account exists |
| `created_at` | datetime (UTC) | Yes | Creation timestamp |

### 1.8 `timetables`
Stores uploaded timetable documents and their admin approval status.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `lab_code` | string | Yes | Lab covered by this timetable |
| `source_filename` | string | Yes | Original uploaded file name |
| `status` | string | Yes | `pending_review`, `approved`, or `archived` |
| `uploaded_by` | ObjectId | Yes | Uploading `users._id` |
| `approved_by` | ObjectId | No | Approving `users._id` (must be non-null when `approved`) |
| `created_at` | datetime (UTC) | Yes | Upload timestamp |
| `approved_at` | datetime (UTC) | No | Approval timestamp |

### 1.9 `timetable_entries`
Stores individual parsed and approved weekly schedule slots linked to a parent `timetables` document.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `timetable_id` | ObjectId | Yes | Parent `timetables._id` |
| `lab_code` | string | Yes | Target lab |
| `day_of_week` | int | Yes | `0` (Monday) through `6` (Sunday) |
| `start_time` | string | Yes | Local 24h `HH:MM` |
| `end_time` | string | Yes | Local 24h `HH:MM` |
| `faculty_id` | ObjectId | Yes | Matched `faculty._id` |
| `subject` | string | No | Course or lab session title |

### 1.10 `timetable_exceptions`
Stores approved one-off substitutions, cancellations, or special lab bookings.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `lab_code` | string | Yes | Target lab |
| `date` | string | Yes | ISO date `YYYY-MM-DD` |
| `start_time` | string | Yes | Local 24h `HH:MM` |
| `end_time` | string | Yes | Local 24h `HH:MM` |
| `faculty_id` | ObjectId | No | Substitute `faculty._id` (or `null` if cancelled) |
| `approved` | bool | Yes | Must be `true` to take effect |
| `created_by` | ObjectId | Yes | Creating `users._id` |

### 1.11 `email_logs`
Stores outbound SMTP notification attempts and outcomes.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `incident_id` | ObjectId | No | Related `incidents._id` |
| `recipient` | string | Yes | Target email address |
| `subject` | string | Yes | Email subject |
| `status` | string | Yes | `sent` or `failed` |
| `error_detail` | string | No | Sanitized SMTP error if failed |
| `created_at` | datetime (UTC) | Yes | Attempt timestamp |

### 1.12 `audit_logs`
Stores immutable administrative and security action records (logins, device onboarding, commands, timetable approvals).

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `actor_id` | ObjectId | No | `users._id` or `null` for system/device events |
| `action` | string | Yes | Action name (e.g., `command_created`, `timetable_approved`) |
| `target_type` | string | No | Resource type (`device`, `user`, `timetable`, etc.) |
| `target_id` | string | No | Resource identifier |
| `detail` | string | Yes | Sanitized summary (never includes secrets) |
| `ip_address` | string | No | Request source IP |
| `created_at` | datetime (UTC) | Yes | Event timestamp |

### 1.13 `training_samples`
Stores labeled activity samples for training and evaluating the TF-IDF + Logistic Regression classifier.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `text` | string | Yes | Combined process/title/domain feature text |
| `label` | string | Yes | Class label (`academic`, `neutral`, `restricted`, etc.) |
| `source` | string | Yes | `seed` or `admin_reviewed` |
| `created_at` | datetime (UTC) | Yes | Creation timestamp |

### 1.14 `settings`
Stores global platform configuration overrides.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `key` | string | Yes | Unique setting key |
| `value` | any | Yes | Setting value |
| `updated_at` | datetime (UTC) | Yes | Last modification timestamp |

### 1.15 `login_attempts`
Stores recent failed authentication attempts for account lockout and brute-force protection.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `identifier` | string | Yes | Normalized email/username or IP |
| `timestamp` | datetime (UTC) | Yes | Attempt timestamp (24h TTL index) |
| `success` | bool | Yes | Whether login succeeded |

### 1.16 `device_events`
Stores agent lifecycle and integrity events submitted via `POST /api/agent/event`.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `device_id` | string | Yes | Originating device (`devices.device_id`) |
| `lab_code` | string | Yes | Resolved lab code |
| `type` | string | Yes | `agent_started`, `agent_stopping`, `tamper_suspected`, `lock_overridden` |
| `detail` | string | Yes | Event description |
| `timestamp` | datetime (UTC) | Yes | Event timestamp reported by agent |
| `received_at` | datetime (UTC) | Yes | Server receipt timestamp |

### 1.17 `user_id_counter`
Atomic sequence counter for monotonic `SCU-XXXX` User ID allocation.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | string | Yes | Fixed key `"user_id"` |
| `seq` | int | Yes | Current highest allocated sequence (initialized to `6` for `SCU-0001`..`SCU-0006`) |

### 1.18 `api_credentials`
Stores hashed user/service API keys (`SC_API_...`), kept strictly separate from device credentials.

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `credential_id` | string | Yes | Unique credential ID (`CRED-...`) |
| `user_id` | string | Yes | Owning user's `SCU-XXXX` ID |
| `label` | string | Yes | Human-readable key label |
| `key_prefix` | string | Yes | Non-secret prefix (`SC_API_...`) for display |
| `key_hash` | string | Yes | HMAC-SHA256 / SHA-256 hash (raw key shown once only) |
| `is_active` | bool | Yes | Active flag (`false` when revoked) |
| `created_at` | datetime (UTC) | Yes | Creation timestamp |
| `revoked_at` | datetime (UTC) | No | Immediate revocation timestamp (`null` if active) |
| `last_used_at` | datetime (UTC) | No | Last authenticated API request timestamp |

### 1.19 `student_registrations`
Stores public student self-registrations linked to `users.user_id` (`SCU-XXXX`).

| Field | Type | Required | Notes |
| :--- | :--- | :--- | :--- |
| `_id` | ObjectId | Yes | Primary key |
| `user_id` | string | Yes | Unique `SCU-XXXX` ID |
| `full_name` | string | Yes | Student full name |
| `enrollment_number` | string | Yes | Unique college-provided enrollment number |
| `email` | string | No | Optional unique college email |
| `branch` | string | Yes | Academic branch |
| `section` | string | Yes | Section |
| `os_platform` | string | Yes | `windows`, `linux`, `macos`, `android`, or `ios` |
| `registration_status` | string | Yes | `registered` |
| `verification_status` | string | Yes | `pending_admin_approval`, `verified`, or `rejected` |
| `enrollment_status` | string | Yes | `pending_device` or `enrolled` |
| `device_ids` | array[string] | Yes | Linked `SCS-...` device IDs |
| `is_active` | bool | Yes | Account active flag |

### 1.20 `enrollment_credentials`
Time-limited, hashed `SC_ENROLL_...` credentials used for initial device activation.

### 1.21 `software_releases` & `download_records`
Tracks verified platform installers (`server/releases/`) with SHA-256 checksums and download audit history.

---

## 2. Indexes & Retention Policy

All indexes are created idempotently by `ensure_indexes()` (`server/app/models/indexes.py`) or via CLI: `flask ensure-indexes`.

- **Unique Constraints:** `users.user_id`, `users.email`, `users.username`, `api_credentials.credential_id`, `api_credentials.key_hash`, `devices.device_id`, `labs.lab_code`, `settings.key`.
- **Query Performance:** `activity (device_id, timestamp)`, `incidents (status, created_at)`, `commands (device_id, status, expires_at)`, `login_attempts (identifier, timestamp)`.
- **`activity` TTL:** `ttl_activity_timestamp` expires raw activity documents after `ACTIVITY_RETENTION_DAYS` (default **30 days**), keeping storage bounded on free/local deployments while preserving aggregated `incidents`.
- **`login_attempts` TTL:** `ttl_login_attempts_ts` expires entries after **24 hours** (86,400 seconds) since brute-force windows are short-lived.
- **`audit_logs` Retention Rationale:** `audit_logs` intentionally has **no automatic TTL** because security audit trails and command accountability records must remain intact for the duration of an academic semester and institutional review.

---

## 3. MongoDB Setup Instructions

### Option A: Local Windows Installation (Recommended for Development & LAN Testing)
1. Download **MongoDB Community Server** (`.msi`) for Windows from the official MongoDB Download Center.
2. Run the installer, choose **Complete**, and keep **"Install MongoDB as a Service"** checked.
3. Verify the service is running in PowerShell:
   ```powershell
   Get-Service MongoDB
   ```
4. In `server/.env`, set:
   ```env
   MONGO_URI=mongodb://localhost:27017/
   MONGO_DB_NAME=smart_campus_shield
   ```

### Option B: MongoDB Atlas Free Tier (M0)
1. Create a free account at [mongodb.com/atlas](https://www.mongodb.com/atlas) and deploy an **M0 (Free)** shared cluster.
2. Create a database user with read/write permissions on `smart_campus_shield`.
3. **IP Allow-List Step:** In Atlas **Network Access**, add your server's public IP address (or `0.0.0.0/0` temporarily for testing only—never leave `0.0.0.0/0` open in production).
4. Copy the Python connection string (`mongodb+srv://...`) into `server/.env` as `MONGO_URI`.
