# Single-Laptop Integration Report — Smart Campus Shield AI (Phase 23)

**Date:** 2026-12-11  
**Topology:** Single Windows Laptop (`127.0.0.1:5000` Flask server, `127.0.0.1:<bridge_port>` local browser bridge, MongoDB Atlas, Windows Agent, Chrome MV3 Extension)  
**API Contract Version:** `v2 (frozen)` — **No contract changes required.**

---

## 1. Integration Test Matrix

| ID | Test / Workflow Step | Expected Result | Actual Result | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C1** | `tools/contract_check.py --self-test` | All 6 Contract v2 checks pass (`401`, `heartbeat`, `activity`, `event`, `commands`, `result` idempotency) | All 6 checks printed `[PASS]` (exit code `0`) | **PASS** | `tools/contract_check.py --self-test` |
| **A–F** | MongoDB + Live HTTP Flask + Device Registration + Heartbeat + Online Dashboard | Device registers, heartbeat returns `200`, `/api/dashboard/summary` shows `online_computers == 1` | Heartbeat `200`, `online_computers == 1` | **PASS** | `server/tests/test_phase23_integration.py` |
| **G–J** | Local Bridge (`127.0.0.1`) + URL Query/Fragment Stripping + Activity Upload | `LocalBridgeServer` strips `?query`/`#frag`, `ActivityCollector` buffers, `POST /api/agent/activity` accepts samples | `GET /blocklist` `200`, `POST /browser-event` `200`, `accepted == 15` | **PASS** | `agent/tests/test_phase20_bridge_extension.py`, `test_phase23_integration.py` |
| **K–O** | Restricted Website + 2-Min Rule + Incident + Timetable Faculty + Email Log | 150s continuous restricted domain creates 1 incident assigned to timetable faculty + `email_logs` entry | 1 incident created, `assignment_source == "faculty"`, `email_logs` recorded (`skipped:smtp_not_configured`) | **PASS** | `server/tests/test_phase23_integration.py` |
| **P–R** | `warn`, `lock`, `unlock`, `block_domain` Poll & Result | Commands polled via `GET /api/agent/commands`, executed locally once, results marked `done` on server | `commands` updated to `done` on server; `CommandExecutor` + `SoftLockManager` verified | **PASS** | `test_phase23_integration.py`, `agent/tests/test_phase19_commands.py` |
| **S–T** | Shutdown Flush, Restart Recovery & Server Reconnect | `OfflineQueue` preserves samples across shutdown/reboot and drains on reconnect | Queue flush & FIFO recovery verified in `test_workers_401_preserves_queue_and_shutdown_flushes_without_loss` | **PASS** | `agent/tests/test_phase18_network_queue.py` |
| **U** | API Key Regeneration & Credential Recovery | Old key gets `401` (preserving queue); new key gets `200` | Old key returned `401`, new key returned `200` | **PASS** | `test_phase23_integration.py`, `agent/tests/test_phase18_network_queue.py` |
| **UI** | Live Interactive Chrome MV3 Extension + Desktop Tray Walkthrough | Toolbar `ON`, `blocked.html` redirect, visible popup/lock overlay | Automated static/bridge/DNR tests pass; interactive desktop GUI & Chrome browser walkthrough ready for manual verification | **Awaiting Manual UI Verification** | See `docs/EXTENSION_TESTING.md` |

---

## 2. Defects Found & Fixed During Phase 23
1. **Test Assertion Key Mismatch (`online_devices` vs `online_computers`):** Corrected `test_phase23_integration.py` to assert `dash_sum["data"]["online_computers"] == 1`.
2. **Tuple Unpacking on `regenerate_device_api_key`:** Updated `test_phase23_integration.py` to unpack `(device_doc, new_key)`.
3. **Async `email_logs` Timing:** Added brief polling in `test_phase23_integration.py` to wait for the background detection thread's `email_logs` insert.

---

## 3. Remaining Issues
- **Interactive Desktop / Browser Verification:** Unpacked Chrome MV3 extension UI (`chrome://extensions` → `ON` badge → `blocked.html` redirect) and desktop `tkinter` overlay visual inspection require manual interactive execution on the Windows desktop.
- **SMTP Credentials:** Local `.env` does not configure live Gmail SMTP; email notifications log `skipped:smtp_not_configured` until configured.
