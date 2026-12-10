# Transparent Tamper Detection & Honest Limitations — Smart Campus Shield AI

---

## 1. What the System Can Detect

1. **Unexpected Process Exit:** If the Windows Agent exits without the user confirming **Exit** in the system tray (`intentional_exit.flag` absent), the visible user-session watchdog (`scs_agent.utils.watchdog`) logs the unexpected exit, records a restart notice, and restarts the agent (only when monitoring consent is present).
2. **File Integrity Mismatch (SHA-256):** When an `integrity_manifest.json` baseline exists, `TamperMonitor` verifies tracked agent files with SHA-256 and emits a rate-limited `tamper_suspected` event if any tracked file is modified or missing.
3. **Configuration Removal:** If the DPAPI-encrypted `config.dpapi` file is deleted while an active session is running, `TamperMonitor` emits a rate-limited `tamper_suspected` event.
4. **Chrome Extension Inactivity (`extension_inactive`):** If `chrome.exe` is running while the local `127.0.0.1` bridge receives no contact for the configured threshold (default 90 seconds), `TamperMonitor` emits a rate-limited `tamper_suspected` event (`extension_inactive`).
5. **Emergency Soft-Lock Override (`lock_overridden`):** Using the emergency password on the soft-lock overlay is transparent and immediately emits `lock_overridden` to the Central Server.
6. **Server-Side Heartbeat Staleness:** If heartbeats stop arriving at the Central Server for > 30 seconds, the device status transitions to `offline` and health transitions to `stale`.

---

## 2. What the System Cannot Detect or Prevent

1. **Local Windows Administrator Termination:** Anyone with local Windows Administrator privileges can terminate the agent, kill the watchdog, unregister the `SCS Agent` Task Scheduler task, or uninstall Python/the package.
2. **Non-Chrome Browsers & Raw Network Traffic:** `declarativeNetRequest` domain blocking in `agent/extension/` applies only to Google Chrome (or Chromium browsers where the extension is installed). Other browsers, desktop apps, or direct IP connections are not blocked by the extension.
3. **Incognito Mode (Unconfigured):** Unless an administrator enables extension execution in Incognito via Chrome Enterprise Policy, Chrome disables extensions in Incognito windows.
4. **Network Outages vs. Deliberate Blocking:** A workstation unplugged from Ethernet/Wi-Fi looks identical to firewall-blocked agent traffic; therefore `TamperMonitor` logs heartbeat gaps locally without falsely claiming tampering when offline.
5. **Soft-Lock vs. OS Security:** The full-screen soft-lock overlay is a classroom-management deterrent only and does not block `Ctrl+Alt+Del` or replace Windows `Win+L` / Active Directory Group Policy.
