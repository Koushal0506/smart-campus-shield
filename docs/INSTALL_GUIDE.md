# Windows Agent Installation Guide — Smart Campus Shield AI

---

## 1. One-Folder Build Choice
The Windows agent is packaged with PyInstaller as a **one-folder (`onedir`)** bundle (`dist/SmartCampusShieldAgent/`) rather than a `--onefile` archive because:
- **Fast Logon Startup:** No temporary self-extraction delay on every Windows user logon.
- **Lower Antivirus False Positives:** Unsigned `--onefile` packers are frequently flagged by heuristic scanners; `--onedir` keeps standard DLLs/PYDs inspectable.
- **File Integrity Verification:** Every bundled file has an individual SHA-256 hash recorded in `build_manifest.json`.

> [!WARNING]
> **Unsigned Executable Notice:** Because this academic project is not signed with a commercial Authenticode code-signing certificate, Windows SmartScreen or Windows Defender may display an *"Unknown publisher"* warning when launching `SmartCampusShieldAgent.exe`. Review the SHA-256 `build_manifest.json` before approving execution.

---

## 2. Build the Executable (PowerShell)

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```
Output is created at `agent\dist\SmartCampusShieldAgent\SmartCampusShieldAgent.exe` alongside `build_manifest.json`.

---

## 3. Install on Windows (User Session)

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```
The installer:
1. Prompts for explicit `YES` confirmation (safe to re-run).
2. Copies `dist\SmartCampusShieldAgent` to `%LOCALAPPDATA%\Programs\SmartCampusShieldAgent` (or `-InstallDir "C:\Program Files\SmartCampusShieldAgent"` when run elevated).
3. Creates `%LOCALAPPDATA%\SmartCampusShield\Agent\logs`.
4. Registers the visible user-session Task Scheduler task **`SCS Agent`** (`--watchdog` at logon; no hidden registry entries or services).
5. Optionally configures Chrome Managed Storage if `-ConfigureChromePolicy -ExtensionId <id> -BridgeToken <token>` is passed.

---

## 4. First-Run Setup & Consent
Launch `SmartCampusShieldAgent.exe`, enter your **Server URL**, **Device ID**, **API Key**, and **Emergency Password**, click **Test Connection**, save, and accept the **Monitoring Consent Notice**.
