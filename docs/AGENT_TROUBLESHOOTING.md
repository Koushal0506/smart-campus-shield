# Windows Agent Troubleshooting Guide — Smart Campus Shield AI

---

## 1. Windows SmartScreen / Unsigned Executable Warnings
- **Symptom:** *"Windows protected your PC"* or *"Unknown publisher"* when running `SmartCampusShieldAgent.exe`.
- **Cause:** Academic builds are unsigned (no commercial Authenticode certificate).
- **Resolution:** Verify the file's SHA-256 against `build_manifest.json`, then click **More info → Run anyway** (or sign with an institutional code-signing certificate for lab rollout).

## 2. Antivirus False Positives
- **Symptom:** Defender/AV quarantines `SmartCampusShieldAgent.exe` or PyInstaller binaries.
- **Resolution:** We use a `--onedir` build to minimize false positives. Verify hashes in `build_manifest.json` and, if authorized by College IT, add an exclusion for the verified installation folder.

## 3. Windows DPAPI Profile Problems
- **Symptom:** `CorruptedConfigError` or *"Failed to decrypt configuration"* after switching Windows user accounts or resetting a user profile.
- **Cause:** `CryptProtectData` binds secrets to the current Windows user profile.
- **Resolution:** The agent automatically backs up the unreadable file (`config.dpapi.corrupt.<timestamp>`) and opens the setup window for re-entry.

## 4. Firewall & Port Problems
- **Symptom:** Agent stays `Offline` or `Test Connection` times out.
- **Resolution:** Ensure outbound TCP to the server port (e.g., `5000` or `443`) is allowed from the workstation, and inbound traffic on the server host allows the college LAN subnet. Ensure local bridge port `47821` on `127.0.0.1` is free.

## 5. Proxy Issues
- **Symptom:** `requests` fails to reach the server behind a campus HTTP proxy.
- **Resolution:** Configure `NO_PROXY=127.0.0.1,localhost,<server-ip>` so local bridge and LAN server traffic bypasses external proxies.

## 6. Time Synchronization
- **Symptom:** Activity samples rejected (`400`) for future/expired timestamps.
- **Resolution:** Enable Windows Time (`w32tm /resync`) on lab PCs and the Central Server so UTC clocks stay within ±30 seconds.

## 7. Chrome Policy Problems
- **Symptom:** Extension badge shows `ERR` or managed settings do not appear.
- **Resolution:** Open `chrome://policy`, click **Reload policies**, verify `bridge_port` and `bridge_token` match `Bridge Info`, and confirm the extension ID matches the registry policy key.
