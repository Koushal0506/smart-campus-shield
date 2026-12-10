# Future College Lab Rollout Guide — Smart Campus Shield AI

*(Documentation for future multi-PC institutional rollout; current development and demonstration use a single laptop.)*

---

## 1. Written Authorization Checklist
- [ ] Written approval signed by Head of Department / Principal authorizing monitoring on college-owned lab hardware only.
- [ ] Visible physical/digital consent notice approved for display on lab workstations.
- [ ] Central Server deployed with HTTPS/TLS, strong `SECRET_KEY`, `SESSION_COOKIE_SECURE=True`, and MongoDB backups enabled.

---

## 2. Pilot Rollout (2–3 Authorized PCs)
1. Select 2–3 non-critical lab PCs in one lab.
2. Verify server reachability (`GET /api/health`) over the college LAN or HTTPS reverse proxy.
3. Confirm `tools/agent_simulator.py` and the packaged `SmartCampusShieldAgent.exe` report heartbeats, activity, and commands cleanly.

---

## 3. Device Registration & Unique Credentials
- **Unique `device_id` per Computer:** Register each physical workstation separately in **Devices & Labs** (`/devices`) so each PC receives its own permanent `SCS-XXXXXXXX` ID. Never clone `config.dpapi` across PCs.
- **Secure API Key Delivery:** Copy the one-time raw API key directly during on-site setup into the agent's first-run setup window (which immediately encrypts it with that PC's Windows DPAPI user key). Never email or commit raw API keys.

---

## 4. Upgrade & Rollback Procedure
- **Upgrade:** Build the new `dist/SmartCampusShieldAgent/` bundle, verify `build_manifest.json` hashes, and re-run `install.ps1` (preserves `%LOCALAPPDATA%\SmartCampusShield\Agent\config.dpapi` and `queue.db`).
- **Rollback:** Stop `SmartCampusShieldAgent.exe`, re-run `install.ps1` from the previous release folder, or run `uninstall.ps1` to remove the agent cleanly.
