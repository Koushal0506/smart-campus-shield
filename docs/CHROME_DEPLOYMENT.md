# Chrome Enterprise Deployment Guide — Smart Campus Shield AI

---

## 1. Group Policy Overview
For production college labs, deploy the Chrome Manifest V3 extension (`agent/extension/`) using **Chrome Enterprise Group Policy** (ADMX templates) rather than manual unpacked Developer Mode.

---

## 2. Force-Installing the Extension (`ExtensionInstallForcelist`)
- **Policy Path:** `HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist`
- **Value:** `<EXTENSION_ID>;<UPDATE_URL>`
  - **Approved Chrome Web Store:** `https://clients2.google.com/service/update2/crx`
  - **Self-Hosted Internal CRX:** Package `agent/extension/` as a signed `.crx` with an internal `updates.xml` hosted on the college's internal HTTPS server.
- Force-installed extensions cannot be disabled by non-admin students in `chrome://extensions`.

---

## 3. Managed Storage Policy (`managed_schema.json`)
The extension declares `storage.managed_schema: "managed_schema.json"` with two properties:
- `bridge_port` (integer, default `47821`)
- `bridge_token` (string, matching the agent's local bridge token)

Configure via GPO or registry under:
`HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\<EXTENSION_ID>\policy` (or `HKCU` for per-user testing via `install.ps1 -ConfigureChromePolicy`).

---

## 4. Verification via `chrome://policy`
1. Open Google Chrome on the lab PC and navigate to `chrome://policy`.
2. Click **Reload policies**.
3. Confirm `ExtensionInstallForcelist` and `3rdparty/extensions/<EXTENSION_ID>/policy` appear with status **OK** and `bridge_port` / `bridge_token` populated.
4. Confirm the extension toolbar badge shows **`ON`**.
