# Chrome Extension (Manifest V3) Testing & Limitations — Smart Campus Shield AI

---

## 1. Loading & Testing Locally (Same Laptop)

1. Start the Central Server (`server/run.py`) and Windows Agent (`python -m scs_agent`).
2. Right-click the agent tray icon → **Bridge Info (Testing)** to view the local port (default `47821`) and generated `bridge_token`.
3. Open Chrome and navigate to `chrome://extensions`.
4. Enable **Developer mode** (top right), click **Load unpacked**, and select:
   `d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent\extension`
5. Click **Details** → **Extension options** (clearly labelled *Testing Configuration Only*), enter the Bridge Port and Bridge Shared Token, and click **Save Testing Settings**.
6. Verify the extension toolbar badge turns **`ON`** (green). If the agent is stopped or the token is wrong, it turns **`ERR`** (red).

---

## 2. Manual Testing Checklist

- [ ] Toolbar badge displays **`ON`** when the local agent bridge is running and token matches.
- [ ] Toolbar badge displays **`ERR`** when the agent is stopped or an invalid token is entered.
- [ ] Navigating to `https://docs.python.org/3/?secret=123#top` sends `domain: "docs.python.org"` and `url: "https://docs.python.org/3/"` (check Agent Tray → **Show last sample**).
- [ ] Opening `chrome://settings` sends only `chrome://internal` (no internal path).
- [ ] Opening a local `file://` path sends only `file://local` (no local file path).
- [ ] Issuing `block_domain` from the server Web UI updates `GET /blocklist` and blocks main-frame navigation in Chrome on the next alarm/sync.

---

## 3. Incognito Behavior & Honest Limitations

- **Incognito Mode:** By default in Chrome, unpacked/installed extensions do **not** run in Incognito windows unless explicitly enabled by Chrome Enterprise policy (`ExtensionSettings` / `Allow in Incognito`) or manually toggled in `chrome://extensions` for testing.
- **Browser Scope:** This extension monitors and enforces `declarativeNetRequest` domain blocking **only inside Google Chrome** (or Chromium browsers where installed). Other browsers (Firefox, Edge without the extension), desktop applications, or raw IP connections are not covered by the extension alone.
- **Local Administrator Boundary:** Users with local Windows Administrator privileges or Chrome developer-mode access can disable or remove unpacked extensions; production lab deployments should use Chrome Enterprise Managed Storage (`managed_schema.json`) and force-install policies.
