document.addEventListener("DOMContentLoaded", async () => {
  const portInput = document.getElementById("bridge-port");
  const tokenInput = document.getElementById("bridge-token");
  const statusEl = document.getElementById("status");

  const stored = await chrome.storage.local.get(["bridge_port", "bridge_token"]);
  if (stored.bridge_port) portInput.value = stored.bridge_port;
  if (stored.bridge_token) tokenInput.value = stored.bridge_token;

  document.getElementById("save-btn").addEventListener("click", async () => {
    const port = Number(portInput.value);
    const token = tokenInput.value.trim();
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      statusEl.style.color = "#b91c1c";
      statusEl.textContent = "Port must be between 1024 and 65535.";
      return;
    }
    if (token.length < 16) {
      statusEl.style.color = "#b91c1c";
      statusEl.textContent = "Bridge token must be at least 16 characters.";
      return;
    }
    await chrome.storage.local.set({ bridge_port: port, bridge_token: token });
    try {
      await chrome.runtime.sendMessage({ type: "sync_now" });
    } catch (_) {
      // Service worker will sync on next tab event or alarm.
    }
    statusEl.style.color = "#15803d";
    statusEl.textContent = "Settings saved and synced with local agent bridge.";
  });
});
