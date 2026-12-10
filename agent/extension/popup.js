document.addEventListener("DOMContentLoaded", async () => {
  const data = await chrome.storage.local.get(["bridge_status", "bridge_status_detail", "bridge_last_check"]);
  const badge = document.getElementById("badge");
  const detail = document.getElementById("detail");
  const st = data.bridge_status || "ERR";
  badge.textContent = st;
  badge.className = `pill ${st === "ON" ? "on" : "err"}`;
  detail.textContent = data.bridge_status_detail || "Waiting for local agent bridge.";
});
