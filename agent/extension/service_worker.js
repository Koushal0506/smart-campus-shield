// Smart Campus Shield AI — Chrome MV3 Service Worker
// Sends ONLY sanitized URL, domain, event_type, and UTC timestamp to 127.0.0.1.
// Never reads page content, cookies, forms, passwords, or browser history.

const ALARM_NAME = "scs_bridge_health";
let lastBlocklistSyncMs = 0;

async function maybeQuickSyncBlocklist() {
  const now = Date.now();
  if (now - lastBlocklistSyncMs >= 3000) {
    lastBlocklistSyncMs = now;
    await syncBlocklistAndHealth();
  }
}

async function getBridgeConfig() {
  let managed = {};
  try {
    managed = await chrome.storage.managed.get(["bridge_port", "bridge_token"]);
  } catch (_) {
    // Managed storage may not be configured in unpacked local testing.
  }
  const local = await chrome.storage.local.get(["bridge_port", "bridge_token"]);
  const port = Number(managed.bridge_port || local.bridge_port || 47821);
  const token = String(managed.bridge_token || local.bridge_token || "").trim();
  return { port, token };
}

function sanitizeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { domain: null, url: null };
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "chrome:") {
      return { domain: "chrome.internal", url: "chrome://internal" };
    }
    if (parsed.protocol === "file:") {
      return { domain: "local-file", url: "file://local" };
    }
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      // Strip query string and fragment before leaving the browser.
      const cleanUrl = `${parsed.protocol}//${parsed.host}${parsed.pathname || "/"}`;
      return { domain: parsed.hostname.toLowerCase(), url: cleanUrl };
    }
  } catch (_) {
    return { domain: null, url: null };
  }
  return { domain: null, url: null };
}

async function setBadgeStatus(isOk, detailText) {
  await chrome.action.setBadgeText({ text: isOk ? "ON" : "ERR" });
  await chrome.action.setBadgeBackgroundColor({ color: isOk ? "#16a34a" : "#dc2626" });
  await chrome.storage.local.set({
    bridge_status: isOk ? "ON" : "ERR",
    bridge_status_detail: detailText,
    bridge_last_check: new Date().toISOString()
  });
}

async function postBrowserEvent(eventType, rawUrl) {
  const { port, token } = await getBridgeConfig();
  if (!token) {
    await setBadgeStatus(false, "Bridge token not configured");
    return;
  }

  const { domain, url } = sanitizeUrl(rawUrl);
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/browser-event`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Bridge-Token": token
      },
      body: JSON.stringify({
        event_type: eventType,
        url: url,
        domain: domain,
        timestamp: new Date().toISOString()
      })
    });
    if (resp.ok) {
      await setBadgeStatus(true, "Connected to local agent");
    } else {
      await setBadgeStatus(false, `Bridge returned HTTP ${resp.status}`);
    }
  } catch (_) {
    await setBadgeStatus(false, "Local agent bridge unreachable");
  }
}

async function syncBlocklistAndHealth() {
  const { port, token } = await getBridgeConfig();
  if (!token) {
    await setBadgeStatus(false, "Bridge token not configured");
    return;
  }
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/blocklist`, {
      method: "GET",
      headers: { "X-Bridge-Token": token }
    });
    if (!resp.ok) {
      await setBadgeStatus(false, `Bridge returned HTTP ${resp.status}`);
      return;
    }
    const data = await resp.json();
    const rawDomains = Array.isArray(data.domains) ? data.domains : [];
    const maxRules = Math.min(500, chrome.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES || 500);
    const uniqueDomains = [...new Set(
      rawDomains.map((d) => String(d || "").trim().toLowerCase()).filter(Boolean)
    )].sort().slice(0, maxRules);

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const existingDomains = existing
      .map((r) => (r.condition && Array.isArray(r.condition.requestDomains) ? r.condition.requestDomains[0] : ""))
      .filter(Boolean)
      .sort();

    // Idempotent update: skip updateDynamicRules if the exact domain set already matches.
    const unchanged =
      existingDomains.length === uniqueDomains.length &&
      existingDomains.every((d, i) => d === uniqueDomains[i]);

    if (!unchanged) {
      const removeRuleIds = existing.map((r) => r.id);
      const redirectRules = uniqueDomains.map((dom, idx) => ({
        id: idx + 1,
        priority: 1,
        action: {
          type: "redirect",
          redirect: { extensionPath: `/blocked.html?domain=${encodeURIComponent(dom)}` }
        },
        condition: {
          // requestDomains matches exact domain + subdomains, never lookalike domains.
          requestDomains: [dom],
          resourceTypes: ["main_frame"]
        }
      }));
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: redirectRules });
      } catch (_) {
        // Chrome MV3 requires broad host_permissions for DNR redirect; fall back to network block.
        const blockRules = uniqueDomains.map((dom, idx) => ({
          id: idx + 1,
          priority: 1,
          action: { type: "block" },
          condition: {
            requestDomains: [dom],
            resourceTypes: ["main_frame"]
          }
        }));
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: blockRules });
      }
    }
    await setBadgeStatus(true, `Connected (${uniqueDomains.length} blocked domain(s))`);
  } catch (_) {
    await setBadgeStatus(false, "Local agent bridge unreachable");
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 });
  syncBlocklistAndHealth();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 });
  syncBlocklistAndHealth();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) {
    syncBlocklistAndHealth();
  }
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    await postBrowserEvent("tab_activated", tab.url || null);
    await maybeQuickSyncBlocklist();
  } catch (_) {
    // Tab may have closed before inspection.
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (tab.active && (changeInfo.url || changeInfo.status === "complete")) {
    await postBrowserEvent("tab_updated", changeInfo.url || tab.url || null);
    await maybeQuickSyncBlocklist();
  }
});

chrome.tabs.onRemoved.addListener(async () => {
  await postBrowserEvent("tab_removed", null);
});

chrome.windows.onFocusChanged.addListener(async (windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE) {
    return;
  }
  try {
    const tabs = await chrome.tabs.query({ active: true, windowId });
    const activeUrl = tabs.length > 0 ? tabs[0].url || null : null;
    await postBrowserEvent("window_focus", activeUrl);
    await maybeQuickSyncBlocklist();
  } catch (_) {
    // Ignore transient window lookup errors.
  }
});
