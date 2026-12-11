// Smart Campus Shield AI — Chrome MV3 Service Worker
// Sends ONLY sanitized URL, domain, event_type, and UTC timestamp to 127.0.0.1.
// Never reads page content, cookies, forms, passwords, or browser history.

const ALARM_NAME = "scs_bridge_health";
let lastBlocklistSyncMs = 0;
let cachedBlockedDomains = [];
const tabDomainMap = new Map();
const activeCloseIds = new Set();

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

let lastSentKey = "";
let lastSentAtMs = 0;

async function postBrowserEvent(eventType, rawUrl, tabId = null, pageTitle = "") {
  const { port, token } = await getBridgeConfig();
  if (!token) {
    await setBadgeStatus(false, "Bridge token not configured");
    return;
  }

  const { domain, url } = sanitizeUrl(rawUrl);
  const dedupeKey = `${eventType}|${tabId}|${url || ""}`;
  const nowMs = Date.now();
  if (eventType === "tab_updated" && dedupeKey === lastSentKey && (nowMs - lastSentAtMs) < 2000) {
    return;
  }
  lastSentKey = dedupeKey;
  lastSentAtMs = nowMs;

  if (tabId !== null) {
    if (eventType === "tab_removed") {
      tabDomainMap.delete(tabId);
    } else if (domain) {
      tabDomainMap.set(tabId, domain);
    }
  }
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/browser-event`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Bridge-Token": token
      },
      body: JSON.stringify({
        event_type: eventType,
        tab_id: tabId,
        url: url,
        domain: domain,
        title: String(pageTitle || "").slice(0, 200),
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
    cachedBlockedDomains = uniqueDomains;
    await chrome.storage.local.set({ blocked_domains: uniqueDomains });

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
    try {
      const activeTabs = await chrome.tabs.query({ active: true, currentWindow: true });
      for (const at of activeTabs) {
        if (at && at.url) {
          await enforceBlockedTab(at.id, at.url);
        }
      }
    } catch (_) {}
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
    pollTabActions();
  }
});

function domainMatches(tabDomain, targetDomain) {
  if (!tabDomain || !targetDomain) return false;
  return tabDomain === targetDomain || tabDomain.endsWith(`.${targetDomain}`);
}

async function getBlockedDomains() {
  if (cachedBlockedDomains.length > 0) return cachedBlockedDomains;
  const stored = await chrome.storage.local.get(["blocked_domains"]);
  if (Array.isArray(stored.blocked_domains)) {
    cachedBlockedDomains = stored.blocked_domains;
  }
  return cachedBlockedDomains;
}

async function enforceBlockedTab(tabId, rawUrl) {
  if (typeof tabId !== "number" || !rawUrl) return false;
  if (rawUrl.startsWith(chrome.runtime.getURL(""))) return false;
  const { domain } = sanitizeUrl(rawUrl);
  if (!domain) return false;
  const blocked = await getBlockedDomains();
  const matched = blocked.find((dom) => domainMatches(domain, dom));
  if (!matched) return false;
  try {
    await chrome.tabs.update(tabId, {
      url: chrome.runtime.getURL(`/blocked.html?domain=${encodeURIComponent(matched)}`)
    });
    return true;
  } catch (_) {
    return false;
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "sync_now") {
    syncBlocklistAndHealth().then(() => sendResponse({ ok: true })).catch(() => sendResponse({ ok: false }));
    return true;
  }
});

async function reportTabActionResult(port, token, commandId, status, closedTabId, detail) {
  try {
    await fetch(`http://127.0.0.1:${port}/tab-actions/${encodeURIComponent(commandId)}/result`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Bridge-Token": token
      },
      body: JSON.stringify({ status, closed_tab_id: closedTabId, detail })
    });
  } catch (_) {
    // Ignore transient bridge failure while reporting.
  }
}

async function handleCloseTabAction(port, token, action) {
  const cmdId = action.command_id;
  if (!cmdId || activeCloseIds.has(cmdId)) return;
  activeCloseIds.add(cmdId);
  try {
    const targetDomain = String(action.domain || "").trim().toLowerCase();
    const allTabs = await chrome.tabs.query({});
    const matchingTabs = allTabs.filter((t) => {
      const { domain } = sanitizeUrl(t.url || "");
      return domainMatches(domain, targetDomain);
    });

    let targets = matchingTabs;
    if (action.tab_id && matchingTabs.some((t) => t.id === action.tab_id)) {
      targets = matchingTabs.filter((t) => t.id === action.tab_id);
    }

    if (targets.length === 0) {
      await reportTabActionResult(port, token, cmdId, "failed", null, `No matching open tab found for ${targetDomain}.`);
      return;
    }

    const targetIds = targets.map((t) => t.id).filter((id) => typeof id === "number");
    if (action.warn_before_close) {
      const noticeUrl = chrome.runtime.getURL(`/blocked.html?domain=${encodeURIComponent(targetDomain)}&notice=closed`);
      for (const tid of targetIds) {
        try { await chrome.tabs.update(tid, { url: noticeUrl }); } catch (_) {}
      }
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }

    await chrome.tabs.remove(targetIds);
    for (const tid of targetIds) {
      tabDomainMap.delete(tid);
    }
    await reportTabActionResult(
      port,
      token,
      cmdId,
      "done",
      targetIds[0] || null,
      `Closed ${targetIds.length} matching tab(s) for ${targetDomain} by college lab policy.`
    );
  } catch (err) {
    await reportTabActionResult(port, token, cmdId, "failed", null, `Tab closure error: ${err && err.message ? err.message : "unknown"}`);
  } finally {
    activeCloseIds.delete(cmdId);
  }
}

async function pollTabActions() {
  const { port, token } = await getBridgeConfig();
  if (!token) return;
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/tab-actions`, {
      method: "GET",
      headers: { "X-Bridge-Token": token }
    });
    if (!resp.ok) return;
    const data = await resp.json();
    const actions = Array.isArray(data.actions) ? data.actions : [];
    for (const action of actions) {
      await handleCloseTabAction(port, token, action);
    }
  } catch (_) {
    // Bridge unreachable.
  }
}

setInterval(pollTabActions, 2000);

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    await maybeQuickSyncBlocklist();
    await enforceBlockedTab(activeInfo.tabId, tab.url || null);
    await postBrowserEvent("tab_activated", tab.url || null, activeInfo.tabId, tab.title || "");
    await pollTabActions();
  } catch (_) {
    // Tab may have closed before inspection.
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || tab.url || null;
  if (changeInfo.url || (tab.active && changeInfo.status === "complete")) {
    await maybeQuickSyncBlocklist();
    await enforceBlockedTab(tabId, candidateUrl);
  }
  if (tab.active && (changeInfo.url || changeInfo.status === "complete")) {
    await postBrowserEvent("tab_updated", candidateUrl, tabId, tab.title || "");
    await pollTabActions();
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  await postBrowserEvent("tab_removed", null, tabId);
});

chrome.windows.onFocusChanged.addListener(async (windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE) {
    return;
  }
  try {
    const tabs = await chrome.tabs.query({ active: true, windowId });
    const activeTab = tabs.length > 0 ? tabs[0] : null;
    await postBrowserEvent("window_focus", activeTab ? activeTab.url || null : null, activeTab ? activeTab.id : null);
    await maybeQuickSyncBlocklist();
    await pollTabActions();
  } catch (_) {
    // Ignore transient window lookup errors.
  }
});
