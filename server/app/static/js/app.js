/* Smart Campus Shield AI - Vanilla JS Utilities */

(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function showToast(message, variant) {
    var container = document.getElementById("scs-toast-container");
    if (!container || typeof bootstrap === "undefined") {
      return;
    }
    var tone = variant || "info";
    var bgClass = "text-bg-primary";
    if (tone === "danger" || tone === "error") bgClass = "text-bg-danger";
    else if (tone === "warning") bgClass = "text-bg-warning";
    else if (tone === "success") bgClass = "text-bg-success";

    var toastEl = document.createElement("div");
    toastEl.className = "toast align-items-center " + bgClass + " border-0";
    toastEl.setAttribute("role", "status");
    toastEl.setAttribute("aria-live", "polite");
    toastEl.setAttribute("aria-atomic", "true");

    var wrapper = document.createElement("div");
    wrapper.className = "d-flex";

    var body = document.createElement("div");
    body.className = "toast-body";
    body.textContent = message;

    var closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn-close btn-close-white me-2 m-auto";
    closeBtn.setAttribute("data-bs-dismiss", "toast");
    closeBtn.setAttribute("aria-label", "Close");

    wrapper.appendChild(body);
    wrapper.appendChild(closeBtn);
    toastEl.appendChild(wrapper);
    container.appendChild(toastEl);

    var instance = new bootstrap.Toast(toastEl, { delay: 5000 });
    toastEl.addEventListener("hidden.bs.toast", function () {
      toastEl.remove();
    });
    instance.show();
  }

  async function apiFetch(url, options) {
    var opts = Object.assign({ credentials: "same-origin" }, options || {});
    var method = (opts.method || "GET").toUpperCase();
    var headers = new Headers(opts.headers || {});

    if (["POST", "PUT", "PATCH", "DELETE"].indexOf(method) !== -1) {
      var token = getCsrfToken();
      if (token && !headers.has("X-CSRFToken")) {
        headers.set("X-CSRFToken", token);
      }
    }
    opts.headers = headers;

    var response = await fetch(url, opts);
    if (response.status === 401) {
      showToast("Session expired. Please sign in again.", "warning");
    } else if (response.status === 403) {
      showToast("Permission denied for this action.", "danger");
    } else if (response.status === 429) {
      showToast("Too many requests. Please wait a moment.", "warning");
    } else if (response.status >= 500) {
      showToast("Server error occurred. Try again shortly.", "danger");
    }
    return response;
  }

  function setLoading(el, isLoading) {
    if (!el) return;
    if (isLoading) {
      el.setAttribute("aria-busy", "true");
      el.classList.add("opacity-50");
    } else {
      el.removeAttribute("aria-busy");
      el.classList.remove("opacity-50");
    }
  }

  function confirmAction(config) {
    var modalEl = document.getElementById("scsConfirmModal");
    if (!modalEl || typeof bootstrap === "undefined") return;

    var titleEl = modalEl.querySelector("[data-confirm-title]");
    var bodyEl = modalEl.querySelector("[data-confirm-body]");
    var okBtn = modalEl.querySelector("[data-confirm-ok]");

    titleEl.textContent = (config && config.title) || "Confirm Action";
    bodyEl.textContent = (config && config.message) || "Are you sure you want to continue?";

    var modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    var newOkBtn = okBtn.cloneNode(true);
    okBtn.parentNode.replaceChild(newOkBtn, okBtn);

    newOkBtn.addEventListener("click", function () {
      modal.hide();
      if (config && typeof config.onConfirm === "function") {
        config.onConfirm();
      }
    });
    modal.show();
  }

  function initSidebarToggle() {
    var toggleBtn = document.getElementById("scs-sidebar-toggle");
    var sidebar = document.getElementById("scs-sidebar");
    if (!toggleBtn || !sidebar) return;

    toggleBtn.addEventListener("click", function () {
      var expanded = sidebar.classList.toggle("open");
      toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
    });

    document.addEventListener("keydown", function (evt) {
      if (evt.key === "Escape" && sidebar.classList.contains("open")) {
        sidebar.classList.remove("open");
        toggleBtn.setAttribute("aria-expanded", "false");
        toggleBtn.focus();
      }
    });
  }

  async function initDashboardCharts() {
    var incidentsCanvas = document.getElementById("chart-incidents-7d");
    var devicesCanvas = document.getElementById("chart-devices-by-lab");
    if (!incidentsCanvas && !devicesCanvas) return;
    if (typeof Chart === "undefined") return;

    try {
      var resp = await apiFetch("/api/dashboard/charts");
      if (!resp.ok) return;
      var payload = await resp.json();
      if (!payload.ok || !payload.data) return;

      var inc = payload.data.incidents_last_7_days || { labels: [], counts: [] };
      var hasIncidents = Array.isArray(inc.counts) && inc.counts.some(function (v) { return v > 0; });
      if (incidentsCanvas) {
        var incEmpty = document.getElementById("empty-incidents-7d");
        if (hasIncidents) {
          incidentsCanvas.classList.remove("d-none");
          if (incEmpty) incEmpty.classList.add("d-none");
          new Chart(incidentsCanvas.getContext("2d"), {
            type: "bar",
            data: {
              labels: inc.labels,
              datasets: [{
                label: "Incidents",
                data: inc.counts,
                backgroundColor: "#1d4ed8"
              }]
            },
            options: { responsive: true, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
          });
        } else {
          incidentsCanvas.classList.add("d-none");
          if (incEmpty) incEmpty.classList.remove("d-none");
        }
      }

      var labs = payload.data.devices_by_lab || { labels: [], counts: [] };
      var hasLabs = Array.isArray(labs.counts) && labs.counts.some(function (v) { return v > 0; });
      if (devicesCanvas) {
        var labEmpty = document.getElementById("empty-devices-by-lab");
        if (hasLabs) {
          devicesCanvas.classList.remove("d-none");
          if (labEmpty) labEmpty.classList.add("d-none");
          new Chart(devicesCanvas.getContext("2d"), {
            type: "bar",
            data: {
              labels: labs.labels,
              datasets: [{
                label: "Devices",
                data: labs.counts,
                backgroundColor: "#0369a1"
              }]
            },
            options: { responsive: true, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
          });
        } else {
          devicesCanvas.classList.add("d-none");
          if (labEmpty) labEmpty.classList.remove("d-none");
        }
      }
    } catch (_err) {
      showToast("Unable to load dashboard charts.", "warning");
    }
  }

  async function refreshLiveFeed() {
    var bodyEl = document.getElementById("live-feed-body");
    var tableEl = document.getElementById("live-feed-table");
    var emptyEl = document.getElementById("live-feed-empty");
    if (!bodyEl || !tableEl) return;

    try {
      var resp = await apiFetch("/api/dashboard/live");
      if (!resp.ok) return;
      var payload = await resp.json();
      if (!payload.ok || !payload.data) return;

      var summary = payload.data.summary || {};
      var statMap = {
        "stat-total-computers": summary.total_computers,
        "stat-online": summary.online_computers,
        "stat-offline": summary.offline_computers,
        "stat-active-incidents": summary.active_incidents,
        "stat-users-count": summary.users_count
      };
      Object.keys(statMap).forEach(function (tid) {
        if (statMap[tid] === undefined) return;
        var card = document.querySelector('[data-testid="' + tid + '"] .scs-stat-value');
        if (card) card.textContent = String(statMap[tid]);
      });

      var incidents = payload.data.incidents || [];
      while (bodyEl.firstChild) bodyEl.removeChild(bodyEl.firstChild);

      if (incidents.length === 0) {
        tableEl.classList.add("d-none");
        if (emptyEl) emptyEl.classList.remove("d-none");
        return;
      }

      tableEl.classList.remove("d-none");
      if (emptyEl) emptyEl.classList.add("d-none");

      incidents.forEach(function (inc) {
        var tr = document.createElement("tr");
        [inc.device_id, inc.lab_code, inc.category, String(inc.risk_score), inc.status, inc.assigned_to_name, inc.created_at].forEach(function (val) {
          var td = document.createElement("td");
          td.className = "small";
          td.textContent = val || "-";
          tr.appendChild(td);
        });
        bodyEl.appendChild(tr);
      });
    } catch (_err) {
      // Ignore transient polling errors silently; toast handled by apiFetch if HTTP >= 500.
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSidebarToggle();
    initDashboardCharts();
    if (document.getElementById("live-feed-body")) {
      refreshLiveFeed();
      setInterval(refreshLiveFeed, 15000);
    }
  });

  window.SCS = {
    apiFetch: apiFetch,
    showToast: showToast,
    setLoading: setLoading,
    confirmAction: confirmAction
  };
})();
