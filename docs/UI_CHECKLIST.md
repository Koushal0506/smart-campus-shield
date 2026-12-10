# UI Verification Checklist — Smart Campus Shield AI

This checklist documents all web pages, UI states, accessibility checks, and target responsive viewports introduced in Phase 4.

---

## 1. Pages & States

| Page / Route | Roles | Loading State | Empty State | Error State |
| :--- | :--- | :--- | :--- | :--- |
| `/login` | Public | Browser submit | N/A | Invalid credentials / validation alert |
| `/change-password` | All authenticated | Browser submit | N/A | Policy mismatch / wrong current password alert |
| `/admin/dashboard` | `super_admin`, `college_admin` | `SCS.setLoading()` / hidden canvas before fetch | Real `0` stat cards; Chart.js empty-state cards | Toast on 401/403/429/500 fetch failure |
| `/faculty/dashboard` | `faculty` | N/A (server-rendered shell) | Explicit empty states for My Classes, Live Lab Computers, Alerts | Standard HTTP error page |
| `/lab/dashboard` | `lab_admin` | N/A (server-rendered shell) | Explicit empty states for My Classes, Live Lab Computers, Alerts | Standard HTTP error page |
| `/admin/users` | `super_admin`, `college_admin` | Browser submit | Table renders real users | Validation alert / 403 error page |
| Error pages (400/403/404/500) | All | N/A | N/A | Clean card with return link |

---

## 2. Responsive Viewport Targets

- **`360px` (Mobile):** Topbar shows `Menu` toggle button; sidebar slides in/out; `Escape` closes sidebar and returns focus; tables scroll horizontally via `.table-responsive`.
- **`768px` (Tablet):** 2-column stat card grid; collapsible sidebar; form controls stack cleanly.
- **`1366px` (Desktop):** Persistent 256px left sidebar; 5-column stat card row on Admin Dashboard; side-by-side Chart.js cards.

---

## 3. Accessibility & Offline Checks

- All form inputs have explicit `<label>` elements (or `.visually-hidden` labels in inline table forms).
- Visible `:focus-visible` outlines on all links, buttons, and inputs.
- `aria-live="polite"` toast container for non-blocking notifications.
- Local vendored assets under `server/app/static/vendor/` (no external CDN dependency).
