# User Manual — Smart Campus Shield AI

---

## 1. Roles & Dashboards
- **Super Admin (`/admin/dashboard`):** Full access to users, labs/devices, detection rules, AI training/review, timetables/OCR, incidents, commands, notifications, reports, audit logs, and settings.
- **College Admin (`/admin/dashboard`):** Manages non-super-admin users, devices, timetables, incidents, commands, and reports.
- **Faculty (`/faculty/dashboard`):** Views current/upcoming classes, lab computers in active classes, and assigned incidents; can acknowledge/resolve incidents with notes and issue permitted commands (`warn`, etc.) within active-class or assigned-incident scope.
- **Lab Administrator (`/lab/dashboard`):** Monitors assigned labs, receives fallback incident assignments when no timetable entry matches, and views scoped devices/incidents.

---

## 2. Core Workflows
1. **Register a Device:** Go to **Devices & Labs** → create a Lab → register a Device (`SCS-XXXXXXXX`). Copy the raw API key **immediately** (shown once only; stored hashed in MongoDB).
2. **Manage Timetables & OCR:** Go to **Timetables** to add manual weekly entries, upload PDF/image timetables for Tesseract OCR review, edit low-confidence cells, and explicitly **Approve** drafts.
3. **Monitor Incidents:** Open **Incidents** to inspect risk score (0–100), risk factors, timeline, and faculty assignment (`timetable -> lab_admin -> unassigned`). Transition states (`acknowledged` → `resolved` / `false_positive`) with required resolution notes.
4. **Device Control (6 Whitelisted Commands):** From a device detail page or **Commands**, issue `warn`, `kill_process` (exact non-protected executable name), `lock` (1–120 min), `unlock`, `block_domain`, or `unblock_domain`.
5. **Reports:** Open **Reports** (`/reports`) to preview 10 report types and export formula-safe **CSV** or **ReportLab PDF**.
6. **Demo Data Banner:** When demo records exist, a **`DEMO DATA PRESENT`** badge appears in the top bar, demo rows show **`DEMO`**, and reports note **`Contains demo data`**. Remove demo data anytime with `flask clear-demo`.
