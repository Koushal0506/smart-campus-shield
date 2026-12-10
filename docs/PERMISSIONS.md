# Role-Based Access Control (RBAC) Matrix — Smart Campus Shield AI

This document defines the finalized permission matrix for the four server roles (`super_admin`, `college_admin`, `faculty`, `lab_admin`), implemented in `server/app/security/permissions.py`.

---

## 1. Roles Overview

| Role | Scope & Responsibility |
| :--- | :--- |
| **`super_admin`** | Full platform administration, system settings, audit logs, and all lab operations. |
| **`college_admin`** | Campus-wide oversight of labs, devices, incidents, timetables, and non-super-admin users. |
| **`faculty`** | Classroom-level visibility and intervention for assigned labs/scheduled slots only. |
| **`lab_admin`** | Lab hardware management, device onboarding, timetable management, and domain blocking in assigned labs. |

---

## 2. Finalized Permission Matrix

| Permission | `super_admin` | `college_admin` | `faculty` | `lab_admin` |
| :--- | :---: | :---: | :---: | :---: |
| `users.manage` | Yes | Yes *(cannot create/edit `super_admin`)* | No | No |
| `devices.manage` | Yes | Yes | No | Yes |
| `devices.view` | Yes | Yes | Yes | Yes |
| `incidents.view_all` | Yes | Yes | No | No |
| `incidents.view_assigned` | Yes | No *(uses `view_all`)* | Yes | Yes |
| `timetable.manage` | Yes | Yes | No | Yes |
| `reports.view` | Yes | Yes | Yes | Yes |
| `commands.warn` | Yes | Yes | Yes | Yes |
| `commands.kill_process` | Yes | Yes | Yes | Yes |
| `commands.lock` | Yes | Yes | Yes | Yes |
| `commands.unlock` | Yes | Yes | Yes | Yes |
| `commands.block_domain` | Yes | Yes | No | Yes |
| `commands.unblock_domain` | Yes | Yes | No | Yes |
| `audit.view` | Yes | Yes | No | No |
| `settings.manage` | Yes | No | No | No |

*Note: Row-level lab/slot scoping for `faculty` and `lab_admin` is enforced at the service layer in Phases 11 and 14.*
