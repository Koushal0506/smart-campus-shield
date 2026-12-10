# Windows Agent Uninstallation Guide — Smart Campus Shield AI

---

## 1. Standard Uninstall (PowerShell)

```powershell
cd d:\KOUSHAL\Study_Material\Cyber\smart-campus-shield\agent
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

---

## 2. What the Uninstaller Does
1. Prompts for explicit `YES` confirmation.
2. Stops any running `SmartCampusShieldAgent.exe` processes.
3. Unregisters the visible **`SCS Agent`** Task Scheduler task.
4. Removes the installation directory (`%LOCALAPPDATA%\Programs\SmartCampusShieldAgent` or custom `-InstallDir`).
5. Removes any Chrome Managed Storage policy keys created by `install.ps1` (marked `_scs_managed_by_installer`).
6. Prompts separately before deleting `%LOCALAPPDATA%\SmartCampusShield\Agent` (DPAPI `config.dpapi`, SQLite `queue.db`, and `logs/`). Pass `-RemoveData` to include data removal.
7. Prints a clear summary of every removed item.
