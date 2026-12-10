# Reversible user-session Task Scheduler installer for Smart Campus Shield AI Agent
# Creates a visible logon task named "SCS Agent" in the current user's session only.
# No hidden registry entries, no stealth services.

param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$TaskName = "SCS Agent"
$AgentRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $AgentRoot ".venv\Scripts\python.exe"
$SrcDir = Join-Path $AgentRoot "src"

if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment python not found at $PythonExe. Run setup first."
}

Write-Host "This will register a VISIBLE user-session Task Scheduler task named '$TaskName' for user '$env:USERNAME'."
Write-Host "Command: $PythonExe -m scs_agent.utils.watchdog (WorkingDirectory: $SrcDir)"

if (-not $Force) {
    $confirm = Read-Host "Type YES to confirm installation"
    if ($confirm -ne "YES") {
        Write-Host "Installation cancelled."
        exit 0
    }
}

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "-m scs_agent.utils.watchdog" -WorkingDirectory $SrcDir
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Write-Host "Installed visible user-session scheduled task '$TaskName'. Use uninstall_task.ps1 to remove it."
