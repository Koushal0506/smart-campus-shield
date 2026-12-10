# Reversible user-session installer for Smart Campus Shield AI Windows Agent
# Safe to re-run (idempotent). Requires explicit confirmation unless -Force is passed.

param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\SmartCampusShieldAgent"),
    [switch]$ConfigureChromePolicy,
    [string]$ExtensionId = "",
    [int]$BridgePort = 47821,
    [string]$BridgeToken = "",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$AgentRoot = Split-Path -Parent $PSScriptRoot
$SourceDist = Join-Path $AgentRoot "dist\SmartCampusShieldAgent"
$TaskName = "SCS Agent"
$AppDataDir = Join-Path $env:LOCALAPPDATA "SmartCampusShield\Agent"
$LogsDir = Join-Path $AppDataDir "logs"

if (-not (Test-Path (Join-Path $SourceDist "SmartCampusShieldAgent.exe"))) {
    Write-Error "Built agent not found at $SourceDist. Run .\scripts\build.ps1 first."
}

Write-Host "=== Smart Campus Shield AI Agent Installer ==="
Write-Host "Install Directory : $InstallDir"
Write-Host "Config/Data Dir   : $AppDataDir"
Write-Host "Scheduled Task    : $TaskName (User-session AtLogOn for $env:USERNAME)"
if ($ConfigureChromePolicy) {
    Write-Host "Chrome Policy     : HKCU:\Software\Policies\Google\Chrome\3rdparty\extensions\$ExtensionId\policy"
}

if (-not $Force) {
    $confirm = Read-Host "Type YES to confirm installation"
    if ($confirm -ne "YES") {
        Write-Host "Installation cancelled."
        exit 0
    }
}

# 1. Stop any running packaged agent before updating files.
Get-Process -Name "SmartCampusShieldAgent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

# 2. Copy one-folder bundle to InstallDir.
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path (Join-Path $SourceDist "*") -Destination $InstallDir -Recurse -Force

# 3. Ensure per-user config & logs directories exist.
New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null

# 4. Register visible user-session Task Scheduler task (no hidden services or registry Run keys).
$ExePath = Join-Path $InstallDir "SmartCampusShieldAgent.exe"
$Action = New-ScheduledTaskAction -Execute $ExePath -Argument "--watchdog" -WorkingDirectory $InstallDir
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null

# 5. Optional Chrome Enterprise Managed Storage policy configuration.
if ($ConfigureChromePolicy) {
    if (-not $ExtensionId -or -not $BridgeToken) {
        Write-Warning "Skipping Chrome policy: -ExtensionId and -BridgeToken are required with -ConfigureChromePolicy."
    } else {
        $PolicyPath = "HKCU:\Software\Policies\Google\Chrome\3rdparty\extensions\$ExtensionId\policy"
        New-Item -Path $PolicyPath -Force | Out-Null
        New-ItemProperty -Path $PolicyPath -Name "bridge_port" -Value $BridgePort -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $PolicyPath -Name "bridge_token" -Value $BridgeToken -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $PolicyPath -Name "_scs_managed_by_installer" -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Host "Configured Chrome Managed Storage policy at $PolicyPath"
    }
}

Write-Host "Installation complete. Run '$ExePath' to complete first-run setup & consent."
