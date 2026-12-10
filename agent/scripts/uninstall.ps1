# Reversible uninstaller for Smart Campus Shield AI Windows Agent

param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\SmartCampusShieldAgent"),
    [switch]$RemoveData,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$TaskName = "SCS Agent"
$AppDataDir = Join-Path $env:LOCALAPPDATA "SmartCampusShield\Agent"
$RemovedItems = @()

if (-not $Force) {
    $confirm = Read-Host "Type YES to uninstall Smart Campus Shield AI Agent from $InstallDir"
    if ($confirm -ne "YES") {
        Write-Host "Uninstallation cancelled."
        exit 0
    }
}

# 1. Stop running agent processes.
$procs = Get-Process -Name "SmartCampusShieldAgent" -ErrorAction SilentlyContinue
if ($procs) {
    $procs | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    $RemovedItems += "Stopped running SmartCampusShieldAgent process(es)"
}

# 2. Remove Task Scheduler task.
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    $RemovedItems += "Removed scheduled task '$TaskName'"
}

# 3. Remove installed application directory.
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
    $RemovedItems += "Removed installation directory '$InstallDir'"
}

# 4. Remove Chrome policy entries created by the installer.
$Chrome3rdParty = "HKCU:\Software\Policies\Google\Chrome\3rdparty\extensions"
if (Test-Path $Chrome3rdParty) {
    Get-ChildItem -Path $Chrome3rdParty -ErrorAction SilentlyContinue | ForEach-Object {
        $pol = Join-Path $_.PSPath "policy"
        if (Test-Path $pol) {
            $marker = Get-ItemProperty -Path $pol -Name "_scs_managed_by_installer" -ErrorAction SilentlyContinue
            if ($marker) {
                Remove-Item -Path $_.PSPath -Recurse -Force
                $RemovedItems += "Removed Chrome policy entry '$($_.PSChildName)'"
            }
        }
    }
}

# 5. Optionally remove configuration, DPAPI secrets, and offline queue after confirmation.
if (Test-Path $AppDataDir) {
    $doRemoveData = $RemoveData.IsPresent
    if (-not $doRemoveData -and -not $Force) {
        $ans = Read-Host "Also delete configuration, logs, and offline queue at $AppDataDir? (Type YES to delete)"
        $doRemoveData = ($ans -eq "YES")
    }
    if ($doRemoveData) {
        Remove-Item -Path $AppDataDir -Recurse -Force
        $RemovedItems += "Removed user data directory '$AppDataDir'"
    }
}

Write-Host "=== Uninstall Summary ==="
if ($RemovedItems.Count -eq 0) {
    Write-Host "Nothing to remove (agent was not installed)."
} else {
    $RemovedItems | ForEach-Object { Write-Host " - $_" }
}
