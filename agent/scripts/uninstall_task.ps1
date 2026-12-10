# Reversible uninstaller for the "SCS Agent" Task Scheduler task

param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$TaskName = "SCS Agent"

if (-not $Force) {
    $confirm = Read-Host "Type YES to remove scheduled task '$TaskName'"
    if ($confirm -ne "YES") {
        Write-Host "Uninstallation cancelled."
        exit 0
    }
}

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'."
} else {
    Write-Host "Scheduled task '$TaskName' is not installed."
}
