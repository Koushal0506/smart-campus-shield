# Build one-folder Windows executable with PyInstaller and generate SHA-256 build_manifest.json

$ErrorActionPreference = "Stop"
$AgentRoot = Split-Path -Parent $PSScriptRoot
$PyInstaller = Join-Path $AgentRoot ".venv\Scripts\pyinstaller.exe"
$SpecFile = Join-Path $PSScriptRoot "scs_agent.spec"
$DistDir = Join-Path $AgentRoot "dist\SmartCampusShieldAgent"
$WorkDir = Join-Path $AgentRoot "build"

if (-not (Test-Path $PyInstaller)) {
    Write-Error "PyInstaller not found at $PyInstaller. Install agent/requirements.txt first."
}

Push-Location $AgentRoot
try {
    & $PyInstaller --noconfirm --clean --distpath (Join-Path $AgentRoot "dist") --workpath $WorkDir $SpecFile
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed with exit code $LASTEXITCODE"
    }

    # Generate SHA-256 build_manifest.json for every file in the one-folder bundle.
    $files = @{}
    Get-ChildItem -Path $DistDir -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($DistDir.Length + 1).Replace("\", "/")
        if ($rel -ne "build_manifest.json") {
            $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLower()
            $files[$rel] = $hash
        }
    }

    $manifest = [ordered]@{
        product = "SmartCampusShieldAgent"
        version = "0.1.0-phase22"
        build_mode = "one-folder"
        generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        file_count = $files.Count
        files = $files
    }
    $manifestPath = Join-Path $DistDir "build_manifest.json"
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8
    Write-Host "Build complete: $DistDir (files=$($files.Count), manifest=$manifestPath)"
} finally {
    Pop-Location
}
