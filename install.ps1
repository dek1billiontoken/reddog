<#
.SYNOPSIS
  Quick installer / uninstaller for reddog on Windows.

.EXAMPLES
  .\install.ps1
  .\install.ps1 -Offline
  .\install.ps1 -Prebuilt .\reddog.exe -AddToPath
  .\install.ps1 -Uninstall -Purge
#>
[CmdletBinding()]
param(
    [string]$Dir = "",
    [string]$Prebuilt = "",
    [switch]$Offline,
    [switch]$AddToPath,
    [switch]$Uninstall,
    [switch]$Purge
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

if ([string]::IsNullOrWhiteSpace($Dir)) {
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        $Dir = Join-Path $env:USERPROFILE ".cargo\bin"
    } else {
        $Dir = Join-Path $env:LOCALAPPDATA "Programs\reddog\bin"
    }
}

$TargetExe = Join-Path $Dir "reddog.exe"

if ($Uninstall) {
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        $installed = cargo install --list 2>$null | Select-String -Pattern "^reddog\s" -Quiet
        if ($installed) {
            cargo uninstall reddog
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
    if (Test-Path $TargetExe) {
        Remove-Item -Force $TargetExe
        Write-Host "Removed $TargetExe"
    }
    if ($Purge) {
        $CacheDir = if ($env:REDDOG_INTEL_DIR) {
            $env:REDDOG_INTEL_DIR
        } elseif ($env:REDDOG_CACHE_DIR) {
            $env:REDDOG_CACHE_DIR
        } else {
            Join-Path $env:LOCALAPPDATA "reddog"
        }
        if (Test-Path $CacheDir) {
            Remove-Item -Recurse -Force $CacheDir
            Write-Host "Purged cache $CacheDir"
        }
    }
    Write-Host "reddog uninstalled."
    exit 0
}

if (-not (Test-Path $Dir)) {
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
}

if (-not [string]::IsNullOrWhiteSpace($Prebuilt)) {
    if (-not (Test-Path $Prebuilt)) {
        throw "Prebuilt binary not found: $Prebuilt"
    }
    Copy-Item -Path $Prebuilt -Destination $TargetExe -Force
    Write-Host "Installed prebuilt binary to $TargetExe"
} else {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found on PATH. Install Rust or pass -Prebuilt <path-to-reddog.exe>."
    }
    Push-Location $RepoRoot
    try {
        $args = @("build", "--release", "--locked")
        if ($Offline) { $args += "--offline" }
        & cargo @args
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
    $BuiltExe = Join-Path $RepoRoot "target\release\reddog.exe"
    if (-not (Test-Path $BuiltExe)) {
        throw "Expected release binary at $BuiltExe"
    }
    Copy-Item -Path $BuiltExe -Destination $TargetExe -Force
    Write-Host "Installed $TargetExe"
}

$pathEntries = ($env:PATH -split ";") | ForEach-Object { $_.TrimEnd("\") }
$normalizedDir = $Dir.TrimEnd("\")
if ($pathEntries -notcontains $normalizedDir) {
    if ($AddToPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $Dir } else { "$userPath;$Dir" }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:PATH = "$env:PATH;$Dir"
        Write-Host "Added $Dir to User PATH (restart new terminals if needed)."
    } else {
        Write-Warning "$Dir is not on PATH. Re-run with -AddToPath or add it manually."
    }
}

& $TargetExe --version
