<#
.SYNOPSIS
  reddog installer for Windows.

.DESCRIPTION
  By default downloads the prebuilt reddog.exe from the GitHub release,
  checks its SHA-256 and installs it for the current user (no admin).

  One line (options through environment variables):
    irm https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.ps1 | iex
    $env:REDDOG_VERSION = 'v0.1.1'; irm .../install.ps1 | iex

  From a checkout or a downloaded copy:
    .\install.ps1
    .\install.ps1 -Version v0.1.1 -Dir C:\tools\reddog
    .\install.ps1 -Prebuilt .\reddog.exe      # air-gapped machine
    .\install.ps1 -FromSource                 # build with cargo
    .\install.ps1 -Uninstall -Purge
#>
[CmdletBinding()]
param(
    [string]$Version = $(if ($env:REDDOG_VERSION) { $env:REDDOG_VERSION } else { "latest" }),
    [string]$Dir = $env:REDDOG_INSTALL_DIR,
    [string]$Prebuilt = "",
    [switch]$FromSource,
    [switch]$Offline,
    [switch]$NoPathUpdate,
    [switch]$Uninstall,
    [switch]$Purge,
    # Kept for older instructions: PATH is now updated by default.
    [switch]$AddToPath
)

$ErrorActionPreference = "Stop"
$Repo = "dek1billiontoken/reddog"
$DirGiven = -not [string]::IsNullOrWhiteSpace($Dir)
if (-not $DirGiven) { $Dir = Join-Path $env:LOCALAPPDATA "Programs\reddog\bin" }
$TargetExe = Join-Path $Dir "reddog.exe"

function Add-UserPath([string]$PathDir) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @($userPath -split ";" | Where-Object { $_ } | ForEach-Object { $_.TrimEnd("\") })
    if ($entries -notcontains $PathDir.TrimEnd("\")) {
        $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $PathDir } else { "$userPath;$PathDir" }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "added $PathDir to your user PATH (new terminals pick it up)"
    }
    if (-not (($env:PATH -split ";") -contains $PathDir)) { $env:PATH = "$env:PATH;$PathDir" }
}

function Remove-UserPath([string]$PathDir) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { return }
    $kept = @($userPath -split ";" | Where-Object { $_ -and $_.TrimEnd("\") -ne $PathDir.TrimEnd("\") })
    [Environment]::SetEnvironmentVariable("Path", ($kept -join ";"), "User")
}

function Install-File([string]$Source) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $tmpExe = "$TargetExe.tmp"
    Copy-Item -Path $Source -Destination $tmpExe -Force
    Move-Item -Path $tmpExe -Destination $TargetExe -Force
}

# ---------------------------------------------------------------- uninstall
if ($Uninstall) {
    $bins = @($TargetExe)
    if (-not $DirGiven) { $bins += (Join-Path $env:USERPROFILE ".cargo\bin\reddog.exe") }
    $removed = $false
    foreach ($b in $bins) {
        if (Test-Path $b) { Remove-Item -Force $b; Write-Host "removed $b"; $removed = $true }
    }
    if (-not $removed) { Write-Host "reddog was not found in $Dir" }
    if (-not $DirGiven) { Remove-UserPath $Dir }
    if ($Purge) {
        $cache = if ($env:REDDOG_INTEL_DIR) { $env:REDDOG_INTEL_DIR }
                 elseif ($env:REDDOG_CACHE_DIR) { $env:REDDOG_CACHE_DIR }
                 else { Join-Path $env:LOCALAPPDATA "reddog" }
        if (Test-Path $cache) { Remove-Item -Recurse -Force $cache; Write-Host "purged $cache" }
    }
    return
}

# ----------------------------------------------------------------- prebuilt
if ($Prebuilt) {
    if (-not (Test-Path $Prebuilt)) { throw "prebuilt binary not found: $Prebuilt" }
    Install-File $Prebuilt
    Write-Host "installed $Prebuilt to $TargetExe"
}
# -------------------------------------------------------------- from source
elseif ($FromSource) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found: install Rust (https://rustup.rs) or drop -FromSource"
    }
    $here = if ($PSScriptRoot) { $PSScriptRoot } else { "" }
    $manifest = if ($here) { Join-Path $here "Cargo.toml" } else { "" }
    if ($manifest -and (Test-Path $manifest) -and (Select-String -Path $manifest -Pattern '^name = "reddog"' -Quiet)) {
        Write-Host "building reddog from $here"
        $cargoArgs = @("build", "--release", "--locked")
        if ($Offline) { $cargoArgs += "--offline" }
        Push-Location $here
        try { & cargo @cargoArgs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } } finally { Pop-Location }
        Install-File (Join-Path $here "target\release\reddog.exe")
    } else {
        if ($Offline) { throw "-Offline needs a reddog checkout to build from" }
        Write-Host "building reddog with cargo install (a few minutes)"
        $root = Split-Path -Parent $Dir
        $cargoArgs = @("install", "--locked", "--root", $root, "--git", "https://github.com/$Repo")
        if ($Version -ne "latest") { $cargoArgs += @("--tag", $Version) }
        & cargo @cargoArgs reddog
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if (-not (Test-Path $TargetExe)) { throw "cargo installed into $root\bin, not $Dir; pass -Dir ending in \bin" }
    }
    Write-Host "installed $TargetExe"
}
# ----------------------------------------------------------------- release
else {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($arch -ne "AMD64") {
        throw "no prebuilt binary for Windows $arch yet; use -FromSource"
    }
    $target = "x86_64-pc-windows-msvc"
    $base = if ($env:REDDOG_RELEASE_BASE) { $env:REDDOG_RELEASE_BASE }
            elseif ($Version -eq "latest") { "https://github.com/$Repo/releases/latest/download" }
            else { "https://github.com/$Repo/releases/download/$Version" }
    $asset = "reddog-$target.zip"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("reddog-install-" + [guid]::NewGuid())
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        Write-Host "downloading $asset ($Version)"
        $zip = Join-Path $tmp $asset
        $sumFile = "$zip.sha256"
        $ProgressPreference = "SilentlyContinue"
        Invoke-WebRequest "$base/$asset" -OutFile $zip -UseBasicParsing
        # Saved to a file: GitHub serves .sha256 as octet-stream, so .Content
        # would be bytes, not text.
        Invoke-WebRequest "$base/$asset.sha256" -OutFile $sumFile -UseBasicParsing
        $want = ((Get-Content -Raw $sumFile).Trim() -split '\s+')[0].ToLower()
        $got = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
        if (-not $want -or $got -ne $want) {
            throw "checksum mismatch for $asset (expected $want, got $got); not installing"
        }
        Expand-Archive $zip -DestinationPath $tmp -Force
        Install-File (Join-Path $tmp "reddog.exe")
        Write-Host "installed $TargetExe (sha256 verified)"
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}

if (-not $NoPathUpdate) { Add-UserPath $Dir }
& $TargetExe --version
