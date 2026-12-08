# Make `reddog` available for an agent that has only this skill (Windows).
#   1. already installed      -> print its version and stop
#   2. GitHub release binary  -> download, verify SHA-256, install to %USERPROFILE%\.local\bin
#   3. cargo available        -> cargo install --git (builds from source)
# Never installs a Rust toolchain by itself.
$ErrorActionPreference = 'Stop'
$repo = 'dek1billiontoken/reddog'
$binDir = if ($env:REDDOG_BIN_DIR) { $env:REDDOG_BIN_DIR } else { Join-Path $env:USERPROFILE '.local\bin' }

if (Get-Command reddog -ErrorAction SilentlyContinue) { "reddog already installed: $(reddog --version)"; exit 0 }

$target = 'x86_64-pc-windows-msvc'
$base = if ($env:REDDOG_RELEASE_BASE) { $env:REDDOG_RELEASE_BASE } else { "https://github.com/$repo/releases/latest/download" }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("reddog-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
  $zip = Join-Path $tmp 'reddog.zip'
  $ok = $true
  try {
    Invoke-WebRequest "$base/reddog-$target.zip" -OutFile $zip -UseBasicParsing
    # GitHub serves .sha256 as application/octet-stream, so .Content would be
    # a byte array: save it and read it as text instead.
    $sumFile = Join-Path $tmp 'reddog.zip.sha256'
    Invoke-WebRequest "$base/reddog-$target.zip.sha256" -OutFile $sumFile -UseBasicParsing
    $want = ((Get-Content -Raw $sumFile).Trim() -split '\s+')[0]
  } catch { $ok = $false }
  if ($ok) {
    $got = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
    if ($got -ne $want.ToLower()) { throw "checksum mismatch for reddog-$target.zip; not installing" }
    Expand-Archive $zip -DestinationPath $tmp
    New-Item -ItemType Directory -Force $binDir | Out-Null
    Copy-Item (Join-Path $tmp 'reddog.exe') $binDir -Force
    "installed release binary to $binDir\reddog.exe"
    if (-not ($env:PATH -split ';' | Where-Object { $_ -eq $binDir })) { "note: add $binDir to PATH (or call $binDir\reddog.exe)" }
  } elseif ((Get-Command cargo -ErrorAction SilentlyContinue) -and (& cargo --version 2>$null)) {
    "no release binary; building from source with cargo (a few minutes)"
    cargo install --git "https://github.com/$repo" --locked reddog
  } else {
    Write-Error "reddog is not installed, no release binary was found and cargo is missing. Ask the user before installing Rust (https://rustup.rs), then run: cargo install --git https://github.com/$repo --locked reddog"
    exit 3
  }
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
