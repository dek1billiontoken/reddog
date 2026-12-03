<#
.SYNOPSIS
  Quick uninstaller for reddog on Windows.

.EXAMPLES
  .\uninstall.ps1
  .\uninstall.ps1 -Purge
  .\uninstall.ps1 -Dir C:\tools\reddog
#>
[CmdletBinding()]
param(
    [string]$Dir = "",
    [switch]$Purge
)

$ErrorActionPreference = "Stop"
$Installer = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "install.ps1"
$params = @{ Uninstall = $true }
if (-not [string]::IsNullOrWhiteSpace($Dir)) { $params.Dir = $Dir }
if ($Purge) { $params.Purge = $true }
& $Installer @params
exit $LASTEXITCODE
