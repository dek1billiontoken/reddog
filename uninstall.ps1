<#
.SYNOPSIS
  Remove reddog on Windows.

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
$params = @{ Uninstall = $true }
if ($Dir) { $params.Dir = $Dir }
if ($Purge) { $params.Purge = $true }
$local = if ($PSScriptRoot) { Join-Path $PSScriptRoot "install.ps1" } else { "" }
if ($local -and (Test-Path $local)) {
    & $local @params
} else {
    $script = Invoke-RestMethod "https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.ps1"
    & ([scriptblock]::Create($script)) @params
}
