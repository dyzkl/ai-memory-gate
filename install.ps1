<#
.SYNOPSIS
  memory-gate unified thin installer (R6-C): one entry for host / client / upgrade / uninstall / status.

.DESCRIPTION
  Thin wrapper around scripts\mg.py (which is also published as `uvx ai-memory-gate` /
  `pip install .`). Package integrity is checked via `scripts\mg_pack.py check` first.
  For one-click Desktop/Windows MCP install, use dist\ai-memory-gate-<version>.mcpb (MCPB 0.3).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode host -Service -Transport http
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode client -HostName "dengy@192.168.1.167"
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode upgrade
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode uninstall
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode status
#>
param(
    [ValidateSet('auto', 'host', 'client', 'upgrade', 'uninstall', 'status', 'pack')]
    [string]$Mode = 'auto',
    [string]$HostName = 'dengy@192.168.1.167',
    [string]$Key = '',
    [switch]$Service,
    [ValidateSet('gateway', 'http')]
    [string]$Transport = 'gateway',
    [switch]$SkipVerify,
    [switch]$RemoveShimOnly
)
$ErrorActionPreference = 'Stop'
$SkillDir = $PSScriptRoot
$mg = Join-Path $SkillDir 'scripts\mg.py'
$pack = Join-Path $SkillDir 'scripts\mg_pack.py'
if (-not (Test-Path $mg)) { Write-Host 'E_INSTALL missing scripts\mg.py'; exit 1 }
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { Write-Host 'E_INSTALL python not found on PATH'; exit 1 }

if ($Mode -eq 'auto') {
    $acc = Join-Path $env:USERPROFILE '.ai-memory-gate\access.json'
    if (Test-Path $acc) { $Mode = 'status' } else { $Mode = 'host' }
}
Write-Host ("=== memory-gate install.ps1 (R6-C thin) mode=" + $Mode + " ===")

# Package readiness check (uvx / MCPB)
if (-not $SkipVerify -and (Test-Path $pack)) {
    & $py.Source $pack check | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'E_INSTALL package check failed -> run: python scripts\mg_pack.py check'
        exit 1
    }
}

if ($Mode -eq 'pack') {
    & $py.Source $pack bundle
    exit $LASTEXITCODE
}
if ($Mode -eq 'status') {
    & $py.Source $mg status
    exit $LASTEXITCODE
}
if ($Mode -eq 'host') {
    $a = @('install', '--noninteractive', '--role', 'host')
    if ($SkipVerify) { $a += '--skip-verify' }
    & $py.Source $mg @a
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($Service) {
        & $py.Source $mg service install --transport $Transport
        exit $LASTEXITCODE
    }
    exit 0
}
if ($Mode -eq 'client') {
    $a = @('install', '--noninteractive', '--role', 'client', '--host', $HostName)
    if ($Key) { $a += @('--key', $Key) }
    if ($SkipVerify) { $a += '--skip-verify' }
    & $py.Source $mg @a
    exit $LASTEXITCODE
}
if ($Mode -eq 'upgrade') {
    $a = @('upgrade', '--host', $HostName)
    if ($Key) { $a += @('--key', $Key) }
    & $py.Source $mg @a
    exit $LASTEXITCODE
}
if ($Mode -eq 'uninstall') {
    $a = @('uninstall')
    if ($RemoveShimOnly) { $a += '--remove-shim-only' }
    & $py.Source $mg @a
    exit $LASTEXITCODE
}
Write-Host 'E_INSTALL unknown mode'; exit 2
