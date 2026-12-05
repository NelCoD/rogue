#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet("Install", "Remove")][string]$Action = "Install")
$ErrorActionPreference = "Stop"
if (-not [Environment]::Is64BitProcess) { throw "Use 64-bit PowerShell." }
$dest = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "RogueVPN"
$files = @("rogue.exe", "rogue-guard.dll", "wintun.dll", "echo-check.exe", "licenses")
if ($Action -eq "Install") {
    if (Test-Path -LiteralPath $dest) { throw "Installation directory already exists: $dest" }
    $driver = Join-Path $PSScriptRoot "wintun.dll"
    if ((Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -ne "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce") {
        throw "Unexpected Wintun amd64 binary."
    }
    New-Item -ItemType Directory -Path $dest | Out-Null
    try {
        foreach ($file in $files) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $dest -Recurse
        }
    } catch {
        Remove-Item -LiteralPath $dest -Recurse -Force
        throw
    }
    Write-Output "Installed in $dest"
} else {
    $exe = Join-Path $dest "rogue.exe"
    & $exe disconnect
    if ($LASTEXITCODE -ne 0) { throw "Disconnect failed. Keep the installation for recovery." }
    foreach ($file in ($files + "state")) {
        $path = Join-Path $dest $file
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
    # Preserve unrelated files an administrator may have put here.
    if (-not (Get-ChildItem -LiteralPath $dest -Force)) { Remove-Item -LiteralPath $dest }
    Write-Output "Removed Rogue VPN and its stored profile."
}
