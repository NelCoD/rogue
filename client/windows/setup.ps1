#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet("Install", "InstallGui", "Remove")][string]$Action = "Install", [switch]$ConfirmRemoval)
$ErrorActionPreference = "Stop"
if (-not [Environment]::Is64BitProcess) { throw "Use 64-bit PowerShell." }
$dest = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "RogueVPN"
$files = @("rogue.exe", "rogue-guard.dll", "wintun.dll", "echo-check.exe", "licenses")
$guiExe = Join-Path $dest "RogueVPN.exe"
$shortcut = Join-Path ([Environment]::GetFolderPath("CommonPrograms")) "Rogue VPN.lnk"

function Install-Gui {
    if (-not (Test-Path -LiteralPath (Join-Path $dest "rogue.exe") -PathType Leaf)) {
        throw "Install the Rogue VPN CLI first."
    }
    $compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) "csc.exe"
    $source = Join-Path $PSScriptRoot "gui\RogueWindow.cs"
    $appearance = Join-Path $PSScriptRoot "gui\Appearance.cs"
    $appExclusions = Join-Path $PSScriptRoot "gui\AppExclusions.cs"
    $scene = Join-Path $PSScriptRoot "gui\Scene.png"
    $manifest = Join-Path $PSScriptRoot "gui\app.manifest"
    $pending = Join-Path $dest ("RogueVPN-" + [Guid]::NewGuid().ToString("N") + ".exe")
    try {
        & $compiler /noconfig /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 "/win32manifest:$manifest" "/out:$pending" "/resource:$scene,Scene.png" /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll $source $appearance $appExclusions
        if ($LASTEXITCODE -ne 0) { throw "Could not build RogueVPN.exe." }
        if (Test-Path -LiteralPath $guiExe) {
            # The previous executable stays intact if the user still has it open.
            [IO.File]::Replace($pending, $guiExe, [NullString]::Value)
        } else {
            [IO.File]::Move($pending, $guiExe)
        }
    } finally {
        if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending }
    }
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
    $link.TargetPath = $guiExe
    $link.WorkingDirectory = $dest
    $link.Save()
    Write-Output "Installed GUI: $guiExe"
}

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
        Install-Gui
    } catch {
        Remove-Item -LiteralPath $dest -Recurse -Force
        throw
    }
    Write-Output "Installed in $dest"
} elseif ($Action -eq "InstallGui") {
    Install-Gui
} else {
    if ($ConfirmRemoval) {
        Add-Type -AssemblyName System.Windows.Forms
        if ([Windows.Forms.MessageBox]::Show("Remove Rogue VPN, saved profiles and logs?", "Rogue VPN",
            "YesNo", "Warning", "Button2") -ne "Yes") { return }
    }
    if ((Get-Item -LiteralPath $dest -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected link at the Rogue VPN installation path."
    }
    if (Get-Process -Name RogueVPN -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $guiExe }) {
        throw "Close the Rogue VPN window before removing it."
    }
    $exe = Join-Path $dest "rogue.exe"
    & $exe disconnect
    if ($LASTEXITCODE -ne 0) { throw "Disconnect failed. Keep the installation for recovery." }
    foreach ($file in ($files + "state" + "RogueVPN.exe")) {
        $path = Join-Path $dest $file
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut }
    $registration = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RogueVPN'
    if ((Test-Path -LiteralPath $registration) -and
        (Get-ItemProperty -LiteralPath $registration).InstallLocation -eq $dest) {
        $uninstaller = Join-Path $dest 'setup.ps1'
        if (Test-Path -LiteralPath $uninstaller) { Remove-Item -LiteralPath $uninstaller -Force }
        Remove-Item -LiteralPath $registration
    }
    # Preserve unrelated files an administrator may have put here.
    if (-not (Get-ChildItem -LiteralPath $dest -Force)) { Remove-Item -LiteralPath $dest }
    Write-Output "Removed Rogue VPN and its stored profile."
}
