# Run from any path with PowerShell 7.3+, .NET SDK 10 and Go 1.27.4.
# Release archives also require Python 3 with the standard zipfile module.
param([switch]$Offline, [string]$ReleaseDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output = Join-Path $repo 'dist'
if ($ReleaseDirectory) {
    # Archive only a fresh publish. An existing folder can contain unrelated files.
    $output = [IO.Path]::GetFullPath($ReleaseDirectory, $PWD.ProviderPath)
    if (Test-Path -LiteralPath $output) { throw "Choose a new release directory: $output" }
    $python = (Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
}
$windows = Join-Path $output 'BettyAdmin'
$server = Join-Path $output 'admin-build'
$bridge = Join-Path $server 'betty-admin-linux'
$oldProxy = $env:GOPROXY
Push-Location $repo
try {
    if ($Offline) { $env:GOPROXY = 'off' }
    go -C server/admin test -mod=readonly ./...
    go -C server/admin vet -mod=readonly ./...
    go -C server/control test -mod=readonly ./...
    $old = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED
    try {
        $env:GOOS = 'linux'
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        go -C server/admin vet -mod=readonly ./...
        go -C server/admin build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o $bridge .
    } finally {
        $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $old
    }
    if ($Offline) {
        $cache = $env:NUGET_PACKAGES ?? (Join-Path $env:USERPROFILE '.nuget/packages')
        dotnet restore client/admin/BettyAdmin.csproj --locked-mode --source $cache -p:NuGetAudit=false
    } else {
        dotnet restore client/admin/BettyAdmin.csproj --locked-mode --source https://api.nuget.org/v3/index.json
    }
    dotnet publish client/admin -c Release --no-restore "-p:AdminBridgePath=$bridge" -o $windows
    $app = Join-Path $windows 'BettyAdmin.exe'
    $dll = Join-Path $windows 'BettyAdmin.dll'
    $version = ([xml](Get-Content -Raw 'client/admin/BettyAdmin.csproj')).Project.PropertyGroup.Version
    foreach ($path in $app, $dll) {
        if ((Get-Item -LiteralPath $path).VersionInfo.ProductVersion -ne $version) { throw "Incorrect version: $path" }
    }
    $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($dll))
    $files = @{linux=$bridge; install='server/admin/install.sh'; panel='server/control/panel.html'; bridge='client/admin/bridge.js'}
    foreach ($name in $files.Keys) {
        $stream = $assembly.GetManifestResourceStream($name)
        if (!$stream) { throw "Missing resource: $name" }
        try { $hash = (Get-FileHash -InputStream $stream).Hash } finally { $stream.Dispose() }
        if ($hash -ne (Get-FileHash -LiteralPath $files[$name]).Hash) { throw "Stale resource: $name" }
    }
    $test = Start-Process -FilePath $app -ArgumentList '--self-test' -PassThru -WindowStyle Hidden -Wait
    if ($test.ExitCode -ne 0) { throw "Betty Admin self-test failed ($($test.ExitCode))" }
    $install = (Get-Content -Raw 'server/admin/install.sh').Replace("`r", '')
    $service = [regex]::Match($install, "(?ms)^cat > .*?betty-admin@\.service`" <<'SERVICE'`n(.*?)^SERVICE$")
    if (!$service.Success) { throw 'Missing server unit in install.sh' }
    $unit = Join-Path $server 'betty-admin@.service'
    [IO.File]::WriteAllText($unit, $service.Groups[1].Value)
    $checksums = foreach ($path in $bridge, $unit) {
        (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($path)
    }
    [IO.File]::WriteAllText((Join-Path $server 'SHA256SUMS'), ($checksums -join "`n") + "`n")
    if ($ReleaseDirectory) {
        $winZip = Join-Path $output "BettyAdmin-$version-win-x64.zip"
        $linuxZip = Join-Path $output "BettyAdmin-$version-linux-amd64.zip"
        # Set the ZIP creator to Unix as well as specifying the permission bits.
        # Keep the timestamp fixed so that repeated builds use the same metadata.
        @'
import hashlib, stat, sys, zipfile
from pathlib import Path

source, output = map(Path, sys.argv[1:])
modes = {"betty-admin-linux": 0o755, "betty-admin@.service": 0o644, "SHA256SUMS": 0o644}
files = {}
for name in modes:
    path = source / name
    if path.resolve() != path or path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected regular file: {name}")
    files[name] = path.read_bytes()
checksums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                    for name, data in files.items() if name != "SHA256SUMS")
if files["SHA256SUMS"] != checksums.encode("ascii"):
    raise ValueError("Inconsistent Linux manifest")
with zipfile.ZipFile(output, "x") as archive:
    for name, data in files.items():
        entry = zipfile.ZipInfo(name, date_time=(2026, 12, 17, 0, 0, 0))
        entry.create_system = 3
        entry.external_attr = (stat.S_IFREG | modes[name]) << 16
        archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
'@ | & $python -I -B - $server $linuxZip
        [IO.Compression.ZipFile]::CreateFromDirectory($windows, $winZip, 'Optimal', $true)
        foreach ($zip in $winZip, $linuxZip) {
            $digest = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
            [IO.File]::WriteAllText("$zip.sha256", "$digest  $([IO.Path]::GetFileName($zip))`n")
        }
    }
    Get-FileHash -LiteralPath $app, $dll, $bridge
} finally {
    $env:GOPROXY = $oldProxy
    Pop-Location
}
