#Requires -RunAsAdministrator
# Read the current session without connecting, stopping it or changing network policy.
param([Parameter(Mandatory)][string]$Profile,
      [Parameter(Mandatory)][string]$Archive,
      [string]$PrivateEgressFile)
$ErrorActionPreference = 'Stop'
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'RogueVPN'
$p = Get-Content -Raw -LiteralPath $Profile | ConvertFrom-Json
$tunnel = Get-NetAdapter -Name 'Rogue VPN' -ErrorAction SilentlyContinue
function Get-RouteSummary([string]$address) {
    $route = Find-NetRoute -RemoteIPAddress $address |
        Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1
    if (!$route) { return $null }
    $adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue
    [ordered]@{
        if_index = $route.InterfaceIndex
        prefix_length = [int]($route.DestinationPrefix.Split('/')[1])
        is_rogue = ($null -ne $tunnel -and $route.InterfaceIndex -eq $tunnel.ifIndex)
        physical_adapter = [bool]$adapter.HardwareInterface
        on_link = ($route.NextHop -eq '0.0.0.0')
    }
}
function Read-ClientStatus {
    $exe = Join-Path $dir 'rogue.exe'
    for ($i = 0; $i -lt 4; $i++) {
        $line = & $exe status 2>$null
        if (!$LASTEXITCODE) { return [string]$line }
        Start-Sleep -Milliseconds 200
    }
    throw 'Unable to read client status.'
}
$start = [datetime]::UtcNow.ToString('o')
$before = Read-ClientStatus
$win = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$hashes = [ordered]@{}
foreach ($file in 'rogue.exe','RogueVPN.exe','echo-check.exe','rogue-guard.dll','wintun.dll') {
    $hashes[$file] = (Get-FileHash -LiteralPath (Join-Path $dir $file)).Hash.ToLowerInvariant()
}
$ownerMatches = 0
if ($before -match 'pid=(\d+)') {
    $ownerMatches = @(Get-NetTCPConnection -OwningProcess ([int]$Matches[1]) -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -eq $p.endpoint -and $_.RemotePort -eq $(if ($p.port) { $p.port } else { 4433 }) }).Count
}
$vpsRoute = Get-RouteSummary $p.endpoint
$dnsRoute = Get-RouteSummary $p.dns
$adapter = $null
if ($tunnel) {
    $ipv4 = Get-NetIPAddress -InterfaceIndex $tunnel.ifIndex -AddressFamily IPv4
    $adapter = [ordered]@{
        if_index = $tunnel.ifIndex
        expected_link = [bool]($ipv4 | Where-Object { $_.IPAddress -eq '10.253.240.2' -and $_.PrefixLength -eq 30 })
        mtu = (Get-NetIPInterface -InterfaceIndex $tunnel.ifIndex -AddressFamily IPv4).NlMtu
        dns_contains_profile_resolver = ((Get-DnsClientServerAddress -InterfaceIndex $tunnel.ifIndex -AddressFamily IPv4).ServerAddresses -contains $p.dns)
    }
}
$observed = & "$env:SystemRoot\System32\curl.exe" --disable --ipv4 --noproxy '*' --silent --fail --max-time 12 https://api.ipify.org
$curlCode = $LASTEXITCODE
$parsed = $null
$valid = $curlCode -eq 0 -and [ipaddress]::TryParse([string]$observed,[ref]$parsed) -and $parsed.AddressFamily -eq 'InterNetwork'
if ($valid -and $PrivateEgressFile) {
    [pscustomobject]@{utc=[datetime]::UtcNow.ToString('o'); external_ipv4=$parsed.IPAddressToString} |
        ConvertTo-Json | Set-Content -LiteralPath $PrivateEgressFile -Encoding UTF8
}
$result = [ordered]@{
    start_utc = $start; finish_utc = [datetime]::UtcNow.ToString('o')
    windows = "$($win.EditionID) $($win.DisplayVersion) $($win.CurrentBuild).$($win.UBR) $env:PROCESSOR_ARCHITECTURE"
    installed_sha256 = $hashes; zip_sha256 = (Get-FileHash -LiteralPath $Archive).Hash.ToLowerInvariant()
    wintun_dll = (Get-Item (Join-Path $dir 'wintun.dll')).VersionInfo.FileVersion
    status_before = $before; status_after = Read-ClientStatus
    established_gateway_tcp_for_worker = $ownerMatches
    vps_route = $vpsRoute; dns_route = $dnsRoute; adapter = $adapter
    egress = [ordered]@{service='api.ipify.org HTTPS/IPv4, no proxy'; curl_exit=$curlCode; observed_ipv4=$valid
        equals_profile_endpoint=$(if ($valid) { $parsed.IPAddressToString -eq $p.endpoint } else { $null })}
}
[pscustomobject]$result | ConvertTo-Json -Depth 5
