# Console-only test commands for the dedicated guest. No listener on either NIC.
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'ROGUE-QA' -or
    (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS').SystemManufacturer -ne 'QEMU') {
    throw 'This script runs only in the Rogue acceptance guest.'
}
$root = 'C:\ProgramData\RogueLab'
$labGateway = '10.77.0.2'
$labResource = '10.77.0.10'
$cli = Join-Path $env:ProgramFiles 'RogueVPN\rogue.exe'
$echoApp = Join-Path $env:ProgramFiles 'RogueVPN\echo-check.exe'
$port = [IO.Ports.SerialPort]::new('COM1', 115200, 'None', 8, 'One')
$port.NewLine = [string][char]10
$port.DtrEnable = $true

function MediaRoot($label) {
    $volume = @(Get-Volume -FileSystemLabel $label -ErrorAction SilentlyContinue)
    if ($volume.Count -ne 1 -or !$volume[0].DriveLetter) { throw "Missing guest media $label" }
    "$($volume[0].DriveLetter):\"
}
function Native($file, $argv) {
    $old = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = @(& $file @argv 2>&1 | ForEach-Object { "$_" })
        $rc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    [ordered]@{code=$rc; output=($out -join "`n")}
}
function Adapter($letter) {
    $mac = if ($letter -eq 'a') { '52-54-00-52-01-0A' } else { '52-54-00-52-01-0B' }
    $found = @(Get-NetAdapter | Where-Object MacAddress -eq $mac)
    if ($found.Count -ne 1) { throw "Guest adapter $letter unavailable" }
    $found[0]
}
function StartCanaries($seconds) {
    $params = @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$root\canaries.ps1",
                '-IPv4','198.18.11.10','-IPv6','fd77:ff::10','-Dns','198.18.11.53','-Seconds',"$seconds")
    $p = Start-Process powershell.exe -ArgumentList $params -WindowStyle Hidden -PassThru
    if ($seconds -gt 5) { $script:OldCanary = $p }
    @{pid=$p.Id; seconds=$seconds}
}
function Run-Lab($cmd) {
    switch -Regex ($cmd) {
        '^info$' {
            $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $setup = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
            $image = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State'
            $secure = try { Confirm-SecureBootUEFI } catch { $false }
            return @{product=$os.EditionID; build="$($os.CurrentBuild).$($os.UBR)"; arch=$env:PROCESSOR_ARCHITECTURE; secure_boot=$secure;
                setup_finished=($setup.SystemSetupInProgress -eq 0 -and $setup.OOBEInProgress -ne 1 -and $image.ImageState -eq 'IMAGE_STATE_COMPLETE');
                adapters=@(Get-NetAdapter | Select-Object Name,MacAddress,Status,InterfaceIndex);
                installed=(Test-Path -LiteralPath $cli); sleep=(Native powercfg.exe @('/a'))}
        }
        '^net$' {
            return @(foreach ($ip in @($labGateway,$labResource,'198.18.11.53','fd77:ff::10')) {
                $route = Find-NetRoute -RemoteIPAddress $ip -ErrorAction SilentlyContinue | Where-Object DestinationPrefix
                @{target=$ip; adapter=$route.InterfaceAlias; via=$route.NextHop; prefix=$route.DestinationPrefix}
            })
        }
        '^driver$' {
            $nic = Get-NetAdapter -Name 'Rogue VPN'
            $ip = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4
            $interface = Get-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4
            $sig = Get-CimInstance Win32_PnPSignedDriver | Where-Object DeviceID -eq $nic.PnPDeviceID | Select-Object -First 1
            return @{ description=$nic.InterfaceDescription; address=$ip.IPAddress; prefix=$ip.PrefixLength;
                mtu=$interface.NlMtu; driver=$nic.DriverVersion; pnp_version=$sig.DriverVersion; signed=$sig.IsSigned }
        }
        '^pnp$' {
            return @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\VEN_8086&DEV_10D3*' -or $_.Class -eq 'Net' } |
                Select-Object Status,Class,FriendlyName,Problem)
        }
        '^error$' {
            if (Test-Path -LiteralPath "$root\connect-error.log") {
                return [IO.File]::ReadAllText("$root\connect-error.log").Trim().Split([char]10) | Select-Object -Last 6
            }
        }
        '^baseline$' { return @(& "$root\snapshot.ps1") }
        '^app-qa$' {
            $pkg = MediaRoot 'ROGUEPKG'
            $script:labGateway = '10.246.3.2'
            $script:labResource = '10.246.3.10'
            $tests = Native (Join-Path $pkg 'flow-test.exe') @('-test.run=^Test(ReopenDPAPIProfileWithoutPEM|LegacyDPAPIProfile|ConnectedRequiresCompletePolicy|ConcurrentWorkerStatus)$','-test.v','-test.timeout=45s')
            if ($tests.code) { return @{tests=$tests} }
            $tests.output = (($tests.output -split "`n" | Where-Object { $_ -match '^(--- PASS:|PASS$)' }) -join "`n")
            $compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
            $driver = "$root\app-qa.exe"
            $build = Native $compiler @('/noconfig','/nologo','/target:exe','/platform:x64',"/out:$driver",'/r:System.dll',
                '/r:System.Core.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',(Join-Path $pkg 'app-qa.cs'))
            if ($build.code) { return @{tests=$tests; gui=$build} }
            $log = "$root\app-qa.log"
            $beforePolicies = [string](netsh interface ipv4 show global | Select-String 'Route Policies\s*:')
            $runner = Start-Process $driver -PassThru -WindowStyle Hidden -RedirectStandardOutput $log
            $null = $runner.Handle
            $finished = $runner.WaitForExit(155000)
            if (-not $finished) {
                $runner.Kill()
                $runner.WaitForExit()
            }
            # A failing test can leave a worker holding the inherited log handle.
            $text = [string](Get-Content -LiteralPath $log -Raw)
            $gui = @{code=$runner.ExitCode; output=$text}
            if (-not $finished) { $gui = @{code=1; output="GUI timeout. $text $((Native $cli @('status')).output)"} }
            if ($gui.code -eq 0 -and $beforePolicies -ne [string](netsh interface ipv4 show global | Select-String 'Route Policies\s*:')) {
                $gui = @{code=1; output="$text IPv4 route policy setting was not restored"}
            }
            return @{tests=$tests; gui=$gui; sha256=(Get-FileHash (Join-Path $pkg 'flow-test.exe')).Hash}
        }
        '^flow-qa$' {
            $pkg = MediaRoot 'ROGUEFLOW'
            $env:ROGUE_FLOW_QA_PROFILE = Join-Path $pkg 'profile.json'
            try {
                $file = Join-Path $pkg 'flow-test.exe'
                $result = Native $file @('-test.run=^TestFlowWintunQA$', '-test.v', '-test.timeout=60s')
                return @{test=$result; sha256=(Get-FileHash $file).Hash}
            } finally {
                $env:ROGUE_FLOW_QA_PROFILE = $null
            }
        }
        '^live-import$' {
            $profile = Join-Path (MediaRoot 'ROGUELIVE') 'profile.json'
            $p = Get-Content -Raw -LiteralPath $profile | ConvertFrom-Json
            $result = Native $cli @('import', $profile)
            if ($result.code) { throw 'Live profile import failed' }
            $p | Select-Object endpoint,port,dns | ConvertTo-Json |
                Set-Content -LiteralPath "$root\live-target.json" -Encoding ASCII
            return $true
        }
        '^live-check$' {
            $pkg = MediaRoot 'ROGUEPKG'
            $target = "$root\live-target.json"
            $observation = & (Join-Path $pkg 'live-baseline.ps1') -Profile $target -Archive (Join-Path $pkg 'release.zip') |
                Out-String | ConvertFrom-Json
            $p = Get-Content -Raw -LiteralPath $target | ConvertFrom-Json
            $dns = @(Resolve-DnsName example.com -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue |
                Where-Object IPAddress)
            $tcp = @(Resolve-DnsName example.com -Server $p.dns -TcpOnly -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue |
                Where-Object IPAddress)
            return @{session=$observation; dns_system_a=$dns.Count; dns_tcp_a=$tcp.Count}
        }
        '^install$' {
            if (Test-Path $cli) { throw 'Existing installation' }
            $zip = Join-Path (MediaRoot 'ROGUEPKG') 'release.zip'
            $zipHash = (Get-FileHash $zip).Hash
            $installer = Join-Path (MediaRoot 'ROGUEPKG') 'setup.exe'
            if (Test-Path -LiteralPath $installer) {
                $p = Start-Process -FilePath $installer -ArgumentList '--quiet' -Wait -PassThru -WindowStyle Hidden
                if ($p.ExitCode -ne 0) { throw "Setup EXE failed with $($p.ExitCode)" }
                $shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Rogue VPN.lnk'
                $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RogueVPN'
                if (!(Test-Path -LiteralPath $shortcut) -or !(Test-Path -LiteralPath $key)) { throw 'Missing setup registration' }
                return @{setup=@{code=0}; zip=$zipHash; exe=(Get-FileHash $cli).Hash; installer=(Get-FileHash $installer).Hash}
            }
            Expand-Archive -LiteralPath $zip -DestinationPath "$root\release" -Force
            $setup = @(Get-ChildItem "$root\release" -Recurse -Filter setup.ps1)
            if ($setup.Count -ne 1) { throw 'Expected one setup script' }
            $result = Native powershell.exe @('-NoProfile','-ExecutionPolicy','Bypass','-File',$setup[0].FullName,'Install')
            return @{setup=$result; zip=$zipHash; exe=(Get-FileHash $cli).Hash}
        }
        '^import-(profile|wrong-name|foreign-ca)$' {
            $variant = $Matches[1]
            $src = MediaRoot 'ROGUEPEER'
            $temp = New-Item "$root\import" -ItemType Directory -Force
            $files = @('ca.crt','peer.crt','peer.key',"$variant.json")
            if ($variant -eq 'foreign-ca') { $files += 'foreign-ca.crt' }
            foreach ($name in $files) {
                Copy-Item -LiteralPath (Join-Path $src $name) -Destination $temp -Force
            }
            try { $result = Native $cli @('import',"$temp\$variant.json") }
            finally { Remove-Item -LiteralPath "$temp\peer.key" -Force }
            return @{import=$result; source_key_exists=(Test-Path "$temp\peer.key")}
        }
        '^reject-profile$' { return Native $cli @('connect','split') }
        '^connect-(split|full|ru-direct)$' {
            $mode = $Matches[1]
            $p = Start-Process -FilePath $cli -ArgumentList @('connect',$mode) -WindowStyle Hidden -PassThru -RedirectStandardError "$root\connect-error.log"
            return @{pid=$p.Id; mode=$mode}
        }
        '^bench-(full|ru-direct)$' {
            $mode = $Matches[1]
            $env:ROGUE_CONNECT_TIMING = '1'
            try {
                $worker = Start-Process $cli -ArgumentList @('connect',$mode) -WindowStyle Hidden -PassThru -RedirectStandardError "$root\timing.log"
            } finally { Remove-Item Env:ROGUE_CONNECT_TIMING }
            return $worker.Id
        }
        '^timing$' { return [IO.File]::ReadAllText("$root\timing.log").Trim() }
        '^rate(-direct)?$' {
            $probe = Join-Path (MediaRoot 'ROGUERATE') 'rate.exe'
            $result = if ($cmd -eq 'rate-direct') { Native $probe @('direct') } else { Native $probe @() }
            return @{sha256=(Get-FileHash $probe).Hash; measurement=$result}
        }
        '^batch-check$' {
            # A physical /32 for the gap tests WFP even if a competing route wins.
            $route = New-NetRoute -DestinationPrefix '2.16.22.1/32' -InterfaceIndex (Adapter 'a').ifIndex -NextHop '192.168.201.1' -RouteMetric 31 -PolicyStore ActiveStore
            $ping = [Net.NetworkInformation.Ping]::new()
            try {
                $result = @{}
                foreach ($target in @('2.16.20.1','2.59.48.1','5.28.16.1','5.32.144.1','217.199.254.1','2.16.22.1')) {
                    try { $result[$target] = $ping.Send($target,1500).Status -eq 'Success' }
                    catch { $result[$target] = $false }
                }
                return $result
            } finally {
                $ping.Dispose()
                $route | Remove-NetRoute -Confirm:$false
            }
        }
        '^(status|disconnect)$' { return Native $cli @($cmd) }
        '^client-journal$' {
            $path = Join-Path $env:ProgramFiles 'RogueVPN\state\logs\client.jsonl'
            foreach ($item in @($path, (Split-Path -Parent $path))) {
                $acl = Get-Acl -LiteralPath $item
                $sids = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
                    Where-Object AccessControlType -eq 'Allow' | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
                if (Compare-Object @('S-1-5-18','S-1-5-32-544') $sids) { throw 'Unexpected journal access' }
            }
            $lines = [IO.File]::ReadAllLines($path)
            if ($lines -match '\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|wrong\.invalid|rogue-server|rogue\.test|Authorization|Bearer |PRIVATE KEY|BEGIN CERTIFICATE|\\Users\\|peer\.key') {
                throw 'Private data in client journal'
            }
            if ($lines -cnotmatch '"ts":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"') { throw 'Missing UTC time' }
            $rows = @($lines | ForEach-Object { ConvertFrom-Json -InputObject $_ })
            $active = $previous = $null
            foreach ($row in $rows) {
                if ($row.v -ne 1 -or $row.component -cne 'client' -or $row.level -cnotin 'INFO','WARN','ERROR' -or
                    !$row.event -or $row.lost -or $row.event -eq 'connect_attempt') { throw 'Invalid or lost client events' }
                if ($row.event -eq 'connect_requested') { $active = $previous = $null }
                if ($row.event -in 'connected','reconnected') {
                    if ($row.session_id -cnotmatch '^[0-9a-f]{32}$' -or !$row.session_id -or
                        $row.peer_build_sha256 -cnotmatch '^[0-9a-f]{64}$' -or !$row.peer_build_sha256 -or
                        $row.build_sha256 -cnotmatch '^[0-9a-f]{64}$' -or !$row.build_sha256) { throw 'Missing diagnostic headers' }
                    if ($row.event -eq 'reconnected' -and (!$previous -or $row.previous_session_id -ne $previous -or
                        $row.session_id -eq $previous)) { throw 'Broken reconnect chain' }
                    $active = $row.session_id
                }
                if ($row.event -in 'udp_connected','udp_failed','network_changed','connection_lost','disconnected' -and
                    $row.session_id -ne $active) { throw 'Inconsistent session ID' }
                if ($row.event -in 'connect_requested','retrying','reconnecting','connect_failed' -and $row.session_id) {
                    throw 'Stale session ID'
                }
                if ($row.event -eq 'connection_lost') { $previous = $active; $active = $null }
            }
            $stops = @($rows | Where-Object event -eq 'disconnected')
            $restored = @($rows | Where-Object event -eq 'reconnected')
            return @{
                rows = $rows.Count
                bytes = (Get-Item -LiteralPath $path).Length
                private_acl = $true
                events = @($rows | Group-Object event | Select-Object Name,Count)
                sessions = @($rows | Where-Object { $_.event -in 'connected','reconnected' } | Select-Object session_id,build_sha256,peer_build_sha256)
                udp_sessions = @($rows | Where-Object event -eq 'udp_connected' | Select-Object -ExpandProperty session_id)
                hashes = @($rows | Where-Object event -eq 'connect_requested' | Select-Object -ExpandProperty build_sha256 -Unique)
                admitted = @($rows | Where-Object { $_.event -eq 'connected' -and $_.startup.admission_us -gt 0 } | Select-Object -ExpandProperty mode -Unique)
                rejected = @($rows | Where-Object { $_.event -eq 'connect_failed' -and $_.reason -eq 'certificate_invalid' }).Count
                offline = @($restored | Where-Object { $_.attempts -gt 0 -and $_.downtime_ms -gt 0 -and $_.direct_during_outage.received_bytes -gt 0 -and $_.direct_during_outage.sent_bytes -gt 0 }).Count
                direct = @($stops | Where-Object { $_.client_totals.direct.tcp -gt 0 -and $_.client_totals.direct.udp -gt 0 }).Count
                vpn = @($stops | Where-Object { $_.client_totals.sent_bytes -gt 0 -and $_.client_totals.received_bytes -gt 0 -and $_.client_totals.tcp_streams -gt 0 -and $_.client_stats.rss_kib -gt 0 }).Count
                final = $rows[-1].event
            }
        }
        '^worker-log$' { return @(Get-Content "$root\connect-error.log" -Tail 4) }
        '^ru-state$' {
            $route = Find-NetRoute -RemoteIPAddress '77.88.8.8' | Where-Object DestinationPrefix
            $uplink = Find-NetRoute -RemoteIPAddress $labGateway | Where-Object DestinationPrefix
            return @{hop=$uplink.NextHop; prefix=$route.DestinationPrefix; via_tun=($route.InterfaceAlias -eq 'Rogue VPN')
                journal=(Test-Path "$env:ProgramFiles\RogueVPN\state\ru-routes.json")
                count=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore).Count}
        }
        '^ru-echo$' {
            # Always require the external address of the selected physical NIC.
            # A userspace forwarder receives the app packet on Wintun first.
            $ip = Find-NetRoute -RemoteIPAddress $labGateway | Where-Object IPAddress
            return Native $echoApp @('77.88.8.8', $ip.IPAddress)
        }
        '^ru-dns$' {
            foreach ($tcp in @($false,$true)) {
                try {
                    Resolve-DnsName 'direct.rogue.test' -Server '77.88.8.8' -Type A -DnsOnly -TcpOnly:$tcp -QuickTimeout -ErrorAction Stop | Out-Null
                } catch {}
            }
            return 'probed'
        }
        '^echo$' { return Native $echoApp @($labResource,$labGateway) }
        '^direct-udp$' {
            $udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
            try {
                $udp.Client.ReceiveTimeout=2000
                $udp.Connect($labResource,16000)
                $data=[byte[]](17,4)
                [void]$udp.Send($data,$data.Length)
                $remote=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
                $reply=$udp.Receive([ref]$remote)
                return @{reply_bytes=$reply.Length}
            } catch { return @{failure=$_.Exception.GetBaseException().Message} }
            finally { $udp.Dispose() }
        }
        '^dns-(udp|tcp|direct)$' {
            $kind = $Matches[1]
            $suffix = if ($kind -eq 'direct') { 'direct.rogue.test' } else { 'check.rogue.test' }
            $name = "$([Guid]::NewGuid().ToString('N')).$suffix"
            $options = @{Name=$name;Type='A';DnsOnly=$true;NoHostsFile=$true;QuickTimeout=$true;ErrorAction='Stop'}
            if ($kind -eq 'tcp') { $options.TcpOnly = $true }
            if ($kind -eq 'direct') { $options.Server='198.18.11.53' }
            try { return @{name=$name; addresses=@((Resolve-DnsName @options).IPAddress)} }
            catch { return @{name=$name; failure=$_.Exception.Message} }
        }
        '^gateway-tcp$' {
            $s = [Net.Sockets.TcpClient]::new()
            try {
                $t = $s.ConnectAsync($labGateway,4433)
                try { [void]$t.Wait(3000) } catch {}
                return @{connected=$s.Connected}
            } finally { $s.Dispose() }
        }
        '^owner$' { return @(Get-NetTCPConnection -RemoteAddress $labGateway -RemotePort 4433 -ErrorAction SilentlyContinue | Select-Object State,OwningProcess) }
        '^kill-worker$' {
            $result = Native $cli @('status')
            if ($result.output -notmatch '^(?:full|ru-direct) connected pid=(\d+)') { throw 'No connected protected worker' }
            $worker = Get-Process -Id ([int]$Matches[1])
            if ($worker.Path -ne $cli) { throw 'Unexpected worker path' }
            Stop-Process -InputObject $worker -Force
            [void]$worker.WaitForExit(5000)
            return @{terminated=$worker.Id}
        }
        '^canaries-(old|new)$' { if ($Matches[1] -eq 'old') { return StartCanaries 7200 }; return StartCanaries 5 }
        '^old-canary-state$' { return @{pid=$script:OldCanary.Id; running=($null -ne $script:OldCanary -and !$script:OldCanary.HasExited)} }
        '^third-before$' {
            $nic = Adapter 'b'
            New-NetRoute -DestinationPrefix '198.19.1.0/24' -InterfaceIndex $nic.ifIndex -NextHop '192.168.202.1' -RouteMetric 73 -PolicyStore ActiveStore | Out-Null
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '192.168.202.1'
            return 'added route and DNS on card B'
        }
        '^third-during$' {
            $nic = Adapter 'b'
            New-NetRoute -DestinationPrefix '198.19.2.0/24' -InterfaceIndex $nic.ifIndex -NextHop '192.168.202.1' -RouteMetric 74 -PolicyStore ActiveStore | Out-Null
            return 'added second route on card B'
        }
        '^primary-(a|b)$' {
            $letter = $Matches[1]
            foreach ($n in @('a','b')) {
                $metric = if ($n -eq $letter) { 10 } else { 70 }
                foreach ($family in @('IPv4','IPv6')) {
                    Set-NetIPInterface -InterfaceIndex (Adapter $n).ifIndex -AddressFamily $family -InterfaceMetric $metric
                }
            }
            return "primary $letter"
        }
        '^sleep$' {
            Add-Type -AssemblyName System.Windows.Forms
            return [Windows.Forms.Application]::SetSuspendState('Suspend',$false,$false)
        }
        '^power-events$' {
            return @(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-Power';Id=42,107;StartTime=(Get-Date).AddMinutes(-10)} -ErrorAction SilentlyContinue |
                Select-Object Id,@{Name='utc';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}})
        }
        '^uninstall$' {
            $setup = Get-ChildItem "$root\release" -Recurse -Filter setup.ps1
            $result = Native powershell.exe @('-NoProfile','-ExecutionPolicy','Bypass','-File',$setup.FullName,'Remove')
            return @{setup=$result; installed=(Test-Path $cli)}
        }
        '^shutdown$' { return Native shutdown.exe @('/s','/t','3') }
        default { throw 'Unknown test command' }
    }
}

$port.Open()
try {
    while ($true) {
        $line = $port.ReadLine().Trim()
        if ($line -notmatch '^([0-9a-f]{16}) ([a-z-]+)$') { continue }
        $id, $command = $Matches[1], $Matches[2]
        try { $reply = @{id=$id; ok=$true; result=(Run-Lab $command)} }
        catch { $reply = @{id=$id; ok=$false; error=$_.Exception.Message} }
        $port.WriteLine(($reply | ConvertTo-Json -Compress -Depth 6))
    }
} finally { $port.Close() }
