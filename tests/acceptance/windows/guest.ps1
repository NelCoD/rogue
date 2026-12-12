# Console-only test commands for the dedicated guest. No listener on either NIC.
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'ROGUE-QA' -or
    (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS').SystemManufacturer -ne 'QEMU') {
    throw 'This script runs only in the Rogue acceptance guest.'
}
$root = 'C:\ProgramData\RogueLab'
$service = Join-Path $env:ProgramFiles 'Betty\betty-service.exe'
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
                installed=(Test-Path -LiteralPath $service); sleep=(Native powercfg.exe @('/a'))}
        }
        '^driver$' {
            $nic = Get-NetAdapter -Name 'betty'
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
        '^flow-qa$' {
            $pkg = MediaRoot 'ROGUEFLOW'
            $env:ROGUE_FLOW_QA_PROFILE = Join-Path $pkg 'profile.json'
            try {
                $file = Join-Path $pkg 'flow-test.exe'
                $sensor = Join-Path $pkg 'sensor.exe'
                if (Test-Path -LiteralPath $sensor) {
                    $dir = New-Item -ItemType Directory -Path (Join-Path $root 'observer')
                    $proc = Start-Process -FilePath $sensor -WorkingDirectory $dir.FullName -WindowStyle Hidden -PassThru
                    for ($i=0; $i -lt 100 -and !$proc.HasExited -and !(Test-Path "$dir\ready"); $i++) {
                        Start-Sleep -Milliseconds 200
                    }
                }
                $msi = Join-Path $pkg 'betty.msi'
                if (Test-Path -LiteralPath $msi) {
                    $env:BETTY_MSI_QA = '1'
                    $setup = Start-Process msiexec.exe -ArgumentList @('/i',$msi,'/qn','/norestart','/L*v',"$root\betty.log") -PassThru -Wait -WindowStyle Hidden
                    if ($setup.ExitCode) {
                        $issue = Get-Content "$root\betty.log" | Select-String 'Error [0-9]+|Return value 3' | Select-Object -First 4
                        $result = @{code=$setup.ExitCode;output="MSI $($setup.ExitCode) $issue"}
                    } else {
                        $result = Native $file @('-test.run=^TestFlowWintunQA$', '-test.v', '-test.timeout=85s')
                        $remove = Start-Process msiexec.exe -ArgumentList @('/x',$msi,'/qn','/norestart') -PassThru -Wait -WindowStyle Hidden
                        if ($remove.ExitCode -or (Get-Service BettyVPN -ErrorAction SilentlyContinue)) {
                            $result.code = 1
                            $result.output += " Uninstall failed $($remove.ExitCode)"
                        }
                    }
                } else {
                    $result = Native $file @('-test.run=^TestFlowWintunQA$', '-test.v', '-test.timeout=60s')
                }
                $report = @{test=$result; sha256=(Get-FileHash $file).Hash}
                if ($proc) {
                    New-Item -Path "$dir\finish" -ItemType File | Out-Null
                    if (!$proc.WaitForExit(15000)) { throw 'Sensor did not stop' }
                    $report.observer = Get-Content -Raw -LiteralPath "$dir\measurement.json" | ConvertFrom-Json
                }
                if ($env:BETTY_MSI_QA) { $report.msi_sha256 = (Get-FileHash $msi).Hash }
                return $report
            } finally {
                $env:ROGUE_FLOW_QA_PROFILE = $null
                $env:BETTY_MSI_QA = $null
            }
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
