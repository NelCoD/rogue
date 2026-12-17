# Windows PowerShell host. Default is an offline check in the guest.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Address,
    [Parameter(Mandatory)][string]$HostKey,
    [Parameter(Mandatory)][string]$Fingerprint,
    [switch]$Measure,
    [switch]$ExtendedSSH,
    [switch]$PacedSSH,
    [ValidateSet('Inspect','Provision')][string]$PilotAction,
    [string]$PreviousAccount='-'
)
$ErrorActionPreference = 'Stop'
if ($ExtendedSSH -and $PacedSSH) {throw 'Choose one SSH plan.'}
if ($PilotAction -and ($Measure -or $ExtendedSSH -or $PacedSSH -or $PreviousAccount -ne '-')) {throw 'Pilot requires an independent invocation'}
if ($PreviousAccount -cnotmatch '^(?:-|btrial[0-9a-f]{12})$') {throw 'Expected previous trial account.'}
$root = (Resolve-Path "$PSScriptRoot\..\..\..\obhod").Path
$build = (Resolve-Path "$PSScriptRoot\..\..\dist\ssh-trial").Path
$ip = [ipaddress]::Parse($Address)
if ($ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $Address -or
    $HostKey -cnotmatch '^AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}$') {throw 'Expected IPv4 and Ed25519 host key.'}
$digest = [Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($HostKey))
if ('SHA256:' + [Convert]::ToBase64String($digest).TrimEnd('=') -cne $Fingerprint) {throw 'Pin mismatch'}
$vbox = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
$vm = 'NeonLink-Lab'
& "$root\lab\Host.ps1"
$info = & $vbox showvminfo $vm --machinereadable
if ($LASTEXITCODE -or !$info.Contains('VMState="running"') -or !$info.Contains('"SATA-1-0"="emptydrive"') -or
    !$info.Contains('clipboard="disabled"') -or !$info.Contains('draganddrop="disabled"')) {throw 'Check VM isolation and optical drive'}
$id = [guid]::NewGuid().ToString('N')
$dir = Join-Path $build $id
$media = Join-Path $dir 'input'
$iso = Join-Path $dir 'trial.iso'
$null = New-Item -ItemType Directory -Path $media
if ($PilotAction) {
    Copy-Item -LiteralPath "$PSScriptRoot\pilot_guest.py","$root\lab\VpsPrompt.cs" -Destination $media
    if ($PilotAction -eq 'Provision') {
        Copy-Item -LiteralPath "$PSScriptRoot\pilot_server.py","$build\pilot-gateway.gz","$build\pilot-enroll.exe" -Destination $media
    }
} else {
    Copy-Item -LiteralPath "$build\trial.exe","$build\gateway.gz","$PSScriptRoot\guest.py","$PSScriptRoot\remote.py","$root\lab\VpsPrompt.cs" -Destination $media
}
$hashes = @{}
Get-ChildItem -LiteralPath $media -File | ForEach-Object {$hashes[$_.Name]=(Get-FileHash -LiteralPath $_.FullName).Hash}
& "$root\lab\New-DataDisc.ps1" -Source $media -Output $iso -Label 'ROGUELAB'
$drive=@('storageattach',$vm,'--storagectl','SATA','--port','1','--device','0','--type','dvddrive','--medium')
$invoke = {
    param($base, $code)
    $ErrorActionPreference='Stop'
    $credential=Import-Clixml -LiteralPath "$base\.lab\lab.xml"
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    if ($encoded.Length -gt 31800) {throw 'Guest command too long'}
    $credential.GetNetworkCredential().Password | & "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe" guestcontrol NeonLink-Lab run --username Lab --passwordfile stdin --exe 'C:\Program Files\PowerShell\7\pwsh.exe' --timeout 175000 --wait-stdout --wait-stderr -- -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand $encoded
    if ($LASTEXITCODE) {throw "Guest command failed ($LASTEXITCODE)"}
}
$common='$ErrorActionPreference="Stop";$ProgressPreference="SilentlyContinue";$dir=Join-Path $env:TEMP "rogue-lab-' + $id + '";'
$mode=if ($Measure) {'measure'} else {'check'}
if ($ExtendedSSH) {$mode += '-ssh'}
if ($PacedSSH) {$mode += '-paced'}
if ($PilotAction) {$mode=$PilotAction}
$settings = @($Address,$HostKey,$mode,$hashes,$PreviousAccount) | ConvertTo-Json -Compress
$code = $common+'$ip,$key,$mode,$hashes,$previous=ConvertFrom-Json '''+$settings+''';'+@'
Set-Location 'C:\Program Files\NeonLab\Kit'
function Assert-Guest {
    & .\Guest.ps1 -Mode Check
    if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Lab must be unprivileged'}
    if (Get-Process chrome,NeonLink,NeonLink.Engine,NeonLink.Dns,NeonLink.Trial -ErrorAction SilentlyContinue) {throw 'Busy lab'}
    $null=sc.exe query WinDivert
    if ($LASTEXITCODE -ne 1060 -or @(Get-DnsClientNrptRule).Count -or @(Get-DnsClientNrptPolicy -Effective).Count -or
        (Get-ItemProperty 'HKLM:\SOFTWARE\NeonLink' -Name DnsSessionV1 -ErrorAction SilentlyContinue)) {throw 'DNS or driver changed'}
    Write-Host 'PASS  No NRPT rules or WinDivert.'
}
Assert-Guest
$disc=@([IO.DriveInfo]::GetDrives() | Where-Object {$_.DriveType -eq 'CDRom' -and $_.IsReady -and $_.VolumeLabel -eq 'ROGUELAB'})
if ($disc.Count -ne 1) {throw 'Test disc missing'}
$base=$disc[0].RootDirectory.FullName
foreach ($item in $hashes.psobject.Properties) {
    if ((Get-FileHash -LiteralPath (Join-Path $base $item.Name)).Hash -cne $item.Value) {throw 'Disc hash mismatch'}
}
Write-Host 'PASS  Verified trial DVD.'
$null=New-Item -ItemType Directory -Path $dir
Push-Location $dir
try {
    & "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /out:ask.exe (Join-Path $base 'VpsPrompt.cs')
    if ($LASTEXITCODE) {throw 'Guest askpass build failed'}
    $env:SSH_ASKPASS="$dir\ask.exe"
    $env:SSH_ASKPASS_REQUIRE='force'
    $env:DISPLAY='test'
    $scriptName=if ($mode -in 'Inspect','Provision') {'pilot_guest.py'} else {'guest.py'}
    & 'C:\Program Files\NeonLab\Python\python.exe' -B -u (Join-Path $base $scriptName) $ip $key $mode $previous
    if ($LASTEXITCODE) {throw 'Guest trial incomplete'}
} finally {
    Pop-Location
    if ((Split-Path $dir) -ne $env:TEMP -or (Split-Path $dir -Leaf) -notmatch '^rogue-lab-[0-9a-f]{32}$') {throw 'Unexpected directory'}
    foreach ($name in 'known','ask.exe','challenge.tmp','challenge','reply.tmp','reply','fake','fake.pub') {
        if (Test-Path -LiteralPath "$dir\$name") {Remove-Item -LiteralPath "$dir\$name" -Force}
    }
    [IO.Directory]::Delete($dir)
    Write-Host 'PASS  Temporary guest directory removed.'
    Assert-Guest
}
exit 0
'@
& $vbox @drive $iso
if ($LASTEXITCODE) {throw 'Cannot attach data disc'}
try {
    Write-Host "Trial $id ($mode)"
    $job=Start-Job -ScriptBlock $invoke -ArgumentList $root,$code
    try {
        $request=$common+@'
for ($i=0; $i -lt 180; $i++) {
    if (Test-Path -LiteralPath "$dir\challenge") {
        Get-Content -LiteralPath "$dir\challenge" -Raw
        exit 0
    }
    Start-Sleep -Milliseconds 200
}
throw 'Missing challenge. No password read.'
'@
        $challenge=& $invoke $root $request
        if ($challenge -isnot [string] -or $challenge.Trim() -cnotmatch '^([a-zA-Z0-9+/]{512}) (AQAB)$') {throw 'Invalid challenge'}
        Write-Host 'PASS  Received guest challenge.'
        $public=[Security.Cryptography.RSAParameters]::new()
        $public.Modulus=[Convert]::FromBase64String($Matches[1])
        $public.Exponent=[Convert]::FromBase64String($Matches[2])
        $rsa=[Security.Cryptography.RSACng]::new()
        try {
            $rsa.ImportParameters($public)
            if ($Measure -or $PilotAction) {
                $secret=Get-Clipboard -Raw -Format Text
                if (!$secret -or $secret.Length -gt 256 -or $secret -match '[\x00\r\n]') {
                    Write-Host 'STOP  Clipboard format rejected. No credential sent.'
                    throw 'Expected one line in clipboard'
                }
            } else {$secret='probe-only-123'}
            $bytes=[Text.Encoding]::UTF8.GetBytes($secret)
            $sealed=[Convert]::ToBase64String($rsa.Encrypt($bytes,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
        } finally {
            $secret=$null
            if ($bytes) {[Array]::Clear($bytes,0,$bytes.Length)}
            $rsa.Dispose()
        }
        $send=$common+'$value="'+$sealed+'";'+@'
[IO.File]::WriteAllText("$dir\reply.tmp",$value,[Text.Encoding]::ASCII)
[IO.File]::Move("$dir\reply.tmp","$dir\reply")
'@
        Write-Host 'Delivering encrypted response.'
        & $invoke $root $send
        Write-Host 'Guest challenge answered.'
    } finally {
        $null=Wait-Job -Job $job -Timeout 180
        try {
            Receive-Job -Job $job -ErrorAction Continue | Tee-Object -FilePath "$dir\output.txt"
            if ($job.State -ne 'Completed') {throw 'Guest did not finish cleanly.'}
        } finally {
            if ($job.State -ne 'Running') {Remove-Job -Job $job}
        }
    }
} finally {
    $info=& $vbox showvminfo $vm --machinereadable
    $path=($info -match '^"SATA-1-0"=') -replace '^"SATA-1-0"="|"$','' -replace '\\\\','\'
    if ($path -ne $iso) {throw 'Unexpected disc'}
    & $vbox @drive emptydrive
    if ($LASTEXITCODE) {throw 'Check DVD'}
    Write-Host 'PASS  Trial DVD ejected.'
}
