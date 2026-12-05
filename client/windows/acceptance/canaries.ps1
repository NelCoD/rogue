# Run in a separate terminal during each transition. Use controlled, distinct
# unicast targets with routed IPv4 and IPv6, and a DNS server on the underlay.
param([Parameter(Mandatory)][ipaddress]$IPv4,
      [Parameter(Mandatory)][ipaddress]$IPv6,
      [Parameter(Mandatory)][ipaddress]$Dns,
      [int]$Seconds = 120)
$ErrorActionPreference = "Stop"
$v4 = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
$v6 = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
$d = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
$targets = @(
    @{ Socket=$v4; Peer=[Net.IPEndPoint]::new($IPv4, 16101); Data=[byte[]](17, 4) },
    @{ Socket=$v6; Peer=[Net.IPEndPoint]::new($IPv6, 16102); Data=[byte[]](17, 6) },
    # Standard DNS query for the root SOA, no user data.
    @{ Socket=$d; Peer=[Net.IPEndPoint]::new($Dns, 53); Data=[byte[]](42,1,1,0,0,1,0,0,0,0,0,0,0,0,6,0,1) }
)
$timer = [Diagnostics.Stopwatch]::StartNew()
$attempts = 0
try {
    while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
        foreach ($t in $targets) {
            try { [void]$t.Socket.Send($t.Data, $t.Data.Length, $t.Peer) }
            catch [Net.Sockets.SocketException] { } # WFP may reject a send locally.
        }
        $attempts++
        Start-Sleep -Milliseconds 100
    }
} finally {
    $v4.Dispose()
    $v6.Dispose()
    $d.Dispose()
    Write-Output "Attempted $attempts datagrams per target. Verify delivery on the external observer."
}
