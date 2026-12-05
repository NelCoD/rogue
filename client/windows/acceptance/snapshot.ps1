# Compare the sorted output from the same VM and uplink. Omit lifetimes and counters.
$ErrorActionPreference = "Stop"
$rows = @(
    foreach ($store in @("ActiveStore", "PersistentStore")) {
        foreach ($r in Get-NetRoute -PolicyStore $store) {
            "route|$store|$($r.AddressFamily)|$($r.InterfaceIndex)|$($r.DestinationPrefix)|$($r.NextHop)|$($r.RouteMetric)|$($r.Protocol)"
        }
    }
    foreach ($d in Get-DnsClientServerAddress) {
        "dns|$($d.InterfaceIndex)|$($d.AddressFamily)|$($d.ServerAddresses -join ',')"
    }
    foreach ($i in Get-NetIPInterface) {
        "interface|$($i.ifIndex)|$($i.InterfaceAlias)|$($i.AddressFamily)|$($i.NlMtu)|$($i.InterfaceMetric)|$($i.AutomaticMetric)"
    }
)
$rows | Sort-Object
