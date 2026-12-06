#!/bin/sh
set -eu
for spec in a:201 b:202; do
    tap=tap-${spec%:*}
    n=${spec#*:}
    ip tuntap add dev "$tap" mode tap
    ip link set "$tap" up
    ip addr add "192.168.$n.1/24" dev "$tap"
    ip -6 addr add "fd77:$n::1/64" dev "$tap"
done
ip addr add 198.18.11.10/32 dev lo
ip addr add 198.18.11.53/32 dev lo
ip -6 addr add fd77:ff::10/128 dev lo
# The regular VM uses the isolated gateway. A disposable live VM permits
# forwarding to the one public socket from the operator's client profile.
gateway=10.77.0.2
port=4433
if [ -n "${ROGUE_LIVE_ENDPOINT:-}" ]; then
    gateway=$(python3 -c 'import ipaddress,sys; print(ipaddress.IPv4Address(sys.argv[1]))' "$ROGUE_LIVE_ENDPOINT")
    port=$(python3 -c 'import sys; p=int(sys.argv[1]); sys.exit(1) if not 1<=p<=65535 else print(p)' "$ROGUE_LIVE_PORT")
fi
nft -f - <<NFT
table inet labvm {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname { "tap-a", "tap-b" } oifname "eth0" ip daddr $gateway tcp dport $port accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" ip saddr { 192.168.201.0/24, 192.168.202.0/24 } masquerade
  }
}
NFT
python3 /lab/sinks.py &
exec dnsmasq --keep-in-foreground --no-resolv --no-hosts --interface=tap-a --interface=tap-b \
    --listen-address=198.18.11.53 --bind-dynamic --enable-ra --dhcp-authoritative \
    --ra-param=tap-a,30,1800 --ra-param=tap-b,30,1800 \
    --dhcp-range=192.168.201.30,192.168.201.90,255.255.255.0,12h \
    --dhcp-range=192.168.202.30,192.168.202.90,255.255.255.0,12h \
    --dhcp-range=::,constructor:tap-a,ra-only,64,12h --dhcp-range=::,constructor:tap-b,ra-only,64,12h \
    --dhcp-option=6,198.18.11.53 --address=/direct.rogue.test/198.18.11.10 --log-facility=-
