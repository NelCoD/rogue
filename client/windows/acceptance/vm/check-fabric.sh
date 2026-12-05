#!/bin/sh
# A diskless, disposable probe. Uses exactly the Windows guest's two TAPs.
# Needs the Windows VM powered off, plus a copy of the local WSL kernel.
set -eu
test ! -S /run/rogue-vm/qmp
test -s /media/lab/wsl-kernel
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/lib" "$work/proc" "$work/sys" "$work/dev"
cp /bin/busybox "$work/bin/"
cp /lib/ld-musl-x86_64.so.1 "$work/lib/"
for app in sh mount ip sleep poweroff nslookup ping nc; do
    ln -s busybox "$work/bin/$app"
done
cat > "$work/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
ip link set lo up
for nic in eth0 eth1; do
    read -r mac < "/sys/class/net/$nic/address" || break
    case "$mac" in
        52:54:00:52:01:0a) n=201 ;;
        52:54:00:52:01:0b) n=202 ;;
        *) break ;;
    esac
    ip link set "$nic" up
    ip addr add "192.168.$n.42/24" dev "$nic"
    ip -6 addr add "fd77:$n::42/64" dev "$nic"
    ip route replace default via "192.168.$n.1" dev "$nic"
    ip -6 route replace default via "fd77:$n::1" dev "$nic"
    sleep 3
    echo "PROBE $mac begin"
    if ping -c 1 -W 2 198.18.11.10 >/dev/null && ping -6 -c 1 -W 2 fd77:ff::10 >/dev/null; then
        echo "PROBE $mac ipv4-ipv6-return-ok"
    fi
    printf 'lab4\n' | nc -u -w 1 198.18.11.10 16101
    printf 'lab6\n' | nc -u -w 1 fd77:ff::10 16102
    if nslookup -type=A preflight.direct.rogue.test 198.18.11.53 | /bin/busybox grep -q '198.18.11.10'; then
        echo "PROBE $mac underlay-dns-ok"
    fi
    if nc -z -w 2 10.77.0.2 4433; then echo "PROBE $mac gateway-tcp-ok"; fi
    if ! nc -z -w 2 10.77.0.10 16000; then echo "PROBE $mac direct-echo-denied"; fi
    ip link set "$nic" down
done
poweroff -f
INIT
chmod +x "$work/init"
archive=/run/rogue-vm/fabric-check.cpio.gz
(cd "$work" && find . | cpio -o -H newc 2>/dev/null | gzip -c > "$archive")
qemu-system-x86_64 -name Rogue-Fabric-Preflight -machine q35,accel=kvm -cpu host -smp 1 -m 256 \
    -nodefaults -no-reboot -display none -serial stdio \
    -kernel /media/lab/wsl-kernel -initrd "$archive" -append 'console=ttyS0 quiet rdinit=/init panic=1' \
    -netdev tap,id=a,ifname=tap-a,script=no,downscript=no -device virtio-net-pci,netdev=a,mac=52:54:00:52:01:0a \
    -netdev tap,id=b,ifname=tap-b,script=no,downscript=no -device virtio-net-pci,netdev=b,mac=52:54:00:52:01:0b
