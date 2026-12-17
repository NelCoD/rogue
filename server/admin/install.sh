#!/bin/sh
# Sent through the pinned, one-time root SSH connection. Only public values
# and the SHA-256 of the companion binary are substituted. stdin = binary.
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd /
test "$(id -u)" = 0 && test "$(uname -m)" = x86_64 || exit 10
systemctl is-active --quiet betty-control.service || exit 11
test -d /opt && test -d /etc/systemd/system || exit 12
base=/etc/betty-admin
bin=/opt/betty-admin/bridge
units=/etc/systemd/system
user=betty-admin
tmp=$(mktemp -d /opt/.betty-admin.XXXXXXXX)
cleanup() {
  rm -f "$tmp/bridge" "$tmp/hello.der" "$tmp/authorized_keys"
  rmdir "$tmp"
}
trap cleanup EXIT
cat > "$tmp/bridge"
echo "@SHA256@  $tmp/bridge" | sha256sum --check --status || exit 13
chmod 700 "$tmp/bridge"
"$tmp/bridge" check || exit 14
printf '%s' '@HELLO@' | base64 -d > "$tmp/hello.der"
printf '%s\n' 'restrict,command="/opt/betty-admin/bridge" ecdsa-sha2-nistp256 @SSH@ Betty-Admin' > "$tmp/authorized_keys"
ssh-keygen -l -f "$tmp/authorized_keys" >/dev/null || exit 15

# A retry can only reuse the same installation. Never replace another key.
if [ -e "$base" ] || [ -e /opt/betty-admin ] || getent passwd "$user" >/dev/null; then
  cmp -s "$tmp/hello.der" "$base/hello.der" &&
  cmp -s "$tmp/authorized_keys" "$base/.ssh/authorized_keys" &&
  cmp -s "$tmp/bridge" "$bin" &&
  systemctl is-active --quiet betty-admin.socket || exit 16
  echo READY
  exit 0
fi
for name in betty-admin.socket betty-admin@.service; do
  test ! -e "$units/$name" && test ! -L "$units/$name" || exit 16
done
if getent group "$user" >/dev/null || getent passwd betty-check >/dev/null; then exit 16; fi
test ! -e /run/betty-admin.sock || exit 16
install -d -m 755 /opt/betty-admin
created=no
rollback() {
  systemctl disable --now betty-admin.socket >/dev/null 2>&1 || :
  if [ "$created" = yes ]; then userdel "$user" || :; fi
  rm -f "$units/betty-admin.socket" "$units/betty-admin@.service" "$base/.ssh/authorized_keys" "$base/hello.der" "$bin"
  rmdir "$base/.ssh" "$base" /opt/betty-admin 2>/dev/null || :
  systemctl daemon-reload || :
  cleanup
}
trap rollback EXIT
install -m 755 "$tmp/bridge" "$bin"
install -d -m 755 "$base" "$base/.ssh"
install -m 644 "$tmp/hello.der" "$base/hello.der"
install -m 644 "$tmp/authorized_keys" "$base/.ssh/authorized_keys"
useradd --system --user-group --no-create-home --home-dir "$base" --shell "$bin" "$user"
created=yes
cat > "$units/betty-admin.socket" <<'SOCKET'
[Unit]
Description=Betty Admin private socket

[Socket]
ListenStream=/run/betty-admin.sock
SocketUser=root
SocketGroup=betty-admin
SocketMode=0660
Accept=yes
MaxConnections=4
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
SOCKET
cat > "$units/betty-admin@.service" <<'SERVICE'
[Unit]
Description=Betty Admin verified session

[Service]
ExecStart=/opt/betty-admin/bridge serve
DynamicUser=yes
User=betty-check
SupplementaryGroups=betty-control
LoadCredential=panel:/var/lib/betty/control/admin.token
StandardInput=socket
StandardOutput=socket
StandardError=null
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateDevices=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
CapabilityBoundingSet=
RestrictSUIDSGID=yes
RuntimeMaxSec=8h
UMask=0077
SERVICE
chmod 644 "$units/betty-admin.socket" "$units/betty-admin@.service"
systemctl daemon-reload
systemctl enable --now betty-admin.socket
systemctl is-active --quiet betty-admin.socket
test -S /run/betty-admin.sock
trap cleanup EXIT
echo READY
