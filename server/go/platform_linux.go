package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const peerIP = "10.253.240.2"

func command(input, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func clearFlows() error {
	args := []string{"-D", "-f", "ipv4", "--orig-src", peerIP}
	_, err := command("", "conntrack", args...)
	var status *exec.ExitError
	if err != nil && (!errors.As(err, &status) || status.ExitCode() != 1) {
		return err
	}
	args[0] = "-L"
	left, err := command("", "conntrack", args...)
	if err != nil || left != "" {
		return errors.New("conntrack cleanup unverified")
	}
	return nil
}

// Preserve the Python gateway's policy. Emit distinct drop rules so overlapping
// provider exclusions cannot invalidate a set or override a private exception.
func rules(allowed, blocked, routes string) (string, error) {
	var protect strings.Builder
	nets := strings.Fields("0.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 10.253.240.0/30")
	if blocked != "" {
		nets = append(nets, strings.Split(blocked, ",")...)
	}
	words := strings.Fields(routes)
	for i, w := range words {
		if w == "via" {
			if i+1 == len(words) {
				return "", errors.New("invalid default route")
			}
			nets = append(nets, words[i+1]+"/32")
		}
	}
	for _, cidr := range nets {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return "", errors.New("invalid protected IPv4 network")
		}
		fmt.Fprintf(&protect, "ip daddr %s drop\n", p)
	}
	exception := ""
	if allowed != "" {
		p, err := netip.ParsePrefix(allowed)
		ok := false
		for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
			priv := netip.MustParsePrefix(s)
			if err == nil && p == p.Masked() && priv.Contains(p.Addr()) && p.Bits() >= priv.Bits() {
				ok = true
			}
		}
		if !ok {
			return "", errors.New("invalid private exception")
		}
		exception = "ip daddr " + p.String() + " accept"
	}
	return fmt.Sprintf(`add table ip rogue_gateway
delete table ip rogue_gateway
table ip rogue_gateway {
 chain input {
  type filter hook input priority filter; policy accept;
  iifname "rogue0" drop
 }
 chain from_peer {
  ip saddr != %[1]s drop
  oifname != "eth0" drop
  fib daddr type != unicast drop
  %[2]s
  ct state invalid drop
  ip protocol != { tcp, udp, icmp } drop
  %[3]s
  ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
  accept
 }
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "rogue0" jump from_peer
  iifname "eth0" oifname "rogue0" ip daddr %[1]s ct state established,related accept
  oifname "rogue0" drop
  ip daddr %[1]s drop
 }
 chain postrouting_v4 {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "rogue0" oifname "eth0" ip saddr %[1]s masquerade
 }
}
`, peerIP, protect.String(), exception), nil
}

func firewall() error {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), []byte("1")) {
		return errors.New("IPv4 forwarding required")
	}
	if _, err = command("", "ip", "link", "show", "dev", "eth0"); err != nil {
		return err
	}
	routes, err := command("", "ip", "-4", "route", "show", "default")
	if err != nil {
		return err
	}
	policy, err := rules(os.Getenv("ROGUE_ALLOWED_NETWORK"), os.Getenv("ROGUE_BLOCKED_NETWORKS"), routes)
	if err != nil {
		return err
	}
	_, err = command(policy, "nft", "-f", "-")
	return err
}

func openTun(bounded bool) (int, error) {
	req, err := unix.NewIfreq("rogue0")
	if err != nil {
		return -1, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_TUN_EXCL | unix.IFF_NO_PI)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req)
	if err == nil {
		_, err = command("", "ip", "addr", "add", "10.253.240.1/30", "dev", "rogue0")
	}
	if err == nil {
		args := []string{"link", "set", "dev", "rogue0", "mtu", fmt.Sprint(mtu), "up"}
		if bounded {
			args = append(args, "txqueuelen", "32")
		}
		_, err = command("", "ip", args...)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func configure(c *net.TCPConn, bounded bool) error {
	if err := c.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 60 * time.Second, Interval: 15 * time.Second, Count: 3}); err != nil {
		return err
	}
	if !bounded {
		return nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var result error
	err = raw.Control(func(fd uintptr) {
		result = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 8192)
	})
	if err != nil {
		return err
	}
	return result
}

// Close the descriptor only after both readers and the dispatcher have joined.
func waitTun(ctx context.Context, fd int, event int16) error {
	fds := []unix.PollFd{{Fd: int32(fd), Events: event}}
	for ctx.Err() == nil {
		n, err := unix.Poll(fds, 100)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n > 0 {
			if fds[0].Revents&event == 0 {
				return errors.New("TUN unavailable")
			}
			return nil
		}
	}
	return ctx.Err()
}
