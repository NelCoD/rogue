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

func slotAddress(slot uint8, host uint8) string {
	return netip.AddrFrom4([4]byte{10, 253, 240 + slot/64, host + 4*(slot%64)}).String()
}
func clearFlows(slot uint8) error {
	args := []string{"-D", "-f", "ipv4", "--orig-src", slotAddress(slot, 2)}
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

// The same immutable policy gates local TCP dials, packets before the TUN
// write, and nftables forwarding. A lab network narrows access to that prefix.
type addressPolicy struct {
	multi bool
	deny  []netip.Prefix
	lab   netip.Prefix
}

func newPolicy(allowed, blocked, routes string, local []net.Addr) (*addressPolicy, error) {
	private := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	p := new(addressPolicy)
	if allowed != "" {
		lab, err := netip.ParsePrefix(allowed)
		if err != nil || !lab.Addr().Is4() || !lab.Addr().IsPrivate() || lab != lab.Masked() {
			return nil, errors.New("invalid private lab prefix")
		}
		// A supernet starting at a private address may include public space.
		for _, cidr := range private {
			rfc1918 := netip.MustParsePrefix(cidr)
			if rfc1918.Contains(lab.Addr()) && lab.Bits() >= rfc1918.Bits() {
				p.lab = lab
				break
			}
		}
		if !p.lab.IsValid() {
			return nil, errors.New("lab prefix extends outside RFC1918")
		}
	}
	nets := strings.Fields("0.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 168.63.129.16/32 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 10.253.240.0/30")
	if !p.lab.IsValid() {
		nets = append(nets, private...)
		if blocked == "" {
			return nil, errors.New("ROGUE_BLOCKED_NETWORKS must include public VPS addresses")
		}
	}
	if blocked != "" {
		nets = append(nets, strings.Split(blocked, ",")...)
	}
	words := strings.Fields(routes)
	for i, w := range words {
		if w == "via" {
			if i+1 == len(words) {
				return nil, errors.New("invalid default route")
			}
			nets = append(nets, words[i+1]+"/32")
		}
	}
	for _, cidr := range nets {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return nil, errors.New("invalid protected IPv4 network")
		}
		p.deny = append(p.deny, prefix)
	}
	for _, addr := range local {
		if ip, ok := addr.(*net.IPNet); ok && ip.IP.To4() != nil {
			p.deny = append(p.deny, netip.PrefixFrom(netip.AddrFrom4([4]byte(ip.IP.To4())), 32))
		}
	}
	return p, nil
}

func (p *addressPolicy) permits(ip netip.Addr) bool {
	if p == nil || !ip.Is4() || (p.lab.IsValid() && !p.lab.Contains(ip)) {
		return false
	}
	for _, prefix := range p.deny {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func (p *addressPolicy) rules() string {
	var protect strings.Builder
	source := peerIP
	if p.multi {
		source = "10.253.240.0/22"
	}
	for _, prefix := range p.deny {
		fmt.Fprintf(&protect, "ip daddr %s drop\n", prefix)
	}
	if p.lab.IsValid() {
		fmt.Fprintf(&protect, "ip daddr != %s drop\n", p.lab)
	}
	return fmt.Sprintf(`add table ip rogue_gateway
delete table ip rogue_gateway
table ip rogue_gateway {
 chain input {
  type filter hook input priority filter; policy accept;
  iifname "rogue*" drop
 }
 chain from_peer {
  ip saddr != %[1]s drop
  oifname != "eth0" drop
  fib daddr type != unicast drop
  %[2]s
  ct state invalid drop
  ip protocol != { udp, icmp } drop
  accept
 }
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname "rogue*" jump from_peer
  iifname "eth0" oifname "rogue*" ip daddr %[1]s ct state established,related accept
  oifname "rogue*" drop
  ip daddr %[1]s drop
 }
 chain postrouting_v4 {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "rogue*" oifname "eth0" ip saddr %[1]s masquerade
 }
}
`, source, protect.String())
}

func (g *gateway) firewall() error {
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
	local, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	allowed := os.Getenv("ROGUE_ALLOWED_NETWORK")
	if allowed != "" && os.Getenv("ROGUE_BENCH") != "1" {
		return errors.New("private lab network requires ROGUE_BENCH=1")
	}
	g.policy, err = newPolicy(allowed, os.Getenv("ROGUE_BLOCKED_NETWORKS"), routes, local)
	if err != nil {
		return err
	}
	if g.feed != nil {
		g.policy.multi = true
		g.policy.deny = append(g.policy.deny, netip.MustParsePrefix("10.253.240.0/22"))
	}
	rules := g.policy.rules()
	if g.sshGateway {
		// In the dedicated bridge network only the host's loopback
		// forwarder should be able to reach the TLS listener.
		fields := strings.Fields(routes)
		if len(fields) < 3 || fields[0] != "default" || fields[1] != "via" {
			return errors.New("missing SSH bridge gateway")
		}
		host, parseErr := netip.ParseAddr(fields[2])
		if parseErr != nil || !host.Is4() || !host.IsPrivate() {
			return errors.New("expected a private SSH bridge gateway")
		}
		rules += fmt.Sprintf("add rule ip rogue_gateway input tcp dport 4433 ip saddr != %s drop\n", host)
	}
	_, err = command(rules, "nft", "-f", "-")
	return err
}

func openTun(bounded bool, slot uint8) (int, error) {
	name := fmt.Sprintf("rogue%d", slot)
	req, err := unix.NewIfreq(name)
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
		_, err = command("", "ip", "addr", "add", slotAddress(slot, 1)+"/30", "dev", name)
	}
	if err == nil {
		args := []string{"link", "set", "dev", name, "mtu", fmt.Sprint(mtu), "up"}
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
