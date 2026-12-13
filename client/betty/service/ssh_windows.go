package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Empty in standard builds. The private MSI pins exactly two literal IPv4
// addresses at link time. Neither profiles nor the control pipe can add hosts.
var sshIPv4Pair string

func withSSH(plan *directPlan, pair string, dns netip.Addr) (*directPlan, error) {
	if pair == "" {
		return plan, nil
	}
	left, right, _ := strings.Cut(pair, ",")
	var hosts [2]uint32
	for i, text := range []string{left, right} {
		ip, err := netip.ParseAddr(text)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip == dns {
			return nil, errors.New("invalid or conflicting SSH destination")
		}
		hosts[i] = ipv4Number(ip)
	}
	if hosts[0] == hosts[1] {
		return nil, errors.New("duplicate SSH destination")
	}
	if plan == nil {
		plan = new(directPlan)
	}
	plan.ssh = hosts
	return plan, nil
}

func (d *directPlan) sshHost(ip uint32) bool {
	return d.ssh[0] != 0 && (ip == d.ssh[0] || ip == d.ssh[1])
}

// Called only after ValidPacketFor has checked IPv4, IHL=5 and total length.
// Never infer a port from fragments. Check the remote port on both paths.
func (d *directPlan) sshPacket(p []byte, ip uint32, outbound bool) bool {
	if !d.sshHost(ip) || len(p) < 40 || p[9] != 6 || binary.BigEndian.Uint16(p[6:8]) & ^uint16(0x4000) != 0 {
		return false
	}
	header := int(p[32]>>4) * 4
	if header < 20 || 20+header > len(p) {
		return false
	}
	if outbound {
		return binary.BigEndian.Uint16(p[22:24]) == 22
	}
	return binary.BigEndian.Uint16(p[20:22]) == 22
}
