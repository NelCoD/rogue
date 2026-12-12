package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestManagedPacketScope(t *testing.T) {
	p := testPolicy(t)
	p.multi = true
	p.deny = append(p.deny, netip.MustParsePrefix("10.253.240.0/22"))
	rules := p.rules()
	for _, s := range []string{`iifname "rogue*" jump from_peer`, "ip saddr != 10.253.240.0/22 drop", "ip daddr 10.253.240.0/22 drop"} {
		if !strings.Contains(rules, s) {
			t.Fatal(s)
		}
	}
	for i := range 256 {
		slot := uint8(i)
		a := netip.MustParseAddr(slotAddress(slot, 2))
		if p.permits(a) {
			t.Fatal("device reachable from other peers")
		}
		pkt := make([]byte, 28)
		pkt[0], pkt[9] = 0x45, 17
		binary.BigEndian.PutUint16(pkt[2:], 28)
		copy(pkt[12:], a.AsSlice())
		if !validFor(pkt, true, slot) || validFor(pkt, true, slot+1) || validFor(pkt, false, slot) {
			t.Fatal("bad source validation")
		}
	}
}
