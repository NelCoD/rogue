package core

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestTunnelSlots(t *testing.T) {
	if Tunnel(0) != Device {
		t.Fatal("standalone profile address changed")
	}
	seen := map[netip.Prefix]bool{}
	for i := range 256 {
		net := Tunnel(uint8(i))
		if seen[net.Masked()] {
			t.Fatal("overlapping addresses")
		}
		seen[net.Masked()] = true
		p := make([]byte, 28)
		p[0], p[9] = 0x45, 17
		binary.BigEndian.PutUint16(p[2:], 28)
		copy(p[12:], net.Addr().AsSlice())
		if !ValidPacketFor(p, true, net.Addr().As4()) || ValidPacketFor(p, true, Tunnel(uint8(i+1)).Addr().As4()) {
			t.Fatal("wrong session accepted")
		}
	}
}
