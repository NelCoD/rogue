package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"rogue.local/core"
)

type bridgeDevice struct {
	in  chan []byte
	out chan []byte
}

func (d bridgeDevice) ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error) {
	if !wait && len(d.in) == 0 {
		return 0, nil
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case p := <-d.in:
		return copy(dst, p), nil
	}
}

func (d bridgeDevice) WritePacket(p []byte) error { d.out <- bytes.Clone(p); return nil }

func TestRUBridge(t *testing.T) {
	config := core.Settings{Endpoint: netip.MustParseAddr("77.88.8.9"), DNS: netip.MustParseAddr("77.88.8.10")}
	plan, err := loadDirectPlan(countryData, config)
	if err != nil {
		t.Fatal(err)
	}
	dev := bridgeDevice{make(chan []byte, 8), make(chan []byte, 8)}
	metrics := new(core.Metrics)
	b, err := newDirectBridge(t.Context(), dev, plan, 1, metrics)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	for _, c := range []struct {
		ip   string
		port uint16
		ok   bool
	}{
		{"77.88.8.8", 443, true}, {"77.88.8.8", 53, false}, {"77.88.8.8", 0, false},
		{"77.88.8.9", 443, false}, {"77.88.8.10", 443, false}, {"2.16.22.1", 80, false},
	} {
		target := tcpip.AddrFrom4(netip.MustParseAddr(c.ip).As4())
		_, ok := b.target(stack.TransportEndpointID{LocalAddress: target, LocalPort: c.port}, 6)
		if ok != c.ok {
			t.Fatalf("incorrect decision for %v", c)
		}
	}
	// A truncated direct datagram must be consumed locally even if there is
	// no valid UDP session. No external socket is opened by this test.
	packet := func(dst string) []byte {
		p := make([]byte, 20)
		p[0], p[8], p[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		copy(p[12:], core.Device.Addr().AsSlice())
		copy(p[16:], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	var buf [core.MTU]byte
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, ip := range []string{"2.16.22.1", "77.88.8.10", "203.0.113.4"} {
		want := packet(ip)
		dev.in <- packet("77.88.8.8")
		dev.in <- want
		n, err := b.ReadPacket(ctx, buf[:], true)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatal(ip, err)
		}
	}
	metrics.Outage.Store(true)
	dev.in <- packet("77.88.8.8")
	if n, err := b.ReadPacket(ctx, buf[:], false); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if got, _ := metrics.Snapshot(); got.Direct.SentBytes != 80 || got.DirectDuringOutage.SentBytes != 20 || got.SentBytes != 0 {
		t.Fatal(got)
	}
	for range 3 {
		b.idle()
		b.stopIdle()
	}
	b.idle()
}

func TestRURejectMissingInterface(t *testing.T) {
	if _, err := newDirectBridge(t.Context(), nil, nil, 0, new(core.Metrics)); err == nil {
		t.Fatal("unbound sockets may reenter Wintun")
	}
}
