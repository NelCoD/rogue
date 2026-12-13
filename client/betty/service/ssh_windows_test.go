package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"rogue.local/core"
)

const testPair = "192.0.2.1,198.51.100.2"

func TestSSHBridgeTCPDispatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	app, err := core.NewLocalStack(func(r *tcp.ForwarderRequest) { r.Complete(true) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { app.Stack.Close(); app.Stack.Wait(); app.Link.Close() }()
	addr := tcpip.AddrFrom4(core.Device.Addr().As4())
	if e := app.Stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	plan, err := withSSH(nil, testPair, netip.MustParseAddr("203.0.113.1"))
	if err != nil {
		t.Fatal(err)
	}
	dev := bridgeDevice{make(chan []byte, 8), make(chan []byte, 8)}
	b, err := newDirectBridge(ctx, dev, plan, 1, new(core.Metrics))
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	// Stop before connect. No traffic leaves the machine. A failed direct dial
	// must produce a reset on the reverse path, never a fallback into the VPN.
	dials := make(chan string, 2)
	b.dialer.Control = func(network, address string, _ syscall.RawConn) error {
		dials <- network + " " + address
		return errors.New("test refusal")
	}
	done := make(chan error, 1)
	go func() {
		c, err := gonet.DialContextTCP(ctx, app.Stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 2}), Port: 22}, ipv4.ProtocolNumber)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	syn := app.Link.ReadContext(ctx)
	if syn == nil {
		t.Fatal("missing SYN")
	}
	view := syn.ToView()
	dev.in <- append([]byte(nil), view.AsSlice()...)
	view.Release()
	syn.DecRef()
	var buf [core.MTU]byte
	if n, err := b.ReadPacket(ctx, buf[:], false); n != 0 || err != nil {
		t.Fatal("SYN entered the VPN", n, err)
	}
	select {
	case got := <-dials:
		if got != "tcp4 198.51.100.2:22" {
			t.Fatal("wrong dial", got)
		}
	case <-ctx.Done():
		t.Fatal("no direct dial")
	}
	select {
	case rst := <-dev.out:
		if len(rst) < 40 || rst[33]&4 == 0 {
			t.Fatal("expected TCP reset")
		}
		app.Inject(rst)
	case <-ctx.Done():
		t.Fatal("missing response")
	}
	select {
	case err := <-done:
		if err == nil || ctx.Err() != nil {
			t.Fatal("expected immediate rejection", err)
		}
	case <-ctx.Done():
		t.Fatal("reset not delivered")
	}
}

func TestSSHBuildPolicy(t *testing.T) {
	dns := netip.MustParseAddr("203.0.113.1")
	if p, err := withSSH(nil, "", dns); err != nil || p != nil {
		t.Fatal("default build changed full mode")
	}
	for _, input := range []string{"192.0.2.1", ",", testPair + ",203.0.113.9", "192.0.2.1,192.0.2.1",
		"192.0.2.1,::1", "192.0.2.1,10.1.1.1", "192.0.2.1,224.1.1.1", "192.0.2.1,203.0.113.1",
		"192.0.2.1,198.51.100.2:22", "192.0.2.1,198.51.100.0/24", "192.0.2.1,example.com"} {
		if _, err := withSSH(nil, input, dns); err == nil {
			t.Fatalf("accepted invalid input %s", input)
		}
	}
}

func sshFrame(remote netip.Addr, out bool, proto byte, port uint16) []byte {
	p := make([]byte, 40)
	p[0], p[6], p[8], p[9], p[32] = 0x45, 0x40, 64, proto, 0x50
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	src, dst := core.Device.Addr(), remote
	sp, dp := uint16(50800), port
	if !out {
		src, dst = dst, src
		sp, dp = dp, sp
	}
	copy(p[12:], src.AsSlice())
	copy(p[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(p[20:], sp)
	binary.BigEndian.PutUint16(p[22:], dp)
	return p
}

func TestSSHOnlyTwoHostsTCP22(t *testing.T) {
	cfg := core.Settings{Endpoint: netip.MustParseAddr("192.0.2.1"), DNS: netip.MustParseAddr("203.0.113.1")}
	for _, ru := range []bool{false, true} {
		var old *directPlan
		if ru {
			old = new(directPlan)
			ip := ipv4Number(netip.MustParseAddr("203.0.113.8"))
			old.add(ip, ip)
		}
		p, err := withSSH(old, testPair, cfg.DNS)
		if err != nil {
			t.Fatal(err)
		}
		b := &directBridge{plan: p, dev: bridgeDevice{}}
		for _, tc := range []struct {
			addr  string
			proto byte
			port  uint16
			want  bool
		}{
			{"192.0.2.1", 6, 22, true}, {"198.51.100.2", 6, 22, true},
			{"192.0.2.1", 6, 21, false}, {"198.51.100.2", 6, 23, false},
			{"192.0.2.1", 6, 4434, false}, {"198.51.100.2", 6, 4433, false},
			{"192.0.2.1", 17, 22, false}, {"198.51.100.2", 17, 22, false},
			{"198.51.100.2", 6, 53, false}, {"198.51.100.2", 6, 443, false},
			{"198.51.100.2", 1, 22, false}, {"192.0.2.2", 6, 22, false},
			{"198.51.100.1", 6, 22, false}, {"203.0.113.1", 6, 22, false},
			{"203.0.113.8", 6, 443, ru}, {"203.0.113.8", 17, 22, ru},
		} {
			remote := netip.MustParseAddr(tc.addr)
			id := stack.TransportEndpointID{LocalAddress: tcpip.AddrFrom4(remote.As4()), LocalPort: tc.port}
			if _, ok := b.target(id, tc.proto); ok != tc.want {
				t.Fatalf("dial target %+v ru=%v", tc, ru)
			}
			for _, out := range []bool{true, false} {
				f := sshFrame(remote, out, tc.proto, tc.port)
				if b.directPacket(f, out) != tc.want {
					t.Fatalf("packet %+v ru=%v outbound=%v", tc, ru, out)
				}
				if b.directPacket(f, !out) {
					t.Fatal("wrong direction")
				}
			}
		}
		// Only the active relay is excluded from Wintun. Germany still uses the
		// normal VPN route, so other ports cannot escape via a system /32.
		covered := false
		for _, r := range protectedRoutes(cfg) {
			if r.Contains(cfg.Endpoint) {
				t.Fatal("relay routing loop")
			}
			covered = covered || r.Contains(netip.MustParseAddr("198.51.100.2"))
		}
		if !covered {
			t.Fatal("gateway lost VPN route")
		}
	}
}

func TestSSHRejectMalformedAndLocalPort(t *testing.T) {
	p, err := withSSH(nil, testPair, netip.MustParseAddr("203.0.113.1"))
	if err != nil {
		t.Fatal(err)
	}
	b := &directBridge{plan: p, dev: bridgeDevice{}}
	remote := netip.MustParseAddr("198.51.100.2")
	for _, out := range []bool{true, false} {
		f := sshFrame(remote, out, 6, 443)
		if out {
			binary.BigEndian.PutUint16(f[20:], 22)
		} else {
			binary.BigEndian.PutUint16(f[22:], 22)
		}
		if b.directPacket(f, out) {
			t.Fatal("matched local port 22")
		}
		for _, bad := range [][2]byte{{6, 32}, {7, 1}, {32, 0}, {32, 0xf0}, {0, 0x46}} {
			f := sshFrame(remote, out, 6, 22)
			f[bad[0]] = bad[1]
			if b.directPacket(f, out) {
				t.Fatal("malformed SSH matched")
			}
		}
		for n := 0; n < 40; n++ {
			f := sshFrame(remote, out, 6, 22)
			binary.BigEndian.PutUint16(f[2:], uint16(n))
			if b.directPacket(f[:n], out) {
				t.Fatal("truncated packet")
			}
		}
	}
}
