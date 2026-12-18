//go:build darwin || windows || android

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"rogue.local/core"
	"rogue.local/core/testutil"
)

// Android must be able to veto a physical socket before connect(2). Neither
// transport may retry without the supplied dialer or contact the inner port.
func TestProfileRelayRequiresSocketProtection(t *testing.T) {
	_, cert, key := testutil.Identity(t, "gateway.test")
	defer clear(key)
	refused := errors.New("socket protection refused")
	dialer := &net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
		if addr != "192.0.2.1:4433" {
			return errors.New("wrong outer endpoint")
		}
		return refused
	}}
	for _, kind := range []string{"TLS", "SSH"} {
		t.Run(kind, func(t *testing.T) {
			id := &core.Identity{
				Settings: core.Settings{
					Endpoint: netip.MustParseAddr("192.0.2.1"), Port: 4433, ServerName: "gateway.test",
					DNS: netip.MustParseAddr("192.0.2.2"), Subnet: netip.MustParsePrefix("10.77.0.0/24"),
				},
				CA: cert, Certificate: cert, PrivateKey: key,
			}
			if kind == "SSH" {
				id.SSH = &core.SSHProfile{User: "betty", HostKey: make([]byte, 32), Seed: make([]byte, 32), GatewayPort: 14433}
			}
			attempt, release, err := profileRelayWithDialer(id, dialer)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if err := attempt(ctx, nil, nil, core.Observer{}); !errors.Is(err, refused) {
				t.Fatal("lost socket protection error", err)
			}
		})
	}
}
