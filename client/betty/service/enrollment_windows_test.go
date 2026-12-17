package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"rogue.local/core"
	"rogue.local/core/testutil"
	"testing"
)

func TestInterruptedEnrollmentRejectsAlternateLineBreaks(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("203.0.113.42")},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root := base64.RawURLEncoding.EncodeToString(der)
	prefix := core.InvitePrefix + "203.0.113.42:8443/"
	suffix := "/" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	link := prefix + root + suffix
	s := installation{data: t.TempDir(), ownerSID: "S-1-5-18"}
	var pending []byte
	attempts := 0
	interrupted := func(_ core.Invitation, _ context.Context, key []byte) ([]core.Identity, error) {
		attempts++
		if pending == nil {
			pending = bytes.Clone(key)
			t.Cleanup(func() { clear(pending) })
		} else if !bytes.Equal(pending, key) {
			t.Fatal("repeat generated a second device key")
		}
		return nil, core.ErrController
	}
	for _, text := range []string{link, "\n " + link + " \r\n"} {
		if err := s.enrollWith(text, interrupted); !errors.Is(err, core.ErrController) {
			t.Fatal(err)
		}
		for _, separator := range []string{"\r", "\n", "\r\n"} {
			wrapped := prefix + root[:60] + separator + root[60:] + suffix
			if err := s.enrollWith(wrapped, interrupted); !errors.Is(err, core.ErrInvitation) {
				t.Fatal("wrapped CA accepted", err)
			}
		}
	}
	files, err := os.ReadDir(s.data)
	if err != nil || attempts != 2 || len(files) != 1 {
		t.Fatal("unexpected pending enrollments", attempts, len(files), err)
	}
}

func TestAtomicRouteRefresh(t *testing.T) {
	s := installation{data: t.TempDir(), ownerSID: "S-1-5-18"}
	_, cert, key := testutil.Identity(t, "device.test")
	p := core.Settings{Endpoint: netip.MustParseAddr("203.0.113.42"), ServerName: "gateway.test", Port: 4433, Subnet: netip.MustParsePrefix("1.1.1.1/32"), DNS: netip.MustParseAddr("1.1.1.1")}
	if err := s.storeIdentity(&core.Identity{Settings: p}); err != nil {
		t.Fatal(err)
	}
	old, _ := s.cards()
	generate := func(n int) []core.Identity {
		var ids []core.Identity
		for i := range n {
			p.Port = uint16(5000 + i)
			ids = append(ids, core.Identity{Settings: p, Registration: &core.Enrollment{Slot: 2, Address: "registration.test", InviteDigest: "test-digest"}, PrivateKey: bytes.Clone(key), Certificate: cert})
		}
		return ids
	}
	if err := s.replaceRoutes(generate(3), true); err != nil {
		t.Fatal(err)
	}
	rows, err := s.cards()
	if err != nil || len(rows) != 4 || !rows[0].Managed || rows[3].Managed {
		t.Fatal("missing route", err)
	}
	sealed, err := os.ReadFile(s.profilePath())
	if err != nil || bytes.Contains(sealed, key) || bytes.Contains(sealed, cert) || bytes.Contains(sealed, []byte("registration.test")) {
		t.Fatal("exposed credentials")
	}
	if err = s.selectProfile(old[0].ID); err != nil {
		t.Fatal(err)
	}
	if id, err := s.enrolledProfile("test-digest"); err != nil || id == "" || id == old[0].ID {
		t.Fatal("re-import must find the registered device even when another profile is selected", err)
	}
	if id, err := s.enrolledProfile("different"); err != nil || id != "" {
		t.Fatal("different invitation matched an existing device", err)
	}
	if err = s.replaceRoutes(generate(2), false); err != nil {
		t.Fatal(err)
	}
	rows, err = s.cards()
	if err != nil || len(rows) != 3 || rows[0].ID != old[0].ID {
		t.Fatal("selection lost")
	}
	if err = s.replaceRoutes(generate(128), true); err == nil {
		t.Fatal("overflow")
	}
	after, err := s.cards()
	if err != nil || len(after) != len(rows) || after[0].ID != rows[0].ID {
		t.Fatal("partial import")
	}
}

func TestManagedSSHRefresh(t *testing.T) {
	s := installation{data: t.TempDir(), ownerSID: "S-1-5-18"}
	_, cert, key := testutil.Identity(t, "device.test")
	defer clear(key)
	makeID := func(host, name string, port uint16) core.Identity {
		return core.Identity{Settings: core.Settings{
			Endpoint: netip.MustParseAddr(host), Port: port, ServerName: "gateway.test",
			Subnet: netip.MustParsePrefix("1.1.1.1/32"), DNS: netip.MustParseAddr("1.1.1.1"),
			ExitLocation: name, RouteHint: "через Санкт-Петербург",
		}, Registration: &core.Enrollment{Slot: 2, Address: "registration.test", InviteDigest: "test-digest"},
			PrivateKey: bytes.Clone(key), Certificate: cert}
	}
	old := makeID("203.0.113.2", "Germany", 4433)
	if err := s.replaceRoutes([]core.Identity{old}, true); err != nil {
		t.Fatal(err)
	}
	routes := []core.Identity{makeID("203.0.113.1", "Germany", 4434), makeID("203.0.113.1", "Poland", 4433)}
	for i, name := range []string{"Germany", "Serbia", "Poland"} {
		id := makeID([]string{"203.0.113.2", "203.0.113.3", "203.0.113.4"}[i], name, 22)
		id.SSH = &core.SSHProfile{User: "betty-tunnel", GatewayPort: 14433,
			HostKey: bytes.Repeat([]byte{byte(i + 1)}, 32), Seed: bytes.Repeat([]byte{42}, 32)}
		routes = append(routes, id)
	}
	if err := s.replaceRoutes(routes, false); err != nil {
		t.Fatal(err)
	}
	rows, err := s.cards()
	if err != nil || len(rows) != 5 {
		t.Fatal("expected five routes", err)
	}
	for i, card := range rows {
		if !card.Managed || card.ID == old.ID() || (card.RouteHint == "SSH") != (i >= 2) {
			t.Fatal("wrong managed route", i)
		}
		if err := s.selectProfile(card.ID); err != nil {
			t.Fatal(err)
		}
		active, err := s.load()
		if err != nil || active.ID() != card.ID || active.Tunnel() != core.Tunnel(2) {
			t.Fatal("selection or slot", err)
		}
		if i >= 2 && (active.SSH == nil || !bytes.Equal(active.SSH.Seed, bytes.Repeat([]byte{42}, 32))) {
			t.Fatal("missing SSH key")
		}
		active.ClearKeys()
	}
}
