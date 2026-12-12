package main

import (
	"bytes"
	"net/netip"
	"os"
	"rogue.local/core"
	"rogue.local/core/testutil"
	"testing"
)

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
