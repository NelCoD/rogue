package core_test

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"rogue.local/core"
	"rogue.local/core/testutil"
)

func TestSSHProfile(t *testing.T) {
	_, ca, _ := testutil.Identity(t, "gateway.test")
	_, crt, key := testutil.Identity(t, "peer.test")
	id := core.Identity{Settings: core.Settings{Endpoint: netip.MustParseAddr("203.0.113.42"), Port: 22,
		ServerName: "gateway.test", DNS: netip.MustParseAddr("1.1.1.1"), Subnet: netip.MustParsePrefix("10.77.0.0/24")},
		CA: ca, Certificate: crt, PrivateKey: key}
	old := id.ID()
	id.SSH = &core.SSHProfile{User: "bettypilot", GatewayPort: 4433, HostKey: bytes.Repeat([]byte{1}, 32), Seed: bytes.Repeat([]byte{2}, 32)}
	s, e := core.EncodeProfile(&id)
	if e != nil || !strings.HasPrefix(s, core.SSHProfilePrefix) {
		t.Fatal("missing SSH format", e)
	}
	got, e := core.ParseProfile(s)
	if e != nil || got.ID() == old || got.ID() != id.ID() || !bytes.Equal(got.SSH.Seed, id.SSH.Seed) {
		t.Fatal("SSH round trip", e)
	}
	if _, e = core.ParseProfile(strings.Replace(s, core.SSHProfilePrefix, core.ProfilePrefix, 1)); e == nil {
		t.Fatal("downgrade")
	}
	got.ClearKeys()
	if !bytes.Equal(got.SSH.Seed, make([]byte, 32)) {
		t.Fatal("key retained")
	}
	id.SSH.User = "root"
	if _, e = core.EncodeProfile(&id); e == nil {
		t.Fatal("root accepted")
	}
	id.SSH.User = "bettypilot"
	id.SSH.Seed = nil
	if _, e = core.EncodeProfile(&id); e == nil {
		t.Fatal("missing seed")
	}
}
