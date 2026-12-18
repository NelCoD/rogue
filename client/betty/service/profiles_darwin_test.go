package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"rogue.local/core"
	"rogue.local/core/testutil"
)

// Keep these tests completely separate from the user's Keychain. Like
// SecItemCopyMatching and SecItemUpdate, the store copies in both directions.
type testSecrets map[string][]byte

func (m testSecrets) readSecret(account string) ([]byte, error) {
	data, ok := m[account]
	if !ok {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(data), nil
}
func (m testSecrets) writeSecret(account string, data []byte) error {
	m[account] = bytes.Clone(data)
	return nil
}
func (m testSecrets) deleteSecret(account string) error {
	delete(m, account)
	return nil
}

func TestMacUnavailableProfiles(t *testing.T) {
	store := testSecrets{"profiles.v1": []byte("invalid")}
	h := macHost{installation: installation{store}}
	for _, action := range []string{"profiles", "select", "disconnect"} {
		reply := h.handle(action, "")
		if !reply.ProfilesUnavailable || (reply.Error == "" && reply.CommandError == "") {
			t.Fatalf("%s treated an unreadable profile book as empty", action)
		}
	}
	delete(store, "profiles.v1")
	if reply := h.handle("profiles", ""); reply.ProfilesUnavailable || reply.Error != "" || len(reply.Profiles) != 0 {
		t.Fatal("expected an empty profile list after storage recovery")
	}
}

func TestMacUpgradeProfiles(t *testing.T) {
	store := testSecrets{}
	h := macHost{installation: installation{store}}
	_, ca, _ := testutil.Identity(t, "gateway.test")
	_, cert, key := testutil.Identity(t, "peer.test")
	defer clear(key)
	plain := core.Identity{
		Settings: core.Settings{
			Endpoint: netip.MustParseAddr("203.0.113.42"), Port: 4433, ServerName: "gateway.test",
			DNS: netip.MustParseAddr("1.1.1.1"), Subnet: netip.MustParsePrefix("10.77.0.0/24"), ExitLocation: "Poland",
		},
		CA: ca, Certificate: cert, PrivateKey: key,
		Registration: &core.Enrollment{Slot: 73, InviteDigest: "registered"},
	}
	// A 1.1.2 profile book contains neither an SSH field nor a new account name.
	legacy, err := json.Marshal(profileBook{Identity: plain})
	if err != nil || bytes.Contains(legacy, []byte(`"ssh"`)) {
		t.Fatal("invalid legacy fixture", err)
	}
	store["profiles.v1"] = legacy
	ssh := plain
	ssh.Port = 22
	ssh.PrivateKey = bytes.Clone(key)
	ssh.SSH = &core.SSHProfile{User: "betty", HostKey: bytes.Repeat([]byte{7}, 32), Seed: bytes.Repeat([]byte{8}, 32), GatewayPort: 14433}
	refreshed := plain
	refreshed.PrivateKey = bytes.Clone(key)
	if err := h.replaceRoutes([]core.Identity{ssh, refreshed}, false); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssh.SSH.Seed, make([]byte, 32)) {
		t.Fatal("temporary SSH seed retained")
	}
	cards := h.handle("profiles", "").Profiles
	if len(cards) != 2 || cards[0].ID != plain.ID() || cards[1].RouteHint != "SSH" || !cards[1].Managed {
		t.Fatal("refresh lost active route or SSH hint")
	}
	reply := h.handle("select", cards[1].ID)
	if len(reply.Profiles) != 2 || reply.Profiles[0].ID != cards[1].ID {
		t.Fatal("could not select SSH")
	}
	active, err := h.load()
	if err != nil || active.SSH == nil || !bytes.Equal(active.SSH.Seed, bytes.Repeat([]byte{8}, 32)) || !bytes.Equal(active.PrivateKey, key) || active.Tunnel() != core.Tunnel(73) {
		t.Fatal("active route lost its credentials or slot", err)
	}
	_, release, err := profileRelay(active)
	if err != nil {
		t.Fatal(err)
	}
	release()
	active.ClearKeys()
	reply = h.handle("delete", plain.ID())
	if len(reply.Profiles) != 1 || reply.Profiles[0].RouteHint != "SSH" {
		t.Fatal("missing SSH label on the only remaining card")
	}
	reply = h.handle("delete", cards[1].ID)
	if len(reply.Profiles) != 0 || len(store) != 0 {
		t.Fatal("last profile not removed")
	}
	ssh.Registration = nil
	ssh.PrivateKey = bytes.Clone(key)
	ssh.SSH.Seed = bytes.Repeat([]byte{8}, 32)
	text, err := core.EncodeProfile(&ssh)
	ssh.ClearKeys()
	if err != nil {
		t.Fatal(err)
	}
	reply = h.handle("add", text)
	if len(reply.Profiles) != 1 || reply.Profiles[0].RouteHint != "SSH" || reply.Profiles[0].Managed {
		t.Fatal("standalone SSH profile not imported")
	}
}
