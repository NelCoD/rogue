package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"rogue.local/core"
	"rogue.local/gateway/access"
)

func TestSSHRoutePolicy(t *testing.T) {
	a, _ := fixture(t, true)
	spec := a.cfg.Routes[0]
	spec.CAFile, spec.Port = "enrollment.crt", 22
	spec.SSH = &core.SSHRoute{HostKey: bytes.Repeat([]byte{7}, 32)}
	file := filepath.Join(a.dir, "routes.json")
	for _, tc := range []struct {
		user string
		port uint16
		ok   bool
	}{
		{access.SSHUser, access.SSHGatewayPort, true},
		{"another", access.SSHGatewayPort, false},
		{access.SSHUser, 4433, false},
	} {
		spec.SSH.User, spec.SSH.GatewayPort = tc.user, tc.port
		data, err := json.Marshal(config{Address: a.cfg.Address, Routes: []routeSpec{spec}})
		check(t, err)
		check(t, os.WriteFile(file, data, 0600))
		if _, _, err := readConfig(file); (err == nil) != tc.ok {
			t.Fatalf("unexpected result for %v: %v", tc, err)
		}
	}
}

func TestEmptyRegistryHasAuthenticatedTransport(t *testing.T) {
	a, _ := fixture(t, false)
	data, err := os.ReadFile(filepath.Join(a.dir, "gateway-de.json"))
	check(t, err)
	var cfg access.Config
	check(t, json.Unmarshal(data, &cfg))
	if cfg.Gateway != "de" || cfg.Transport != access.TransportTLS {
		t.Fatal("missing transport in generated gateway configuration")
	}
	feed, err := access.NewFeed(cfg, x509.NewCertPool())
	check(t, err)
	grants, err := feed.Fetch(t.Context())
	check(t, err)
	if len(grants) != 0 {
		t.Fatal("expected empty registry")
	}
	for _, test := range []struct{ gateway, transport string }{
		{"pl", access.TransportTLS}, {"de", access.TransportSSH},
	} {
		cfg.Gateway, cfg.Transport = test.gateway, test.transport
		other, err := access.NewFeed(cfg, x509.NewCertPool())
		check(t, err)
		if _, err := other.Fetch(t.Context()); err == nil {
			t.Fatal("accepted a different empty feed")
		}
	}
	cfg.Transport = ""
	if _, err := access.NewFeed(cfg, x509.NewCertPool()); err == nil {
		t.Fatal("legacy configuration silently selected a transport")
	}
}

func TestManagedSSH(t *testing.T) {
	a, _ := fixture(t, false)
	spec := a.cfg.Routes[2]
	spec.ID, spec.Gateway, spec.Port = "ssh-de", "ssh-de", 22
	spec.SSH = &core.SSHRoute{User: "betty-tunnel", HostKey: bytes.Repeat([]byte{7}, 32), GatewayPort: 14433}
	a.cfg.Routes = append(a.cfg.Routes, spec)
	a.routes[spec.ID] = core.Route{Settings: spec.Settings, CA: a.routes["de-direct"].CA, SSH: spec.SSH}
	inv, err := a.manage(action{Op: "create", Name: "mixed", Limit: 1, Hours: 1, Routes: []string{"de-relay", spec.ID}})
	check(t, err)
	k, err := core.NewDeviceKey()
	check(t, err)
	ids, err := localInvitation(a, inv).Redeem(t.Context(), k)
	check(t, err)
	if len(ids) != 2 || ids[0].SSH != nil || ids[1].SSH == nil || ids[0].ID() == ids[1].ID() || ids[0].Tunnel() != ids[1].Tunnel() || len(a.db.Devices) != 1 {
		t.Fatal("mixed routes")
	}
	ssh := ids[1]
	if _, err := core.EncodeProfile(&ssh); err == nil {
		t.Fatal("managed SSH exported")
	}
	grants := a.grants(spec.Gateway)
	pub := ed25519.NewKeyFromSeed(ssh.SSH.Seed).Public().(ed25519.PublicKey)
	if len(grants) != 1 || grants[0].SSHKey != base64.StdEncoding.EncodeToString(pub) || a.grants("de")[0].SSHKey != "" {
		t.Fatal("wrong grants")
	}
	pin := grants[0].Pin
	legacy, err := a.refresh(pin, "")
	check(t, err)
	if len(legacy.Routes) != 1 || legacy.Routes[0].SSH != nil {
		t.Fatal("legacy transport")
	}
	if _, err := a.refresh(pin, base64.StdEncoding.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("replaced SSH key")
	}
	// Upgrade an old device without consuming another slot.
	check(t, a.change(func(db database) error { dev := db.Devices[pin]; dev.SSHKey = ""; db.Devices[pin] = dev; return nil }))
	if len(a.grants(spec.Gateway)) != 0 {
		t.Fatal("legacy SSH grant")
	}
	again, err := ids[0].Refresh(t.Context())
	check(t, err)
	if len(again) != 2 || !bytes.Equal(again[1].SSH.Seed, ssh.SSH.Seed) || len(a.db.Devices) != 1 || len(a.grants(spec.Gateway)) != 1 {
		t.Fatal("upgrade")
	}
	_, err = a.manage(action{Op: "edit", ID: inv.User, Name: "ssh only", Limit: 1, Routes: []string{spec.ID}})
	check(t, err)
	if _, err := a.refresh(pin, ""); err == nil || len(a.grants("de")) != 0 {
		t.Fatal("legacy fallback")
	}
	again, err = ssh.Refresh(t.Context())
	check(t, err)
	if len(again) != 1 || again[0].ID() != ssh.ID() {
		t.Fatal("SSH refresh")
	}
	_, err = a.manage(action{Op: "remove", ID: pin})
	check(t, err)
	if len(a.grants(spec.Gateway)) != 0 {
		t.Fatal("SSH not revoked")
	}
}
