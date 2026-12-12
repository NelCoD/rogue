package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"rogue.local/core"
	"rogue.local/core/testutil"
)

// Exercise the same conversion and import as betty-profile and the service.
func addProfileFile(s *installation, path string) error {
	id, err := core.LoadImport(path)
	if err != nil {
		return err
	}
	defer clear(id.PrivateKey)
	text, err := core.EncodeProfile(id)
	if err != nil {
		return err
	}
	c := controller{installation: s}
	return c.act(request{"add", text})
}

func TestReopenDPAPIProfileWithoutPEM(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	_, ca, _ := testutil.Identity(t, "gateway.test")
	_, cert, key := testutil.Identity(t, "peer.test")
	files := map[string][]byte{
		"profile.json": []byte(`{"exit_location":"Poland","route_hint":"через Санкт-Петербург","endpoint":"192.0.2.1","server_name":"gateway.test","test_subnet":"10.77.0.10/32","dns":"10.77.0.53","ca":"ca.crt","certificate":"peer.crt","key":"peer.key"}`),
		"ca.crt":       ca, "peer.crt": cert, "peer.key": key,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := installation{data: state, ownerSID: "S-1-5-18"}
	if err := addProfileFile(&s, filepath.Join(dir, "profile.json")); err != nil {
		t.Fatal(err)
	}
	for name := range files {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	reopened := installation{data: state, ownerSID: "S-1-5-18"}
	id, err := reopened.load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id.CA, ca) || !bytes.Equal(id.Certificate, cert) || !bytes.Equal(id.PrivateKey, key) {
		t.Fatal("stored identity differs from imported identity")
	}
	if id.DisplayName() != "Poland" || id.RouteHint != "через Санкт-Петербург" {
		t.Fatal("display metadata missing after reopening")
	}
	if _, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey); err != nil {
		t.Fatal(err)
	}
}

// The fixture relays one localhost TLS connection to the dedicated Docker gateway.
// No call to installed(), GuardPolicy or Wintun is made by this probe.
func TestWindowsGatewayAdmission(t *testing.T) {
	profile := os.Getenv("ROGUE_FIXTURE_PROFILE")
	port := os.Getenv("ROGUE_FIXTURE_PORT")
	if port == "" {
		t.Skip("requires disposable gateway")
	}
	state := os.Getenv("ROGUE_FIXTURE_STATE")
	if state == "" {
		state = t.TempDir()
	}
	s := installation{data: state, ownerSID: "S-1-5-18"}
	if profile != "" {
		if err := addProfileFile(&s, profile); err != nil {
			t.Fatal(err)
		}
	}
	id, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	config, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", port)
	err = core.CheckAdmission(ctx, addr, config)

	switch os.Getenv("ROGUE_TEST_CASE") {
	case "traffic", "ip-san":
		if err != nil {
			t.Fatal(err)
		}
	case "wrong-name":
		var hostname x509.HostnameError
		if !errors.As(err, &hostname) {
			t.Fatalf("want hostname error, got %v", err)
		}
	case "untrusted":
		var authority x509.UnknownAuthorityError
		if !errors.As(err, &authority) {
			t.Fatalf("want unknown authority, got %v", err)
		}
	case "unenrolled", "revoked":
		if !errors.Is(err, core.ErrNotAdmitted) {
			t.Fatalf("want post-handshake refusal, got %v", err)
		}
	default:
		t.Fatal("unknown fixture case")
	}
}
