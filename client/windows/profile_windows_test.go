package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReopenDPAPIProfileWithoutPEM(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	_, ca, _ := testIdentity(t, "gateway.test")
	_, cert, key := testIdentity(t, "peer.test")
	files := map[string][]byte{
		"profile.json": []byte(`{"endpoint":"192.0.2.1","server_name":"gateway.test","test_subnet":"10.77.0.10/32","dns":"10.77.0.53","ca":"ca.crt","certificate":"peer.crt","key":"peer.key"}`),
		"ca.crt":       ca, "peer.crt": cert, "peer.key": key,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := installation{data: state}
	if err := s.importFile(filepath.Join(dir, "profile.json")); err != nil {
		t.Fatal(err)
	}
	for name := range files {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	reopened := installation{data: state}
	id, err := reopened.load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id.CA, ca) || !bytes.Equal(id.Certificate, cert) || !bytes.Equal(id.PrivateKey, key) {
		t.Fatal("stored identity differs from imported identity")
	}
	if _, err := clientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyDPAPIProfile(t *testing.T) {
	s := installation{data: t.TempDir()}
	for _, value := range []string{"true", "false"} {
		raw := []byte(`{"endpoint":"192.0.2.1","test_subnet":"10.77.0.10/32","dns":"10.77.0.53","separate_udp":` + value + `}`)
		sealed, err := dpapi(raw, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := atomicWrite(s.path("profile.dpapi"), sealed); err != nil {
			t.Fatal(err)
		}
		id, err := s.load()
		if err != nil {
			t.Fatal(err)
		}
		normalized, err := json.Marshal(id)
		if err != nil || bytes.Contains(normalized, []byte("separate_udp")) || id.Port != 4433 {
			t.Fatal("legacy transport preference persisted", err)
		}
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
	s := installation{data: state}
	if profile != "" {
		if err := s.importFile(profile); err != nil {
			t.Fatal(err)
		}
	}
	id, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	config, err := clientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", port)
	h := newWebTunnel(addr, config)
	defer h.transport.CloseIdleConnections()
	conn, err := h.packets(ctx, "/packets", nil, nil)
	if conn != nil {
		defer conn.Close()
	}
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
		if !errors.Is(err, errNotAdmitted) {
			t.Fatalf("want post-handshake refusal, got %v", err)
		}
	default:
		t.Fatal("unknown fixture case")
	}
}
