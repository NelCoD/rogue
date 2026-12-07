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
	"strings"
	"testing"
	"time"
)

func TestSavedProfileSelection(t *testing.T) {
	s := installation{data: t.TempDir()}
	dir := t.TempDir()
	_, ca, _ := testIdentity(t, "gateway.test")
	_, cert, key := testIdentity(t, "peer.test")
	for name, data := range map[string][]byte{"ca.crt": ca, "peer.crt": cert, "peer.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	list := func() string {
		var out bytes.Buffer
		if err := s.listProfiles(&out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if list() != "" {
		t.Fatal("unexpected initial profile")
	}
	path := filepath.Join(dir, "profile.json")
	for _, host := range []string{"first.test", "second.test", "second.test"} {
		text := `{"endpoint":"192.0.2.1","server_name":"` + host + `","test_subnet":"10.77.0.0/24","dns":"1.1.1.1","ca":"ca.crt","certificate":"peer.crt","key":"peer.key"}`
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.importFile(path); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(list()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "second.test") || strings.Contains(list(), "BEGIN") {
		t.Fatal("wrong profile list")
	}
	if err := os.Remove(filepath.Join(dir, "peer.key")); err != nil {
		t.Fatal(err)
	}
	if s.importFile(path) == nil || s.selectProfile("../../invalid") == nil {
		t.Fatal("accepted invalid operation")
	}
	for _, i := range []int{1, 0, 1} {
		k, _, _ := strings.Cut(lines[i], "\t")
		if err := s.selectProfile(k); err != nil {
			t.Fatal(err)
		}
		reopened := installation{data: s.data}
		active, err := reopened.load()
		if err != nil || profileID(active) != k || !bytes.Equal(active.PrivateKey, key) || !strings.HasPrefix(list(), lines[i]) {
			t.Fatal("selection not persisted", err)
		}
	}
	raw, err := os.ReadFile(s.path("profile.dpapi"))
	if err != nil || bytes.Contains(raw, key) || bytes.Contains(raw, []byte("first.test")) {
		t.Fatal("profile not protected")
	}
}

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
