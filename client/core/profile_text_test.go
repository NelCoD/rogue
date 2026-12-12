package core_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"rogue.local/core"
	"rogue.local/core/testutil"
)

func TestPortableProfile(t *testing.T) {
	_, ca, _ := testutil.Identity(t, "gateway.test")
	_, cert, key := testutil.Identity(t, "peer.test")
	source := core.Identity{Settings: core.Settings{
		Endpoint: netip.MustParseAddr("203.0.113.42"), Port: 4433, ServerName: "gateway.test",
		Subnet: netip.MustParsePrefix("10.77.0.0/24"), DNS: netip.MustParseAddr("1.1.1.1"),
	}, CA: ca, Certificate: cert, PrivateKey: key}
	encoded, err := core.EncodeProfile(&source)
	if err != nil {
		t.Fatal(err)
	}
	id, err := core.ParseProfile(" \r\n" + encoded + "\r\n")
	if err != nil || id.Settings != source.Settings || id.ID() != source.ID() || !bytes.Equal(id.CA, ca) ||
		!bytes.Equal(id.Certificate, cert) || !bytes.Equal(id.PrivateKey, key) {
		t.Fatal("portable profile round trip", err)
	}
	if id.DisplayName() != "Без локации" {
		t.Fatal("unexpected legacy display name")
	}
	named := source
	named.ExitLocation, named.RouteHint = "  Germany ", "через Санкт-Петербург"
	link, err := core.EncodeProfile(&named)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := core.ParseProfile(link)
	if err != nil || updated.DisplayName() != "Germany" || updated.RouteHint != named.RouteHint || updated.ID() != id.ID() {
		t.Fatal("display metadata changed the identity or did not round trip", err)
	}
	payload, _, _ := strings.Cut(strings.TrimPrefix(encoded, core.ProfilePrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	// Recomputing a valid checksum cannot turn a path or unknown field into a credential.
	wrap := func(raw []byte) string {
		sum := sha256.Sum256(raw)
		return core.ProfilePrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + hex.EncodeToString(sum[:8])
	}
	for label, value := range map[string]string{
		"wrong version":  strings.Replace(encoded, "://v1/", "://v2/", 1),
		"truncated":      encoded[:len(encoded)-1],
		"wrong checksum": core.ProfilePrefix + payload + ".ffffffffffffffff",
		"oversized":      strings.Repeat("x", core.MaxProfileText+1),
		"path":           wrap(bytes.Replace(raw, []byte("-----BEGIN EC PRIVATE KEY-----"), []byte("peer.key"), 1)),
		"unknown":        wrap(append([]byte(`{"file":"peer.key",`), raw[1:]...)),
		"multiline":      wrap(append([]byte(`{"exit_location":"Germany\nPoland",`), raw[1:]...)),
		"bidi":           wrap(append([]byte(`{"route_hint":"via\u202eabc",`), raw[1:]...)),
		"address":        wrap(append([]byte(`{"exit_location":"203.0.113.42",`), raw[1:]...)),
		"long label":     wrap(append([]byte(`{"exit_location":"`+strings.Repeat("a", 49)+`",`), raw[1:]...)),
		"trailing":       wrap(append(raw, '{', '}')),
	} {
		if _, err := core.ParseProfile(value); err == nil {
			t.Errorf("%s accepted", label)
		}
	}
	_, _, source.PrivateKey = testutil.Identity(t, "another.test")
	if _, err := core.EncodeProfile(&source); err == nil {
		t.Fatal("mismatched private key")
	}
}
