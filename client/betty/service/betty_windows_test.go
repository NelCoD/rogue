package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"rogue.local/core"
	"rogue.local/core/testutil"
)

func TestBettyProfiles(t *testing.T) {
	s := &installation{data: t.TempDir(), ownerSID: "S-1-5-21-1-2-3-1001"}
	c := controller{installation: s, preference: ruDirectMode}
	_, ca, _ := testutil.Identity(t, "gateway.test")
	_, cert, key := testutil.Identity(t, "client.test")
	id := core.Identity{Settings: core.Settings{Endpoint: netip.MustParseAddr("203.0.113.42"), Port: 4433,
		ServerName: "gateway.test", Subnet: netip.MustParsePrefix("10.77.0.0/24"), DNS: netip.MustParseAddr("1.1.1.1")},
		CA: ca, Certificate: cert, PrivateKey: key}
	for _, profile := range []struct{ server, location string }{
		{"gateway.test", "Germany"}, {"203.0.113.42", ""}, {"203.0.113.42", "Poland"}, {"203.0.113.42", ""},
	} {
		id.ServerName, id.ExitLocation = profile.server, profile.location
		text, err := core.EncodeProfile(&id)
		if err != nil {
			t.Fatal(err)
		}
		if c.act(request{"add", text + "a"}) == nil {
			t.Fatal("corrupt profile accepted")
		}
		if err := c.act(request{"add", " \n" + text + "\r\n"}); err != nil {
			t.Fatal(err)
		}
	}
	cards, err := s.cards()
	if err != nil || len(cards) != 2 || cards[0].Name != "Poland" || cards[1].Name != "Germany" {
		t.Fatal("unexpected cards", err)
	}
	other := &installation{data: s.data, ownerSID: "S-1-5-21-1-2-3-1002"}
	if cards, err := other.cards(); err != nil || len(cards) != 0 {
		t.Fatal("shared profiles between unrelated accounts", err)
	}
	sealed, err := os.ReadFile(s.profilePath())
	if err != nil || bytes.Contains(sealed, key) || bytes.Contains(sealed, []byte("gateway.test")) {
		t.Fatal("profile not protected", err)
	}
	raw, _ := json.Marshal(cards)
	for _, secret := range []string{"203.0.113", "gateway.test", "BEGIN", "betty://"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("profile details in UI")
		}
	}
	if err := c.act(request{"select", cards[1].ID}); err != nil {
		t.Fatal(err)
	}
	reopened := installation{data: s.data, ownerSID: s.ownerSID}
	active, err := reopened.load()
	if err != nil || active.ServerName != "gateway.test" || !bytes.Equal(active.PrivateKey, key) {
		t.Fatal("profile round trip", err)
	}
	if err = c.act(request{"direct", "full"}); err != nil || c.preference != fullMode {
		t.Fatal(err)
	}
	for _, card := range cards {
		if err = c.act(request{"delete", card.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.load(); err == nil {
		t.Fatal("last profile not removed")
	}
}

func TestSameExitProfiles(t *testing.T) {
	s := installation{data: t.TempDir(), ownerSID: "S-1-5-18"}
	base := core.Settings{Endpoint: netip.MustParseAddr("203.0.113.42"), ServerName: "gateway.test",
		Subnet: netip.MustParsePrefix("10.77.0.0/24"), DNS: netip.MustParseAddr("1.1.1.1")}
	add := func(port uint16, location, hint string) {
		t.Helper()
		p := base
		p.Port, p.ExitLocation, p.RouteHint = port, location, hint
		if err := s.storeIdentity(&core.Identity{Settings: p}); err != nil {
			t.Fatal(err)
		}
	}
	add(4433, "", "")
	add(4434, "", "")
	legacy, err := s.cards()
	if err != nil || len(legacy) != 2 || legacy[0].RouteHint == legacy[1].RouteHint {
		t.Fatal("indistinguishable legacy cards", err)
	}
	if err := s.selectProfile(legacy[1].ID); err != nil {
		t.Fatal(err)
	}
	if cards, err := s.cards(); err != nil || cards[0] != legacy[1] {
		t.Fatal("selecting a card changed its label", err)
	}
	add(4433, "Germany", "через Санкт-Петербург")
	add(4434, "Germany", "напрямую")
	add(4435, "Poland", "через Санкт-Петербург")
	cards, err := s.cards()
	if err != nil || len(cards) != 3 || cards[0].Name != "Poland" || cards[0].RouteHint != "" ||
		cards[1].Name != "Germany" || cards[1].RouteHint != "напрямую" || cards[1].ID != legacy[0].ID ||
		cards[2].Name != "Germany" || cards[2].RouteHint != "через Санкт-Петербург" || cards[2].ID != legacy[1].ID {
		t.Fatal("unexpected exit cards", err)
	}
	if err := s.removeProfile(cards[1].ID); err != nil {
		t.Fatal(err)
	}
	if left, err := s.cards(); err != nil || len(left) != 2 || left[1].ID != cards[2].ID || left[1].RouteHint != "" {
		t.Fatal("expected a single unambiguous Germany card", err)
	}
}

func TestGeoRefresh(t *testing.T) {
	s := &installation{data: t.TempDir(), ownerSID: "S-1-5-21-1-2-3-1001"}
	source := embeddedSource
	get := func(_ context.Context, url string, _ int64) ([]byte, error) {
		if url == releaseURL {
			return []byte(`{"assets":[{"name":"dbip-country-ipv4.csv","size":3,"digest":"` + source + `"}]}`), nil
		}
		return []byte("bad"), nil
	}
	if err := s.updateGeo(t.Context(), geoSnapshot{}, get); err != nil {
		t.Fatal(err)
	}
	g := s.snapshot()
	if !bytes.Equal(g.Ranges, countryData) || time.Since(g.Checked) > time.Minute {
		t.Fatal("missing snapshot")
	}
	source = "sha256:" + strings.Repeat("a", 64)
	if s.updateGeo(t.Context(), g, get) == nil || !s.snapshot().Checked.Equal(g.Checked) {
		t.Fatal("corrupt update replaced cache")
	}
	if err := os.WriteFile(s.path("geo.json"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	p := core.Settings{Endpoint: netip.MustParseAddr("77.88.8.8"), DNS: netip.MustParseAddr("77.88.8.9")}
	plan, err := s.directPlan(p)
	if err != nil || plan.contains(ipv4Number(p.Endpoint)) || plan.contains(ipv4Number(p.DNS)) {
		t.Fatal("invalid fallback", err)
	}
	if _, err := countryRanges([]byte("1.1.1.1,1.1.1.2,RU\n")); err == nil {
		t.Fatal("accepted incomplete list")
	}
}

func TestGeoReleaseFixture(t *testing.T) {
	path := os.Getenv("BETTY_DBIP_CSV")
	if path == "" {
		t.Skip("requires DB-IP CSV for embedded month")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := countryRanges(raw)
	if err != nil || !bytes.Equal(data, countryData) {
		t.Fatal("DB-IP conversion mismatch", len(data), err)
	}
}

func TestClientRefusesMutationsWhileRunning(t *testing.T) {
	c := controller{installation: &installation{data: t.TempDir()}, done: make(chan error)}
	for _, action := range []string{"add", "select", "delete", "direct", "connect"} {
		if err := c.act(request{Action: action}); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal(action, err)
		}
	}
}
