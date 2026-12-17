package main

import (
	"net/netip"
	"os"
	"testing"

	"rogue.local/core"
)

func TestModeFileAndExplicitRecovery(t *testing.T) {
	s := installation{data: t.TempDir()}
	path := s.path("mode")
	if got := loadMode(path); got != ruDirectMode {
		t.Fatal("missing preference changed the first-run default", got)
	}
	if got := loadMode(s.data); got.valid() || got.mode() != "full" {
		t.Fatal("unreadable mode allowed a bypass", got)
	}
	for _, text := range []string{"full", "ru-direct", "", "ful", "full\n", "ru-direct\r\n", "FULL", " full"} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		got := loadMode(path)
		valid := text == "full" || text == "ru-direct"
		if (got == ruDirectMode) != (text == "ru-direct") || got.valid() != valid {
			t.Fatalf("mode %q: %+v", text, got)
		}
	}
	c := controller{installation: &s, preference: loadMode(path)}
	if err := c.act(request{"direct", "full"}); err != nil || c.preference != fullMode || loadMode(path) != c.preference {
		t.Fatal("explicit selection did not restore the saved mode", err)
	}
}

func TestModeFallbackAndDirectExceptions(t *testing.T) {
	p := core.Settings{Endpoint: netip.MustParseAddr("203.0.113.42"), DNS: netip.MustParseAddr("1.1.1.1")}
	const pair = "203.0.113.1,203.0.113.2"
	var s installation
	badGeo := func(p core.Settings) (*directPlan, error) {
		return loadDirectPlan([]byte("corrupt"), p)
	}
	fallback := func(error) { s.setStatus(tunnelStatus{geoFallback: true}) }
	plan, err := routePreference("").plan(p, pair, badGeo, fallback)
	if plan != nil || err != nil || s.readStatus().geoFallback {
		t.Fatal("bad mode allowed a private exception or consulted GeoIP", err)
	}
	plan, err = fullMode.plan(p, pair, badGeo, fallback)
	if plan == nil || err != nil || plan.ssh[0] == 0 || s.readStatus().geoFallback {
		t.Fatal("explicit full mode lost its private exceptions", err)
	}
	plan, err = ruDirectMode.plan(p, pair, badGeo, fallback)
	if plan != nil || err != nil {
		t.Fatal("bad GeoIP enabled a bypass or prevented full mode", err)
	}
	for _, connected := range []bool{true, false, true} {
		s.updateLink(connected, "")
		out := response{Direct: true}
		out.setTunnelStatus(s.readStatus(), allBlocks)
		if out.Direct || out.Warning != geoWarning || (out.State == "on") != connected {
			t.Fatal("status diverged from actual routing", out)
		}
	}
}
