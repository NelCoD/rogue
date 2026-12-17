package main

import (
	"encoding/json"
	"errors"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

type fakeAP struct {
	info    apInfo
	key     string
	toggles []bool
	fail    bool
	closed  int
}

func (m *fakeAP) inspect() (apInfo, error) { return m.info, nil }
func (m *fakeAP) configure(s string) error { m.key = s; m.info.ours = true; return nil }
func (m *fakeAP) toggle(on bool) error {
	m.toggles = append(m.toggles, on)
	if m.fail {
		return errors.New("radio off")
	}
	m.info.state = apOff
	if on {
		m.info.state = apOn
	}
	return nil
}
func testWifi(m *fakeAP) *wifiControl {
	return &wifiControl{
		tun:         1,
		withManager: func(_ winipcfg.LUID, fn func(tethering) error) error { return fn(m) },
		detect: func(tun winipcfg.LUID) (privateAP, error) {
			if tun != 1 {
				return privateAP{}, errors.New("not Betty")
			}
			return privateAP{42, netip.MustParseAddr("192.168.137.1")}, nil
		},
		permit: func(link privateAP) (func() error, error) {
			if link.luid != 42 {
				return nil, errors.New("wrong interface")
			}
			return func() error { m.closed++; return nil }, nil
		},
	}
}

func TestHotspotLifecycle(t *testing.T) {
	m := &fakeAP{info: apInfo{state: apOff}}
	w := testWifi(m)
	for _, key := range []string{"", "1234567", "abcdefgh\n", "парольпароль", strings.Repeat("X", 64)} {
		if w.change("wifi-password", key) == nil {
			t.Fatal("invalid key accepted")
		}
	}
	if w.change("wifi-start", "") == nil || len(m.toggles) != 0 {
		t.Fatal("unexpected reuse of another network")
	}
	key := "Example key 123!"
	if err := w.change("wifi-password", key); err != nil || m.key != key || !w.snapshot().Configured || len(m.toggles) > 0 {
		t.Fatal("configure", err)
	}
	if err := w.change("wifi-start", ""); err != nil {
		t.Fatal(err)
	}
	if w.change("wifi-password", "replacement") == nil || m.key != key {
		t.Fatal("changed live network")
	}
	m.info.clients = 2
	w.poll()
	out := response{WiFi: w.snapshot()}
	b, err := json.Marshal(out)
	if err != nil || strings.Contains(string(b), key) || !out.WiFi.Enabled || out.WiFi.Clients != 2 {
		t.Fatal("unexpected status")
	}
	if err = w.end(); err != nil || m.info.state != apOff || m.closed != 1 || w.snapshot().Enabled {
		t.Fatal("teardown", err)
	}
	if w.change("wifi-start", key) == nil {
		t.Fatal("started without tunnel")
	}
}
func TestHotspotRollback(t *testing.T) {
	m := &fakeAP{info: apInfo{state: apOff}}
	w := testWifi(m)
	w.permit = func(privateAP) (func() error, error) { return nil, errors.New("WFP error") }
	if w.change("wifi-start", "sample-123") == nil || m.info.state != apOff || w.snapshot().Enabled || len(m.toggles) != 2 {
		t.Fatal("did not roll back")
	}
	m.fail = true
	if w.change("wifi-start", "") == nil || w.owned {
		t.Fatal("radio error ignored")
	}
}
func TestHotspotExternalAndManualStop(t *testing.T) {
	m := &fakeAP{info: apInfo{state: apOn}}
	w := testWifi(m)
	if w.change("wifi-start", "sample-key") == nil || w.change("wifi-stop", "") != nil || len(m.toggles) != 0 || m.key != "" {
		t.Fatal("touched external hotspot")
	}
	m.info.state = apOff
	if err := w.change("wifi-start", "sample-key"); err != nil {
		t.Fatal(err)
	}
	m.info.state = apOff
	w.poll()
	if w.owned || w.snapshot().Enabled || m.closed != 1 {
		t.Fatal("leaked permits after shutdown in settings")
	}
	if err := w.change("wifi-start", ""); err != nil {
		t.Fatal(err)
	}
	if err := w.change("wifi-stop", ""); err != nil || m.closed != 2 || m.info.state != apOff {
		t.Fatal("manual stop", err)
	}
}
func TestHotspotNeedsActiveTunnel(t *testing.T) {
	c := controller{installation: &installation{}}
	for _, action := range []string{"wifi-start", "wifi-password"} {
		if c.act(request{action, "example-key"}) == nil {
			t.Fatal("accepted when off")
		}
		c.done = make(chan error)
		c.setStatus(tunnelStatus{retrying: true})
		if c.act(request{action, "example-key"}) == nil {
			t.Fatal("accepted while recovering")
		}
		c.done = nil
	}
}

// Opt-in, read-only smoke test against an existing tunnel. No password access.
func TestHotspotWindowsProbe(t *testing.T) {
	if os.Getenv("BETTY_WIFI_PROBE") != "1" {
		t.Skip("requires a running local Betty connection")
	}
	nic, err := net.InterfaceByName("betty")
	if err != nil {
		t.Fatal(err)
	}
	tun, err := winipcfg.LUIDFromIndex(uint32(nic.Index))
	if err != nil {
		t.Fatal(err)
	}
	err = withTetherManager(tun, func(m tethering) error {
		info, err := m.inspect()
		if err != nil {
			return err
		}
		t.Logf("state=%d home-betty=%t clients=%d", info.state, info.ours, info.clients)
		if info.ours && info.state == apOn {
			_, err = privateLink(tun)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
