package main

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadActiveRoutePolicy(t *testing.T) {
	for _, row := range []struct {
		text, label, on, off string
		enabled, known       bool
	}{
		{"Route Policies : disabled\r\nSource Based ECMP : enabled", "Route Policies", "Enabled", "Disabled", false, true},
		{"Политики маршрутов : Разрешен", "Политики маршрутов", "Разрешен", "запрещен", true, true},
		{"Route Policies : unknown", "Route Policies", "Enabled", "Disabled", false, false},
	} {
		enabled, known := parseRoutePolicies(row.text, row.label, row.on, row.off)
		if enabled != row.enabled || known != row.known {
			t.Fatal(row, enabled, known)
		}
	}
}

func TestAppBridgeKeepsAppPacketsOffGateway(t *testing.T) {
	b := directBridge{plan: &directPlan{apps: true}}
	p := make([]byte, 40)
	p[0], p[8] = 0x45, 64
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	dst := netip.MustParseAddr("203.0.113.8")
	for _, outbound := range []bool{false, true} {
		local, peer := p[16:20], p[12:16]
		if outbound {
			local, peer = peer, local
		}
		copy(peer, dst.AsSlice())
		for _, proto := range []byte{1, 6, 17} {
			p[9] = proto
			copy(local, appSource.AsSlice())
			if b.directPacket(p, outbound) != (proto != 1) || validPacket(p, outbound) {
				t.Fatal("incorrect routing of app packet", proto, outbound)
			}
			copy(local, device.Addr().AsSlice())
			if b.directPacket(p, outbound) || !validPacket(p, outbound) {
				t.Fatal("incorrect routing of ordinary packet", proto, outbound)
			}
		}
	}
}

func TestDirectAppsPersistByPath(t *testing.T) {
	s := installation{data: t.TempDir()}
	first := filepath.Join(s.data, "Моя программа.exe")
	folder := filepath.Join(s.data, "other")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(folder, filepath.Base(first))
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.changeApp(path, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.changeApp(strings.ToUpper(first), true); err != nil {
		t.Fatal(err)
	}
	list := func(want ...string) {
		t.Helper()
		got, err := s.directApps()
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("got %q, err %v, want %q", got, err, want)
		}
	}
	list(first, second)
	for _, bad := range []string{"relative.exe", folder, first + ".txt", second + ".missing.exe"} {
		if s.changeApp(bad, true) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if err := s.changeApp(strings.ToUpper(first), false); err != nil {
		t.Fatal(err)
	}
	list(second)
}
