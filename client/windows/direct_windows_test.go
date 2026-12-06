package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestRUPlanCoverage(t *testing.T) {
	for _, c := range []struct {
		endpoint, dns string
		removed       int
	}{
		{"203.0.113.42", "1.1.1.1", 0},
		{"77.88.8.8", "77.88.8.9", 2},
		{"77.88.8.9", "77.88.8.8", 2},
		{"77.88.6.0", "77.88.25.31", 2},
		{"1.1.1.1", "77.88.8.8", 1},
	} {
		p := settings{Endpoint: netip.MustParseAddr(c.endpoint), DNS: netip.MustParseAddr(c.dns)}
		plan, err := loadDirectPlan(countryData, p)
		if err != nil {
			t.Fatal(err)
		}
		if c.removed == 0 && len(plan.ranges) != 10102 {
			t.Fatal("unexpected dataset")
		}
		var last uint32
		var count uint64
		for _, span := range plan.ranges {
			if span.First <= last || span.First > span.Last || !plan.contains(span.First) || !plan.contains(span.Last) {
				t.Fatal("broken interval", span)
			}
			if last+1 < span.First && (plan.contains(last+1) || plan.contains(span.First-1)) {
				t.Fatal("covered gap")
			}
			last = span.Last
			count += uint64(span.Last-span.First) + 1
		}
		if count != uint64(46481001-c.removed) || plan.contains(last+1) || plan.contains(ipv4Number(p.Endpoint)) || plan.contains(ipv4Number(p.DNS)) {
			t.Fatal("coverage mismatch", count)
		}
		vpn := protectedRoutes(p)
		if len(vpn) > 33 {
			t.Fatal("country routes added to Windows")
		}
		dns := 0
		for _, r := range vpn {
			if r.Contains(p.Endpoint) {
				t.Fatal("gateway loop")
			}
			if r == netip.PrefixFrom(p.DNS, 32) {
				dns++
			}
		}
		if dns != 1 {
			t.Fatal("missing or duplicate DNS route")
		}
		for _, orig := range fullRoutes(p.Endpoint) {
			found := false
			for _, r := range vpn {
				if r == orig {
					found = true
					break
				}
			}
			if !found {
				t.Fatal("traffic bypassing Wintun", orig)
			}
		}
	}
}

func TestRURejectCorruption(t *testing.T) {
	data := bytes.Clone(countryData)
	data[100] ^= 1
	for _, bad := range [][]byte{nil, data, data[:len(data)-1]} {
		if _, err := loadDirectPlan(bad, settings{}); err == nil {
			t.Fatal("accepted corrupt data")
		}
	}
}

func TestRUJournalOwnership(t *testing.T) {
	path := uplink{123, netip.MustParseAddr("192.168.1.1")}
	prefixes := []netip.Prefix{netip.MustParsePrefix("77.88.8.0/24"), netip.MustParsePrefix("77.88.9.0/24")}
	makeRow := func(prefix netip.Prefix, metric uint32) winipcfg.MibIPforwardRow2 {
		r := winipcfg.MibIPforwardRow2{InterfaceLUID: path.LUID, Metric: metric, Protocol: winipcfg.RouteProtocolNetMgmt}
		if err := r.NextHop.SetAddr(path.Hop); err != nil {
			t.Fatal(err)
		}
		if err := r.DestinationPrefix.SetPrefix(prefix); err != nil {
			t.Fatal(err)
		}
		return r
	}
	prior := makeRow(prefixes[0], 12)
	j := routeJournal{uplink: path, Metric: 5012, Prefixes: prefixes[1:]}
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	var restored routeJournal
	if err = json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.uplink != path || len(restored.Prefixes) != 1 || restored.Prefixes[0] != prefixes[1] {
		t.Fatal(restored)
	}
	ours := makeRow(prefixes[1], j.Metric)
	prior.Metric = j.Metric
	if rows := restored.owned([]winipcfg.MibIPforwardRow2{prior, ours}); len(rows) != 1 || rows[0].DestinationPrefix.Prefix() != prefixes[1] {
		t.Fatal(rows)
	}
	for i := 0; i < 4; i++ {
		other := ours
		switch i {
		case 0:
			other.Metric++
		case 1:
			other.InterfaceLUID++
		case 2:
			other.Protocol = winipcfg.RouteProtocolLocal
		case 3:
			other.NextHop.SetAddr(netip.MustParseAddr("192.168.1.254"))
		}
		if len(restored.owned([]winipcfg.MibIPforwardRow2{other})) != 0 {
			t.Fatal("claimed replacement", i)
		}
	}
}
