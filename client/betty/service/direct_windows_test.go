package main

import (
	"bytes"
	"net/netip"
	"testing"

	"rogue.local/core"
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
		p := core.Settings{Endpoint: netip.MustParseAddr(c.endpoint), DNS: netip.MustParseAddr(c.dns)}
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
		for _, orig := range core.FullRoutes(p.Endpoint) {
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
		if _, err := loadDirectPlan(bad, core.Settings{}); err == nil {
			t.Fatal("accepted corrupt data")
		}
	}
}
