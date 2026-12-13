package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"rogue.local/core"
)

//go:embed geo/ru-v4.bin
var countryData []byte

// The two native-endian numbers also form the ABI of GuardDirect.
type ipSpan struct{ First, Last uint32 }

type directPlan struct {
	ranges []ipSpan
	ssh    [2]uint32 // Separate from the all-port RU intervals.
}

func ipv4Number(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func validEmbedded(data []byte) bool {
	const digest = "7e50df6ede0950d0425131ae84334270d3aacc5c269ef4a9103893d0d12c73a0"
	return len(data) > 0 && len(data)%8 == 0 && fmt.Sprintf("%x", sha256.Sum256(data)) == digest
}

func loadDirectPlan(data []byte, p core.Settings) (*directPlan, error) {
	if !validEmbedded(data) {
		return nil, errors.New("invalid embedded RU snapshot")
	}
	return planRanges(data, p)
}

func planRanges(data []byte, p core.Settings) (*directPlan, error) {
	exceptions := []uint32{ipv4Number(p.Endpoint), ipv4Number(p.DNS)}
	if exceptions[1] < exceptions[0] {
		exceptions[0], exceptions[1] = exceptions[1], exceptions[0]
	}
	plan := new(directPlan)
	var previous uint32
	for len(data) > 0 {
		a, b := binary.BigEndian.Uint32(data), binary.BigEndian.Uint32(data[4:])
		if a <= previous || a > b || b >= 0xe0000000 {
			return nil, errors.New("invalid RU interval")
		}
		previous = b
		for _, x := range exceptions {
			if x >= a && x <= b {
				if a < x {
					plan.add(a, x-1)
				}
				a = x + 1
			}
		}
		if a <= b {
			plan.add(a, b)
		}
		data = data[8:]
	}
	return plan, nil
}

func (d *directPlan) add(a, b uint32) {
	d.ranges = append(d.ranges, ipSpan{a, b})
}

// Exact inclusive intervals, with the gateway and DNS already removed.
func (d *directPlan) contains(ip uint32) bool {
	i := sort.Search(len(d.ranges), func(i int) bool { return d.ranges[i].Last >= ip })
	return i < len(d.ranges) && d.ranges[i].First <= ip
}

// Wintun must see both classes of traffic, including small prefixes right
// next to a Russian gateway. Only the gateway itself is outside the tunnel.
func protectedRoutes(p core.Settings) []netip.Prefix {
	dns := netip.PrefixFrom(p.DNS, 32)
	routes := make([]netip.Prefix, 0, 33)
	for _, r := range core.FullRoutes(p.Endpoint) {
		if r != dns {
			routes = append(routes, r)
		}
	}
	return append(routes, dns)
}
