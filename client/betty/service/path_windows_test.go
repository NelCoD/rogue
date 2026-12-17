package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func ethernetPath() networkPath {
	link := uplink{LUID: 22, Index: 22, Hop: netip.MustParseAddr("192.0.2.1")}
	return networkPath{gateway: link, source: netip.MustParseAddr("192.0.2.10"), direct: link}
}

func TestPathUnchanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		base := ethernetPath()
		events := make(chan string, 1)
		n := 0
		read := func() (networkPath, error) {
			n++
			switch n {
			case 3:
				return networkPath{}, errNoUplink
			case 5:
				// A temporary different route during an in-place update.
				tmp := base
				tmp.gateway.Index++
				return tmp, nil
			}
			return base, nil
		}
		go monitorPath(ctx, cancel, base, events, read, false)
		// Two Ethernet parameter notifications 8 ms apart, as seen in the field.
		events <- "interface_changed"
		time.Sleep(8 * time.Millisecond)
		events <- "interface_changed"
		time.Sleep(time.Second)
		synctest.Wait()
		if n != 1 || ctx.Err() != nil {
			t.Fatal("paired notifications", n, context.Cause(ctx))
		}
		for _, reason := range []string{"route_changed", "interface_changed", "route_changed"} {
			events <- reason
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if n != 6 || ctx.Err() != nil {
			t.Fatal("unchanged or recovered path was interrupted", n, context.Cause(ctx))
		}
	})
}

func TestPathSwitch(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*networkPath)
	}{
		{"Ethernet to WiFi", "interface_changed", func(p *networkPath) {
			p.gateway = uplink{LUID: 7, Index: 7, Hop: netip.MustParseAddr("198.51.100.1")}
			p.direct = p.gateway
			p.source = netip.MustParseAddr("198.51.100.8")
		}},
		{"new next hop", "route_changed", func(p *networkPath) { p.gateway.Hop = p.gateway.Hop.Next() }},
		{"new source after DHCP", "interface_changed", func(p *networkPath) { p.source = p.source.Next() }},
		{"new gateway adapter", "interface_changed", func(p *networkPath) { p.gateway.LUID++ }},
		{"reindexed adapter", "interface_changed", func(p *networkPath) { p.gateway.Index++ }},
		{"new direct uplink", "route_changed", func(p *networkPath) { p.direct.LUID++ }},
		{"direct hop only", "interface_changed", func(p *networkPath) { p.direct.Hop = p.direct.Hop.Next() }},
		{"lost uplink", "interface_changed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, recovery := startBettyRecovery(t.Context())
				defer recovery.stop()
				recovery.connected()
				ctx, cancel := context.WithCancelCause(parent)
				defer cancel(nil)
				base := ethernetPath()
				next := base
				if tc.change != nil {
					tc.change(&next)
				}
				events := make(chan string, 1)
				read := func() (networkPath, error) {
					if tc.change == nil {
						return networkPath{}, errNoUplink
					}
					return next, nil
				}
				go monitorPath(ctx, cancel, base, events, read, false)
				events <- tc.reason
				time.Sleep(pathSettle)
				synctest.Wait()
				if ctx.Err() != nil {
					t.Fatal("did not confirm change")
				}
				// A notification storm must not reset the confirmation timer.
				for range 10 {
					events <- tc.reason
					time.Sleep(pathSettle / 10)
				}
				synctest.Wait()
				var change *pathChange
				if !errors.As(context.Cause(ctx), &change) || change.reason != tc.reason || parent.Err() != nil {
					t.Fatal("expected only the old path to be canceled", context.Cause(ctx))
				}
			})
		})
	}
}

func TestPathPollingAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		base := ethernetPath()
		calls := 0
		read := func() (networkPath, error) {
			calls++
			if calls == 1 {
				return base, nil
			}
			return networkPath{}, errNoUplink
		}
		go monitorPath(ctx, cancel, networkPath{direct: base.direct}, nil, read, true)
		time.Sleep(4*time.Second + pathSettle)
		synctest.Wait()
		if calls != 2 || ctx.Err() != nil {
			t.Fatal("failed to obtain initial path or to poll", calls, context.Cause(ctx))
		}
		cancel(errStopRequested)
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls != 2 || !errors.Is(context.Cause(ctx), errStopRequested) {
			t.Fatal("pending path check survived stop")
		}
	})
}

// Exercise IP Helper and the real callback registration without changing
// addresses, routes or adapter settings. This works even on an offline host.
func TestPathWindowsLoopback(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	path, err := currentPath(ip, 0, false)
	if err != nil || path.gateway.LUID == 0 || path.gateway.Index == 0 || path.source != ip {
		t.Fatal("loopback route", err, path)
	}
	if _, err := currentPath(ip, path.gateway.LUID, false); !errors.Is(err, errNoUplink) {
		t.Fatal("accepted a route through the tunnel", err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	stop := watchPath(ctx, cancel, ip, 0, uplink{}, nil)
	cancel(nil)
	stop()
}
