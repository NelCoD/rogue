//go:build darwin || windows

package main

import (
	"context"
	"net/netip"
	"time"
)

// Metrics and lifetimes can change without affecting either socket path.
// The gateway can have a more specific route than the default used by the
// direct bridge. Keep the two decisions separate and never log addresses.
type networkPath struct {
	gateway uplink
	source  netip.Addr
	direct  uplink
}

const pathSettle = 150 * time.Millisecond

func monitorPath(ctx context.Context, cancel context.CancelCauseFunc, base networkPath, changes <-chan string, read func() (networkPath, error), poll bool) {
	last := time.Now().UnixMilli()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var check <-chan time.Time
	var reason string
	confirming := false
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-changes:
			if !ok {
				changes, poll = nil, true
				continue
			}
			// A fixed window coalesces bursts without letting a steady
			// stream of notifications postpone a real switch indefinitely.
			if check == nil {
				reason, check = event, time.After(pathSettle)
			}
		case <-ticker.C:
			// Wall time detects suspend across monotonic clock sources.
			now := time.Now().UnixMilli()
			if now-last > 8000 {
				cancel(&pathChange{reason: "suspend_gap", gapMS: now - last})
				return
			}
			last = now
			if check == nil && (poll || base.gateway == (uplink{})) {
				reason, check = "route_changed", time.After(pathSettle)
			}
		case <-check:
			check = nil
			path, err := read()
			if base.gateway == (uplink{}) {
				// A failed initial lookup gives us no endpoint to compare.
				if err != nil {
					continue
				}
				base.gateway, base.source = path.gateway, path.source
			}
			if err == nil && path == base {
				confirming = false
				continue
			}
			// An OS can briefly remove a route during an in-place update.
			// Confirm a changed or unavailable path before dropping sockets.
			if !confirming {
				confirming = true
				check = time.After(pathSettle)
				continue
			}
			cancel(&pathChange{reason: reason})
			return
		}
	}
}
