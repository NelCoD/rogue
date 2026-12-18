//go:build darwin || windows

package main

import (
	"slices"
	"sync"
	"time"
)

// One bounded, memory-only history per connect. The owner can request it
// over the existing authenticated pipe. Never add addresses or error text.
type dialEvent struct {
	Role    string `json:"role"`
	Reason  string `json:"reason"`
	Port    int    `json:"port"`
	Start   int64  `json:"startMs"`
	TCP     int64  `json:"tcpUs"`
	Attempt int    `json:"attempt"`
}

type dialSnapshot struct {
	Events  []dialEvent `json:"events"`
	Omitted int         `json:"omitted"`
}

type dialHistory struct {
	mu       sync.Mutex
	attempts int
	data     dialSnapshot
}

func (d *dialHistory) attempt() func(string, time.Time, time.Duration, int) {
	d.mu.Lock()
	d.attempts++
	n := d.attempts
	d.mu.Unlock()
	seen := make(map[string]bool)
	return func(role string, start time.Time, tcp time.Duration, port int) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(d.data.Events) >= 128 {
			d.data.Omitted++
			return
		}
		reason := "session"
		switch role {
		case "main", "ssh":
			if n > 1 {
				reason = "recovery"
			}
		case "udp":
			reason = "udp_demand"
		case "parallel":
			reason = "primary_busy"
		default:
			return
		}
		if seen[role] {
			reason = "redial"
		}
		seen[role] = true
		d.data.Events = append(d.data.Events, dialEvent{role, reason, port, start.UnixMilli(), tcp.Microseconds(), n})
	}
}

func (d *dialHistory) snapshot() *dialSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return &dialSnapshot{Events: slices.Clone(d.data.Events), Omitted: d.data.Omitted}
}
