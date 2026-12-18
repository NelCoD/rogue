//go:build darwin || windows || android

package main

import (
	"context"
	"time"
)

const bettyRecoveryLimit = 15 * time.Second

// One deadline covers all attempts, including a stalled handshake or a
// missing uplink. Only the connect goroutine changes the timer. Its callback
// cancels the whole tunnel, not just the current, replaceable path.
type bettyRecovery struct {
	cancel           context.CancelCauseFunc
	timer            *time.Timer
	deadline, online time.Time
}

func startBettyRecovery(parent context.Context) (context.Context, *bettyRecovery) {
	ctx, cancel := context.WithCancelCause(parent)
	r := &bettyRecovery{cancel: cancel, deadline: time.Now().Add(bettyRecoveryLimit)}
	r.timer = time.AfterFunc(bettyRecoveryLimit, func() { cancel(context.DeadlineExceeded) })
	return ctx, r
}

func (r *bettyRecovery) connected() {
	if !r.timer.Stop() {
		// Expiry won the race with admission. Never reuse a timer whose
		// callback could still cancel a subsequent session.
		r.cancel(context.DeadlineExceeded)
		return
	}
	r.online = time.Now()
}

func (r *bettyRecovery) retry() {
	if r.online.IsZero() {
		return
	}
	// Repeated admissions followed by immediate failures (e.g. on the
	// datagram channel) must not extend the outage indefinitely.
	if time.Since(r.online) >= 5*time.Second {
		r.deadline = time.Now().Add(bettyRecoveryLimit)
	}
	r.online = time.Time{}
	r.timer.Reset(time.Until(r.deadline))
}

func (r *bettyRecovery) stop() {
	r.timer.Stop()
	r.cancel(nil)
}
