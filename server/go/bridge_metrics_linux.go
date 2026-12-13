package main

import (
	"context"
	"sync/atomic"
	"time"

	"rogue.local/journal"
)

type bridgeCause uint32

const (
	bridgeComplete bridgeCause = iota + 1
	sessionCanceled
	requestCanceled
	idleTimeout
	clientTimeout
	targetTimeout
	headerFlush
	clientRead
	clientWrite
	targetRead
	targetWrite
	targetCloseWrite
)

// The timer, cancellation callback and both copy loops race to publish
// one observation before closing either peer. Only the handler increments
// counters, after the upload worker has returned.
type bridgeResult struct {
	ctx, session context.Context
	first        atomic.Uint32
}

func (r *bridgeResult) record(cause bridgeCause) {
	r.first.CompareAndSwap(0, uint32(cause))
}

func (r *bridgeResult) failed(op bridgeCause, err error) {
	if r.first.Load() != 0 {
		return
	}
	switch {
	case r.session.Err() != nil:
		op = sessionCanceled
	case r.ctx.Err() == context.Canceled:
		op = requestCanceled
	case journal.Code(err) == "timeout":
		switch op {
		case targetRead, targetWrite, targetCloseWrite:
			op = targetTimeout
		default:
			op = clientTimeout
		}
	}
	r.record(op)
}

func (m *metrics) finishedBridge(lane int, elapsed time.Duration, cause bridgeCause) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.measurements(lane).lifetime.Observe(elapsed)
	m.measurements(lane).opened.Add(-1)
	e := m.flowEnd.Lane(lane == parallelLink)
	switch cause {
	case bridgeComplete:
		e.Completed++
	case sessionCanceled:
		e.SessionCanceled++
	case requestCanceled:
		e.RequestCanceled++
	case idleTimeout:
		e.IdleTimeout++
	case clientTimeout:
		e.ClientTimeout++
	case targetTimeout:
		e.TargetTimeout++
	case headerFlush:
		e.HeaderFlush++
	case clientRead:
		e.ClientRead++
	case clientWrite:
		e.ClientWrite++
	case targetRead:
		e.TargetRead++
	case targetWrite:
		e.TargetWrite++
	case targetCloseWrite:
		e.TargetCloseWrite++
	default:
		e.Other++
	}
}
