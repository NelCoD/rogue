package main

import (
	"context"
	"errors"
	"net"
	"time"

	"rogue.local/journal"
)

// The transport and utun descriptor are owned by the unprivileged host.
// A daemon restart need only restore the resolver and the control connection.
// Never give a sequence of short-lived daemon processes unlimited retries.
func (h *macHost) watchHelper(ctx context.Context, dev *macDevice, diag *clientLog) {
	defer h.repairing.Store(false)
	conn := dev.control
	var last time.Time
	for {
		waitHelper(ctx, conn)
		if ctx.Err() != nil {
			return
		}
		h.repairing.Store(true)
		diag.Log(journal.Event{Name: "helper_lost", Mode: "full", Stage: "adapter"})
		if dev.resume == nil || (!last.IsZero() && time.Since(last) < 5*time.Second) {
			return
		}
		var err error
		conn, err = restoreControl(ctx, dev.resume)
		if err != nil {
			return
		}
		last = time.Now()
		diag.Log(journal.Event{Name: "helper_restored", Mode: "full", Stage: "adapter"})
		h.repairing.Store(false)
	}
}

func waitHelper(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		// Give the daemon a chance to release its reference to utun and DNS.
		conn.CloseWrite()
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	})
	defer stop()
	var end [1]byte
	conn.Read(end[:])
}

func restoreControl(parent context.Context, resume func(context.Context) (*net.UnixConn, error)) (*net.UnixConn, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		conn, err := resume(ctx)
		if err == nil || errors.Is(err, errHelperDenied) {
			return conn, err
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil, ctx.Err()
}
