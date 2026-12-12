package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestBettyUnreachableGateway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, r := startBettyRecovery(t.Context())
		defer r.stop()
		for range 6 {
			time.Sleep(2 * time.Second)
			r.retry()
		}
		if ctx.Err() != nil {
			t.Fatal("gave up before the retry deadline")
		}
		// The deadline must cancel even an in-flight attempt.
		attempt, cancel := context.WithCancel(ctx)
		defer cancel()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !errors.Is(context.Cause(attempt), context.DeadlineExceeded) {
			t.Fatal("attempts extended the outage", context.Cause(attempt))
		}
	})
}

func TestBettyRecoveryAfterSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, r := startBettyRecovery(t.Context())
		defer r.stop()
		r.connected()
		time.Sleep(time.Hour)
		// A suspend or route change cancels only the current path.
		path, cancel := context.WithCancelCause(ctx)
		cancel(&pathChange{reason: "suspend_gap", gapMS: 3600000})
		r.retry()
		time.Sleep(10 * time.Second)
		r.connected()
		time.Sleep(time.Hour)
		if path.Err() == nil || ctx.Err() != nil {
			t.Fatal("successful recovery was interrupted")
		}
		r.retry()
		time.Sleep(bettyRecoveryLimit)
		synctest.Wait()
		if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			t.Fatal("subsequent outage did not stop the tunnel")
		}
	})
}

func TestBettyUnstableAdmissions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, r := startBettyRecovery(t.Context())
		defer r.stop()
		for range 4 {
			time.Sleep(2 * time.Second)
			r.connected()
			time.Sleep(time.Second)
			r.retry()
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("immediate disconnects reset the deadline")
		}
	})
}

func TestBettyStopDuringRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithCancelCause(t.Context())
		ctx, r := startBettyRecovery(parent)
		cancel(errStopRequested)
		r.stop()
		time.Sleep(time.Minute)
		if !errors.Is(context.Cause(ctx), errStopRequested) {
			t.Fatal("timeout masked the user stop")
		}
	})
}

func TestBettyTimeoutClearsRunningState(t *testing.T) {
	c := controller{done: make(chan error, 1)}
	c.done <- context.DeadlineExceeded
	c.collect()
	if c.done != nil || c.cancel != nil || !strings.Contains(c.lastError, "VPN отключён") {
		t.Fatal("timeout still requires a manual disconnect", c.lastError)
	}
}
