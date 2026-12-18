package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"rogue.local/core"
	"rogue.local/sshtransport"
)

func TestMacNetworkPath(t *testing.T) {
	local := netip.MustParseAddr("127.0.0.1")
	path, err := currentMacPath(t.Context(), local)
	if err != nil || path.gateway.Index == 0 || !path.source.IsLoopback() {
		t.Fatal("cannot read loopback route", err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	stop := watchMacPath(ctx, cancel, local)
	cancel(errStopRequested)
	stop()
}

func TestMacConfirmPathChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		base := networkPath{gateway: uplink{3, "192.0.2.1"}, source: netip.MustParseAddr("192.0.2.2")}
		changes := make(chan string, 1)
		calls := 0
		read := func() (networkPath, error) {
			path := base
			calls++
			switch calls {
			case 1:
				path.gateway.Index++
			case 2:
				// Back to the original route on the confirmation read.
			default:
				path.source = path.source.Next()
			}
			return path, nil
		}
		go monitorPath(ctx, cancel, base, changes, read, false)
		changes <- "interface_changed"
		time.Sleep(2 * pathSettle)
		synctest.Wait()
		if ctx.Err() != nil || calls != 2 {
			t.Fatal("temporary route update interrupted the tunnel")
		}
		// If notifications stop, polling must still catch a DHCP change.
		close(changes)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		var change *pathChange
		if !errors.As(context.Cause(ctx), &change) || change.reason != "route_changed" {
			t.Fatal("missing route change after notification failure", context.Cause(ctx))
		}
	})
}

func TestMacRecoveryAndSSHRefusal(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dev, _ := testMacDevice(t)
	h := macHost{logs: t.TempDir(), dials: new(dialHistory)}
	diag := startClientLog(h.logs, "full")
	calls := 0
	const first = "11111111111111111111111111111111"
	const next = "22222222222222222222222222222222"
	attempt := func(ctx context.Context, d core.PacketDevice, ready func() error, observer core.Observer) error {
		calls++
		if d != dev {
			t.Fatal("utun changed during recovery")
		}
		switch calls {
		case 1:
			observer.Admitted(first, "")
			if err := ready(); err != nil {
				return err
			}
			return &pathChange{reason: "interface_changed"}
		case 2:
			if h.online.Load() || !h.retrying.Load() {
				t.Fatal("missing recovery status")
			}
			observer.Admitted(next, "")
			if err := ready(); err != nil {
				return err
			}
			if !h.online.Load() || h.retrying.Load() {
				t.Fatal("stale recovery status")
			}
			return sshtransport.ErrHostKey
		default:
			t.Fatal("retried a rejected SSH host key")
			return ctx.Err()
		}
	}
	err := h.runSession(t.Context(), func(context.Context) (*macDevice, error) { return dev, nil }, netip.MustParseAddr("127.0.0.1"), attempt, diag)
	diag.finish(t.Context(), "connect", err)
	if !errors.Is(err, sshtransport.ErrHostKey) || calls != 2 || h.online.Load() || h.retrying.Load() {
		t.Fatal("session did not stop on SSH refusal", err)
	}
	for _, row := range clientRows(t, h.logs) {
		if row.Event == "reconnected" && row.SessionID == next && row.PreviousID == first {
			return
		}
	}
	t.Fatal("did not link the two sessions")
}
