package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"rogue.local/core"
)

func TestMacRestoreControlWithoutGatewayReconnect(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	first, _, helper := testMacPair(t)
	replacement, _ := testMacDevice(t)
	defer replacement.close()
	h := macHost{logs: t.TempDir(), dials: new(dialHistory)}
	d := startClientLog(h.logs, "full")
	tries := 0
	restored := make(chan struct{})
	first.resume = func(context.Context) (*net.UnixConn, error) {
		tries++
		if tries == 1 {
			return nil, errHelperMissing
		}
		close(restored)
		return replacement.control, nil
	}
	opens := 0
	open := func(context.Context) (*macDevice, error) {
		opens++
		return first, nil
	}
	relay := func(c context.Context, dev core.PacketDevice, ready func() error, obs core.Observer) error {
		obs.Admitted("11111111111111111111111111111111", "")
		if err := ready(); err != nil {
			return err
		}
		helper.Close()
		select {
		case <-restored:
		case <-c.Done():
			t.Fatal("daemon loss interrupted the transport")
		}
		if !h.online.Load() || dev != first {
			t.Fatal("dropped active tunnel")
		}
		stop()
		return c.Err()
	}
	err := h.runSession(ctx, open, netip.MustParseAddr("127.0.0.1"), relay, d)
	d.finish(ctx, "connect", err)
	if err != nil || opens != 1 || tries != 2 || h.online.Load() || h.repairing.Load() {
		t.Fatal(err, opens, tries)
	}
	var lost, back int
	for _, row := range clientRows(t, h.logs) {
		switch row.Event {
		case "helper_lost":
			lost++
		case "helper_restored":
			back++
		case "connection_lost", "reconnected", "connect_failed":
			t.Fatal("spurious gateway outage", row.Event)
		}
	}
	if lost != 1 || back != 1 {
		t.Fatal("missing recovery logs", lost, back)
	}
}

func TestMacRebuildAfterHelperLoss(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
	defer stop()
	first, _, helper := testMacPair(t)
	second, _ := testMacDevice(t)
	h := macHost{logs: t.TempDir(), dials: new(dialHistory)}
	d := startClientLog(h.logs, "full")
	opens := 0
	open := func(context.Context) (*macDevice, error) {
		opens++
		switch opens {
		case 1:
			return first, nil
		case 2:
			select {
			case <-first.stopped:
			default:
				t.Fatal("old interface is still open")
			}
			return nil, errHelperMissing
		case 3:
			return second, nil
		default:
			t.Fatal("unexpected extra setup")
			return nil, errHelperDenied
		}
	}
	const before = "11111111111111111111111111111111"
	const after = "22222222222222222222222222222222"
	relay := func(c context.Context, dev core.PacketDevice, ready func() error, obs core.Observer) error {
		if dev == first {
			obs.Admitted(before, "")
			if err := ready(); err != nil {
				return err
			}
			helper.Close()
			<-c.Done()
			return c.Err()
		}
		if dev != second || !h.retrying.Load() {
			t.Fatal("incorrect replacement state")
		}
		obs.Admitted(after, "")
		if err := ready(); err != nil {
			return err
		}
		if h.retrying.Load() || !h.online.Load() {
			t.Fatal("did not return online")
		}
		stop()
		return c.Err()
	}
	err := h.runSession(ctx, open, netip.MustParseAddr("127.0.0.1"), relay, d)
	d.finish(ctx, "connect", err)
	if err != nil || opens != 3 {
		t.Fatal(err, opens)
	}
	var interrupted, restored bool
	for _, row := range clientRows(t, h.logs) {
		switch row.Event {
		case "connection_lost":
			interrupted = row.Stage == "adapter" && row.SessionID == before
		case "reconnected":
			restored = row.PreviousID == before && row.SessionID == after
		}
	}
	if !interrupted || !restored {
		t.Fatal("missing link between sessions")
	}
}

func TestMacRebuildAfterDeviceFailure(t *testing.T) {
	for _, failure := range []string{"write", "reader stopped during handshake"} {
		t.Run(failure, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			h := macHost{logs: t.TempDir(), dials: new(dialHistory)}
			d := startClientLog(h.logs, "full")
			var first *macDevice
			opens, attempts := 0, 0
			open := func(context.Context) (*macDevice, error) {
				opens++
				dev, _ := testMacDevice(t)
				if opens == 1 {
					first = dev
				}
				return dev, nil
			}
			relay := func(c context.Context, dev core.PacketDevice, ready func() error, obs core.Observer) error {
				attempts++
				if attempts == 1 {
					if failure == "write" {
						return core.RelayFailure("tun", "write", net.ErrClosed)
					}
					first.file.Close()
					<-c.Done()
					return c.Err()
				}
				if dev == first {
					t.Error("reused a broken adapter")
				}
				stop()
				return c.Err()
			}
			err := h.runSession(ctx, open, netip.MustParseAddr("127.0.0.1"), relay, d)
			d.finish(ctx, "connect", err)
			if err != nil || opens != 2 || attempts != 2 {
				t.Fatal(err, opens, attempts)
			}
		})
	}
}

func TestMacRecoveryBoundedAndCancelable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		_, err := restoreControl(t.Context(), func(ctx context.Context) (*net.UnixConn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != 3*time.Second {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(t.Context())
		calls := 0
		_, err = restoreControl(ctx, func(context.Context) (*net.UnixConn, error) {
			calls++
			stop()
			return nil, errHelperMissing
		})
		if !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatal("retried after manual stop")
		}
	})
	for _, cause := range []error{errHelperDenied, errHelperMissing, errHelperBusy, errStopRequested} {
		t.Run(cause.Error(), func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				h := macHost{logs: dir}
				d := startClientLog(h.logs, "full")
				ctx, stop := context.WithCancelCause(t.Context())
				defer stop(nil)
				started := time.Now()
				calls := 0
				err := h.runSession(ctx, func(context.Context) (*macDevice, error) {
					calls++
					if cause == errStopRequested {
						stop(cause)
					}
					return nil, cause
				}, netip.Addr{}, nil, d)
				d.finish(ctx, "adapter", err)
				if cause == errStopRequested {
					if err != nil || calls != 1 {
						t.Fatal("manual stop failed", err, calls)
					}
				} else if err != cause {
					t.Fatal("wrong error", err)
				}
				if cause == errHelperMissing {
					if time.Since(started) != bettyRecoveryLimit || calls < 2 {
						t.Fatal("bad retry budget", time.Since(started), calls)
					}
				} else if calls != 1 {
					t.Fatal("unexpected retry", calls)
				}
				if h.retrying.Load() || h.online.Load() {
					t.Fatal("stale UI state")
				}
			})
		})
	}
}
