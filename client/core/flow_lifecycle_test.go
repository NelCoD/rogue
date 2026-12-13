package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"rogue.local/journal"
)

func TestFlowHalfCloseAndResetBursts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	const burst = 40
	pending := make(chan struct{}, burst)
	up := bytes.Repeat([]byte("after server FIN"), 8192)
	down := bytes.Repeat([]byte("after client FIN"), 8192)
	d, app := flowTestStacks(t, ctx, func(w http.ResponseWriter, r *http.Request) {
		dst := r.Header.Get("X-Destination")
		if dst == "192.0.2.1:81" {
			pending <- struct{}{}
			select {
			case <-ctx.Done():
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("X-Rogue-Flow", flowVersion)
		w.(http.Flusher).Flush()
		download := func() {
			remaining := down
			for len(remaining) > 0 {
				n := min(len(remaining), 16382)
				if _, err := w.Write(binary.BigEndian.AppendUint16(nil, uint16(n))); err != nil {
					t.Error(err)
					return
				}
				if _, err := w.Write(remaining[:n]); err != nil {
					t.Error(err)
					return
				}
				remaining = remaining[n:]
			}
			if _, err := w.Write([]byte{0, 0}); err != nil {
				t.Error(err)
				return
			}
			w.(http.Flusher).Flush()
		}
		if dst == "192.0.2.1:82" {
			download()
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(data, up) {
			t.Errorf("upload truncated at %d: %v", len(data), err)
		}
		if dst == "192.0.2.1:83" {
			download()
		}
	})
	addr := func(port uint16) tcpip.FullAddress {
		return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: port}
	}
	finish := func() {
		t.Helper()
		done := make(chan struct{})
		go func() { d.workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("retained flow", ctx.Err())
		}
	}
	transfer := func(port uint16) {
		t.Helper()
		c, err := gonet.DialContextTCP(ctx, app.Stack, addr(port), header.IPv4ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		end, _ := ctx.Deadline()
		c.SetDeadline(end)
		download := func() {
			data, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(data, down) {
				t.Fatalf("download truncated at %d: %v", len(data), err)
			}
		}
		if port == 82 {
			download()
		}
		if _, err = c.Write(up); err != nil {
			t.Fatal(err)
		}
		if err = c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if port == 83 {
			download()
		}
		finish()
	}
	transfer(82)
	transfer(83)
	for round := 1; round <= 2; round++ {
		var endpoints [burst]tcpip.Endpoint
		for i := range endpoints {
			ep, e := app.Stack.NewEndpoint(tcp.ProtocolNumber, header.IPv4ProtocolNumber, new(waiter.Queue))
			if e != nil {
				t.Fatal(e)
			}
			endpoints[i] = ep
			t.Cleanup(ep.Close)
			e = ep.Connect(addr(81))
			if _, ok := e.(*tcpip.ErrConnectStarted); e != nil && !ok {
				t.Fatal(e)
			}
		}
		// All requests reached the peer. None has received response headers.
		for range burst {
			select {
			case <-pending:
			case <-ctx.Done():
				t.Fatal("missing attempts")
			}
		}
		for _, ep := range endpoints {
			ep.Abort()
		}
		finish()
		transfer(82)
		transfer(83)
		total, window := d.metrics.WindowSnapshot(false)
		want := uint64(round * burst)
		if total.OpenErrorReasons != (journal.OpenErrorReasons{ApplicationReset: want}) || total.OpenErrors != want ||
			total.FlowOpen.Main.CanceledBeforeResponse+total.FlowOpen.Parallel.CanceledBeforeResponse != want ||
			total.Aborted != 0 || total.FlowEnd.Main.Completed+total.FlowEnd.Parallel.Completed != uint64(2*(round+1)) ||
			window.TCPActive != 0 || window.Channels.Main.OpenActive != 0 || window.Channels.Parallel.OpenActive != 0 {
			t.Fatal("wrong outcome after reset burst", round, total.OpenErrorReasons, total.FlowEnd, window.TCPActive)
		}
	}
}
