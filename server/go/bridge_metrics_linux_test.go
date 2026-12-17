package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
	"rogue.local/gateway/access"
	"rogue.local/journal"
)

type deadlineResponse struct {
	*httptest.ResponseRecorder
	deadline time.Time
	blocked  bool
}

func (w *deadlineResponse) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func (w *deadlineResponse) Write(b []byte) (int, error) {
	if time.Until(w.deadline) != stall {
		return 0, errors.New("write deadline consumed by rate limiter")
	}
	if w.blocked {
		time.Sleep(stall)
		return 0, context.DeadlineExceeded
	}
	time.Sleep(time.Millisecond)
	return w.ResponseRecorder.Write(b)
}

func TestWriteDeadlineStartsAfterPacing(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/streams", nil)
			raw := &deadlineResponse{ResponseRecorder: httptest.NewRecorder(), blocked: blocked}
			lim := rate.NewLimiter(125000, 64<<10)
			for range maxFlows - 1 {
				lim.ReserveN(time.Now(), 16<<10)
			}
			w := access.Pace(raw, r, lim)
			w = access.PaceDownload(w, r, rate.NewLimiter(50*125000, 64<<10))
			m := new(metrics)
			n, err := m.writeClient(w, make([]byte, 16<<10), mainLink)
			if !raw.deadline.IsZero() {
				t.Fatal("deadline retained")
			}
			want := time.Millisecond
			if blocked {
				want = stall
				if n != 0 || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("blocked write not interrupted", n, err)
				}
			} else if err != nil || n != 16<<10 || !raw.Flushed {
				t.Fatal("healthy write timed out", n, err)
			}
			metrics := m.main.snapshot(false)
			if metrics.RateWait.Count != 1 || metrics.RateWait.P50US <= uint64(stall.Microseconds()) ||
				metrics.ClientWrite.Count != 1 || m.regular.maxWrite[mainLink].Load() != want.Microseconds() {
				t.Fatalf("wrong pacing or write timing: %+v", metrics)
			}
		})
	}
}

type blockedResponse struct{ *httptest.ResponseRecorder }

func (blockedResponse) Write([]byte) (int, error) { return 0, context.DeadlineExceeded }

func TestBridgeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name string
		want journal.GatewayFlowEnd
	}{
		{"complete", journal.GatewayFlowEnd{Completed: 1}},
		{"client_read", journal.GatewayFlowEnd{ClientRead: 1}},
		{"target_read", journal.GatewayFlowEnd{TargetRead: 1}},
		{"client_timeout", journal.GatewayFlowEnd{ClientTimeout: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			remote, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			target, err := ln.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			recorder := httptest.NewRecorder()
			var w http.ResponseWriter = recorder
			var body io.ReadCloser = io.NopCloser(bytes.NewReader([]byte("up")))
			switch tc.name {
			case "client_read":
				body = io.NopCloser(iotest.ErrReader(errors.New("private.example")))
			case "target_read":
				rd, wr := io.Pipe()
				defer wr.Close()
				body = rd
				remote.SetLinger(0)
				remote.Close()
			default:
				if tc.name == "client_timeout" {
					w = blockedResponse{recorder}
				}
				if _, err := remote.Write([]byte("down")); err != nil {
					t.Fatal(err)
				}
				if err := remote.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			sess := new(session)
			sess.finishedDial(parallelLink, time.Millisecond, nil)
			m := &sess.metrics
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				bridgeTCP(ctx, t.Context(), w, body, target, time.Hour, m, parallelLink)
			}()
			if got := m.flowEnd.Parallel; got != tc.want || m.flowEnd.Main != (journal.GatewayFlowEnd{}) {
				t.Fatal(got)
			}
			s := m.parallel.snapshot(false)
			if s.Lifetime.Count != 1 || s.HeaderFlush.Count != 1 || s.OpenActive != 0 || s.OpenPeak != 1 {
				t.Fatal(s)
			}
			if tc.name != "complete" {
				if recovered != http.ErrAbortHandler {
					t.Fatal("incorrect abort", recovered)
				}
				return
			}
			if recovered != nil || !bytes.Equal(recorder.Body.Bytes(), []byte{0, 4, 'd', 'o', 'w', 'n', 0, 0}) ||
				s.ClientWrite.Count != 2 || s.TargetWrite.Count != 1 || m.received.Load() != 2 || m.sent.Load() != 4 {
				t.Fatal("changed framing or missing timing", recovered, s)
			}
			data, err := io.ReadAll(remote)
			if err != nil || string(data) != "up" {
				t.Fatal("incorrect upload", err)
			}
		})
	}
}

func TestFirstBridgeCauseConcurrent(t *testing.T) {
	for range 100 {
		r := bridgeResult{ctx: t.Context(), session: t.Context()}
		var wg sync.WaitGroup
		for _, op := range []bridgeCause{clientRead, clientWrite, targetRead, targetWrite} {
			wg.Go(func() { r.failed(op, io.ErrClosedPipe) })
		}
		wg.Wait()
		saved := bridgeCause(r.first.Load())
		r.record(idleTimeout)
		if saved < clientRead || saved > targetWrite || bridgeCause(r.first.Load()) != saved {
			t.Fatal(saved)
		}
	}
	r := bridgeResult{ctx: t.Context(), session: t.Context()}
	r.failed(targetWrite, context.DeadlineExceeded)
	if bridgeCause(r.first.Load()) != targetTimeout {
		t.Fatal("target deadline not recognized")
	}
}
