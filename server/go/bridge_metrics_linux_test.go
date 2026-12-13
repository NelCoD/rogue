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
	"time"

	"rogue.local/journal"
)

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
