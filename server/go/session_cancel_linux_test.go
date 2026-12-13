package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"rogue.local/journal"
)

func TestDialOutcomeBursts(t *testing.T) {
	main := new(tls.Conn)
	s := newSession(-1, main, testPolicy(t), "adaptive")
	defer s.cancel()
	g := &gateway{active: s, policy: s.policy}
	for range 2 {
		for _, cause := range []error{syscall.ECONNREFUSED, context.DeadlineExceeded} {
			g.dial = func(context.Context, string, string) (net.Conn, error) { return nil, cause }
			for range 4 {
				w := httptest.NewRecorder()
				g.streamRequest(w, streamReq("1.1.1.1:443"), main)
				if w.Code != http.StatusBadGateway {
					t.Fatal("wrong dial status", w.Code)
				}
			}
		}
	}
	s.activeStreams.Wait()
	if s.metrics.dials != (journal.DialErrors{Refused: 8, Timeout: 8}) ||
		s.metrics.flowOpen.Main.DialFailed != 16 || s.metrics.activity.Current() != 0 ||
		s.metrics.flowEnd.Main != (journal.GatewayFlowEnd{}) {
		t.Fatal("dial rejection retried, leaked or counted as a stream failure")
	}
}

// A client can stop reading DATA without closing the HTTP/2 connection.
// Losing main must still release the stream and let the next session in.
func TestSessionCancelBlockedParallel(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	g := &gateway{policy: testPolicy(t), dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, ln.Addr().String())
	}}
	primary := make(chan *tls.Conn, 1)
	finished := make(chan struct{})
	siblingDone := make(chan struct{}, 2)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Context().Value(peerConnKey{}).(*tls.Conn)
		if r.URL.Path == "/main" {
			primary <- c
			return
		}
		if r.URL.Path == "/sibling" {
			defer func() { siblingDone <- struct{}{} }()
		} else {
			defer close(finished)
		}
		g.streamRequest(w, r, c)
	}))
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, peerConnKey{}, c) }
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	defer stop()
	mainReq, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/main", nil)
	res, err := ts.Client().Do(mainReq)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	key, err := res.TLS.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	s := newSession(-1, <-primary, g.policy, "adaptive")
	defer s.cancel()
	s.metrics.sockets = make(map[*tls.Conn]*socketSample)
	g.mu.Lock()
	g.active = s
	g.mu.Unlock()
	tr := ts.Client().Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	tr.MaxConnsPerHost = 1
	tr.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: 65535}
	req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL+"/streams", nil)
	req.Header = streamReq("1.1.1.1:443").Header
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(key))
	stream, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != 200 || stream.ProtoMajor != 2 {
		t.Fatal("stream rejected")
	}
	remote, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	remote.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err = remote.Write(bytes.Repeat([]byte{7}, 256<<10)); err != nil {
		t.Fatal(err)
	}
	// Fill the advertised window. No application reads, hence no WINDOW_UPDATE.
	for s.metrics.sent.Load() < 32<<10 {
		if ctx.Err() != nil {
			t.Fatal("did not fill stream window")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	if sent := s.metrics.sent.Load(); sent > 65535 {
		t.Fatal("test did not apply backpressure", sent)
	}
	// Reset one sibling, then complete a third request on the same socket.
	// Neither may tear down the blocked stream or force a redial.
	for _, reset := range []bool{true, false} {
		other := req.Clone(ctx)
		other.URL.Path = "/sibling"
		reply, err := tr.RoundTrip(other)
		if err != nil {
			t.Fatal(err)
		}
		if reply.StatusCode != 200 {
			reply.Body.Close()
			t.Fatal(reply.StatusCode)
		}
		peer, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		if !reset {
			if _, err := peer.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			peer.CloseWrite()
			data, err := io.ReadAll(reply.Body)
			if err != nil || !bytes.Equal(data, []byte{0, 2, 'o', 'k', 0, 0}) {
				t.Fatal("sibling did not finish", err)
			}
		}
		reply.Body.Close()
		select {
		case <-siblingDone:
		case <-ctx.Done():
			t.Fatal("sibling did not release its slot")
		}
		peer.Close()
	}
	s.metrics.mu.Lock()
	shared := len(s.metrics.sockets) == 1 && s.metrics.activity.Current() == 1
	s.metrics.mu.Unlock()
	if !shared {
		t.Fatal("request reset affected a peer or caused a redial")
	}
	started := time.Now()
	s.cancel()
	select {
	case <-finished:
		t.Log("shutdown", time.Since(started))
	case <-time.After(time.Second):
		t.Fatal("flow-controlled HTTP/2 response retained an active slot after session cancellation")
	}
	s.activeStreams.Wait()
	want := journal.GatewayFlowEnd{SessionCanceled: 1, RequestCanceled: 1, Completed: 1}
	if s.metrics.flowEnd.Parallel != want || s.metrics.activity.Current() != 0 || s.metrics.parallel.opened.Current() != 0 {
		t.Fatal("missing cancellation or retained slots", s.metrics.flowEnd)
	}
}
