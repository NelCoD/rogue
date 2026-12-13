package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"rogue.local/journal"
)

var blockedIPs = []string{"0.0.0.0", "10.1.2.3", "100.100.100.200", "127.0.0.1", "127.255.0.1", "169.254.169.254", "168.63.129.16",
	"172.17.0.1", "192.168.1.1", "10.253.240.1", "192.0.0.192", "192.0.2.1", "198.18.1.2", "198.51.100.4",
	"203.0.113.7", "224.0.0.1", "255.255.255.255", "9.9.9.1", "9.9.9.2", "93.184.216.203", "8.8.8.8"}

func streamReq(values ...string) *http.Request {
	req := httptest.NewRequest("POST", "/streams", nil)
	req.Header.Set("X-Rogue-Flow", flowVersion)
	for _, v := range values {
		req.Header.Add("X-Destination", v)
	}
	return req
}

func TestDestinationBeforeDial(t *testing.T) {
	c := new(tls.Conn)
	p := testPolicy(t)
	g := &gateway{policy: p, active: newSession(-1, c, p, "bounded")}
	defer g.active.cancel()
	var dials []string
	g.dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp4" {
			t.Fatal(network)
		}
		dials = append(dials, target)
		return nil, errors.New("dial intercepted")
	}
	bad := [][]string{nil, {""}, {"1.1.1.1:80", "1.1.1.1:80"}, {"1.1.1.1:80", "127.0.0.1:80"}, {"1.1.1.1:80,8.8.4.4:53"},
		{"example.org:443"}, {"[::1]:80"}, {"[::ffff:1.1.1.1]:80"}, {"1.1.1.1:0"}, {"1.1.1.1:65536"}, {"1.1.1.1:+1"}, {"1.1.1.1:080"},
		{"1.1.01.1:80"}, {"1.1.1.1: "}, {" 1.1.1.1:80"}, {"1.1.1.1:80 "}, {"1.1.1.1"}, {"2130706433:80"}, {"1.1.1.1:80/path"}}
	for _, ip := range blockedIPs {
		bad = append(bad, []string{ip + ":443"})
	}
	for _, values := range bad {
		w := httptest.NewRecorder()
		g.streamRequest(w, streamReq(values...), c)
		if w.Code != 404 || len(dials) != 0 {
			t.Fatalf("admitted %q, dials %v", values, dials)
		}
	}
	for i, value := range []string{"1.1.1.1:1", "8.8.4.4:53", "1.1.1.1:65535"} {
		w := httptest.NewRecorder()
		g.streamRequest(w, streamReq(value), c)
		if w.Code != 502 || len(dials) != i+1 || dials[i] != value {
			t.Fatal(value, dials)
		}
	}
}

func TestStreamRequiresCurrentPrimary(t *testing.T) {
	g := &gateway{policy: testPolicy(t)}
	main := new(tls.Conn)
	g.active = newSession(-1, main, testPolicy(t), "adaptive")
	defer g.active.cancel()
	for _, conn := range []*tls.Conn{new(tls.Conn), main} {
		if conn == main {
			g.active.cancel()
		}
		w := httptest.NewRecorder()
		g.streamRequest(w, streamReq("1.1.1.1:443"), conn)
		if w.Code != 404 || g.active.streams.Load() != 0 {
			t.Fatal("unbound stream admitted")
		}
	}
}

func TestParallelSessionBinding(t *testing.T) {
	peers := make(chan *tls.Conn, 2)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		peers <- c.(*tls.Conn)
		return ctx
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	bind := func() (*tls.Conn, string) {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		defer tr.CloseIdleConnections()
		res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		key, err := res.TLS.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
		if err != nil {
			t.Fatal(err)
		}
		return <-peers, "Bearer " + base64.RawURLEncoding.EncodeToString(key)
	}
	a, ka := bind()
	b, kb := bind()
	s := newSession(-1, a, testPolicy(t), "adaptive")
	defer s.cancel()
	if !boundStream(s, a, "") || !boundStream(s, b, ka) ||
		boundStream(s, b, kb) || boundStream(s, b, "") ||
		boundStream(s, b, ka[:49]+"!") || boundStream(s, a, ka) {
		t.Fatal("incorrect admission")
	}
	s.cancel()
	if boundStream(s, b, ka) {
		t.Fatal("cancelled session admitted")
	}
}

func TestHTTP2AuthAndScope(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pin := sha256.Sum256(der)
	for _, authorized := range []bool{true, false} {
		func() {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			g := &gateway{policy: testPolicy(t), config: &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: roots,
				ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}}
			dir := t.TempDir()
			g.diag = journal.NewGateway(dir)
			defer g.diag.Close()
			if authorized {
				g.pin = pin[:]
			}
			// A sentinel session prevents opening a TUN even with a valid pin.
			g.active = newSession(-1, nil, testPolicy(t), "adaptive")
			defer g.active.cancel()
			done := make(chan error, 1)
			go func() { done <- g.serveHTTP(l) }()
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}}, ForceAttemptHTTP2: true}
			defer tr.CloseIdleConnections()
			for path, want := range map[string]int{"/packets": 503, "/streams": 404, "/unknown": 404} {
				if !authorized {
					want = 404
				}
				req, _ := http.NewRequest("POST", "https://"+l.Addr().String()+path, nil)
				req.Header.Set("X-Rogue-Flow", flowVersion)
				req.Header.Set("X-Destination", "127.0.0.1:443")
				resp, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.ProtoMajor != 2 || resp.StatusCode != want {
					t.Fatal(path, resp.Proto, resp.StatusCode)
				}
			}
			if authorized {
				testFlowLimit(t, g, tr, l.Addr().String())
				untrusted := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}
				defer untrusted.CloseIdleConnections()
				req, _ := http.NewRequest("POST", "https://"+l.Addr().String()+"/packets", nil)
				if resp, err := untrusted.RoundTrip(req); err == nil {
					resp.Body.Close()
					t.Fatal("missing client certificate accepted")
				}
			}
			l.Close()
			<-done
			g.diag.Close()
			rows := readJournal(t, dir)
			if !authorized {
				if len(rows) != 2 || rows[0].Event != "auth_rejected" || rows[0].Stage != "pin" || rows[1].Count != 2 {
					t.Fatal(rows)
				}
				return
			}
			var overloaded, denied bool
			for _, row := range rows {
				if row.Event == "capacity_reached" && row.Stage == "streams" {
					overloaded = true
				}
				if row.Event == "auth_rejected" && row.Stage == "tls" {
					denied = true
				}
			}
			g.active.activeStreams.Wait()
			_, peak := g.active.metrics.activity.Snapshot(false)
			if !overloaded || !denied || peak != maxFlows {
				t.Fatalf("capacity=%v certificate rejection=%v peak=%d", overloaded, denied, peak)
			}
		}()
	}
}

func TestBridgeBidirectional(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, b := net.Pipe()
		go func() { defer a.Close(); io.Copy(a, a) }()
		bridge(w, r, b, func(error) {})
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rd, wr := io.Pipe()
	defer wr.Close()
	req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL, rd)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatal(resp.Proto)
	}
	msg := bytes.Repeat([]byte("test"), 8192)
	for range 3 {
		if _, err = wr.Write(msg); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(msg))
		if _, err = io.ReadFull(resp.Body, b); err != nil || !bytes.Equal(msg, b) {
			t.Fatal("echo", err)
		}
	}
}

func TestFlowDialCancellation(t *testing.T) {
	for _, side := range []string{"session", "request"} {
		t.Run(side, func(t *testing.T) {
			main := new(tls.Conn)
			p := testPolicy(t)
			g := &gateway{policy: p, active: newSession(-1, main, p, "bounded")}
			defer g.active.cancel()
			started := make(chan struct{})
			g.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				g.streamRequest(httptest.NewRecorder(), streamReq("1.1.1.1:443").WithContext(ctx), main)
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("dial skipped")
			}
			if side == "session" {
				g.active.cancel()
			} else {
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("dial leaked")
			}
			g.active.activeStreams.Wait()
			open := g.active.metrics.flowOpen.Main
			if open.Dial.Count != 1 || open.DialFailed != 1 || open.HeaderFlush.Count != 0 {
				t.Fatal("canceled dial", open)
			}
		})
	}
}

type failedHeaderFlush struct{ http.ResponseWriter }

func (failedHeaderFlush) FlushError() error { return io.ErrClosedPipe }

func TestFlowHeaderFlushFailure(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	main := new(tls.Conn)
	p := testPolicy(t)
	g := &gateway{policy: p, active: newSession(-1, main, p, "bounded")}
	defer g.active.cancel()
	g.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, listener.Addr().String())
	}
	g.streamRequest(failedHeaderFlush{httptest.NewRecorder()}, streamReq("1.1.1.1:443"), main)
	open := g.active.metrics.flowOpen.Main
	if open.Dial.Count != 1 || open.DialFailed != 0 || open.HeaderFlush.Count != 1 || open.HeaderFlushFailed != 1 {
		t.Fatal("expected a successful dial followed by a failed header flush", open)
	}
	if g.active.metrics.flowEnd.Main != (journal.GatewayFlowEnd{HeaderFlush: 1}) {
		t.Fatal("header flush counted incorrectly")
	}
}

func TestFlowIdleAndCancellation(t *testing.T) {
	for _, side := range []string{"idle", "session", "request"} {
		t.Run(side, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			peer, err := net.Dial("tcp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			target, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			session, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			m := new(metrics)
			m.parallel.opened.Add(1)
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				ctx, stop := context.WithCancel(r.Context())
				defer stop()
				unbind := context.AfterFunc(session, stop)
				defer unbind()
				idle := time.Hour
				if side == "idle" {
					idle = 150 * time.Millisecond
				}
				bridgeTCP(ctx, session, w, r.Body, target, idle, m, parallelLink)
			}))
			ts.EnableHTTP2 = true
			ts.StartTLS()
			defer ts.Close()
			ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
			defer stop()
			rd, wr := io.Pipe()
			defer wr.Close()
			req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL, rd)
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if side == "session" {
				cancel()
			}
			if side == "request" {
				// As in the client, interrupt the outstanding body read too.
				stop()
				wr.CloseWithError(context.Canceled)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("bridge blocked")
			}
			if open := m.flowOpen.Parallel; open.HeaderFlush.Count != 1 || open.HeaderFlushFailed != 0 {
				t.Fatal("missing initial header flush", open)
			}
			want := map[string]journal.GatewayFlowEnd{
				"idle": {IdleTimeout: 1}, "request": {RequestCanceled: 1}, "session": {SessionCanceled: 1},
			}[side]
			if got := m.flowEnd.Parallel; got != want {
				t.Fatalf("secondary close counted or wrong reason: %+v", got)
			}
			if _, err = io.ReadAll(resp.Body); err == nil {
				t.Fatal("aborted stream ended as FIN")
			}
			peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err = peer.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatal("missing upstream reset", err)
			}
		})
	}
}

// Hold all server slots in the dial phase with authenticated HTTP/2 requests.
// The normal client's own admission limit would hide the server-side boundary.
func testFlowLimit(t *testing.T, g *gateway, tr *http.Transport, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cfg := tr.TLSClientConfig.Clone()
	cfg.NextProtos = []string{"h2"}
	main, err := tls.Dial("tcp4", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer main.Close()
	state := main.ConnectionState()
	key, err := state.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	proof := "Bearer " + base64.RawURLEncoding.EncodeToString(key)
	g.mu.Lock()
	g.active.main = main
	started := make(chan struct{}, maxFlows)
	release := make(chan struct{})
	g.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("intercepted")
	}
	g.mu.Unlock()
	request := func() int {
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/streams", nil)
		req.Header = streamReq("1.1.1.1:443").Header
		req.Header.Set("Authorization", proof)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return -1
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	results := make(chan int, maxFlows)
	for range maxFlows {
		go func() { results <- request() }()
	}
	for range maxFlows {
		select {
		case <-started:
		case status := <-results:
			t.Fatal("premature rejection", status)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if got := request(); got != 503 {
		t.Fatal("expected overload", got)
	}
	close(release)
	for range maxFlows {
		if got := <-results; got != 502 {
			t.Fatal("unexpected dial result", got)
		}
	}
	if got := request(); got != 502 {
		t.Fatal("slot not recovered", got)
	}
}
