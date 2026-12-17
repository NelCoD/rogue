package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"rogue.local/core"
	"rogue.local/core/testutil"
	"rogue.local/journal"
)

// Use the service's retry loop and real HTTP/2 transport on loopback. Only
// the packet device, Windows path samples and gateway are test fixtures.
func TestPathRelayRecovery(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	server, ca, _ := testutil.Identity(t, "gateway.test")
	_, peer, key := testutil.Identity(t, "client.test")
	cfg, err := core.ClientTLS("gateway.test", ca, peer, key)
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(peer)
	var sessions atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.URL.Path != "/packets" {
			t.Error("unexpected relay request")
			return
		}
		n := sessions.Add(1)
		w.Header().Set(journal.SessionHeader, fmt.Sprintf("%032x", n))
		io.WriteString(w, "ROGUE-FLOWS-1\n")
		w.(http.Flusher).Flush()
		// Echo a fixed-size test frame marked with the serving session.
		var frame [22]byte
		for {
			if _, err := io.ReadFull(r.Body, frame[:]); err != nil {
				return
			}
			copy(frame[18:22], frame[14:18])
			frame[6] = byte(n)
			w.Write(frame[:])
			w.(http.Flusher).Flush()
		}
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	diag := startClientLog(dir, "full")
	parent, stop := context.WithTimeout(t.Context(), 12*time.Second)
	ctx, recovery := startBettyRecovery(parent)
	defer recovery.stop()
	dev := bridgeDevice{make(chan []byte, 1), make(chan []byte, 1)}
	events := make(chan string, 1)
	checked := make(chan struct{}, 1)
	admitted := make(chan struct{}, 2)
	var switched atomic.Bool
	read := func() (networkPath, error) {
		p := ethernetPath()
		if switched.Load() {
			p.gateway.LUID = 7
			p.gateway.Index = 7
			p.direct = p.gateway
		}
		return p, nil
	}
	run := func(pathCtx context.Context, cancel context.CancelCauseFunc, ready func()) error {
		base, _ := read()
		go monitorPath(pathCtx, cancel, base, events, func() (networkPath, error) {
			p, err := read()
			select {
			case checked <- struct{}{}:
			default:
			}
			return p, err
		}, false)
		return core.RelayWithObserver(pathCtx, dev, srv.Listener.Addr().String(), cfg, func() error {
			ready()
			select {
			case admitted <- struct{}{}:
			case <-pathCtx.Done():
				return pathCtx.Err()
			}
			return nil
		}, diag.observer())
	}
	var service installation
	done := make(chan struct{})
	go func() {
		defer close(done)
		stage, failure := service.maintainTunnel(ctx, recovery, diag, nil, run)
		diag.finish(ctx, stage, failure)
		if failure != nil {
			t.Error(failure)
		}
	}()
	defer func() { stop(); <-done }()
	ping := func(want byte) {
		t.Helper()
		p := make([]byte, 20)
		p[0], p[3], p[9] = 0x45, 20, 1
		copy(p[12:], core.Device.Addr().AsSlice())
		dev.in <- p
		select {
		case reply := <-dev.out:
			if reply[4] != want {
				t.Fatalf("traffic on session %d, want %d", reply[4], want)
			}
		case <-ctx.Done():
			t.Fatal("no reply", context.Cause(ctx))
		}
	}
	waitReady := func() {
		t.Helper()
		select {
		case <-admitted:
		case <-ctx.Done():
			t.Fatal("no admission", context.Cause(ctx))
		}
	}
	waitReady()
	ping(1)
	events <- "interface_changed"
	select {
	case <-checked:
	case <-ctx.Done():
		t.Fatal("missing path check")
	}
	ping(1)
	switched.Store(true)
	events <- "interface_changed"
	waitReady()
	ping(2)
	stop()
	<-done
	var lost, restored int
	for _, row := range clientRows(t, dir) {
		switch row.Event {
		case "connection_lost":
			lost++
			if row.Reason != "interface_changed" {
				t.Fatal(row.Reason)
			}
		case "reconnected":
			restored++
			if row.PreviousID != fmt.Sprintf("%032x", 1) || row.SessionID != fmt.Sprintf("%032x", 2) {
				t.Fatal("wrong session chain")
			}
		}
	}
	if sessions.Load() != 2 || lost != 1 || restored != 1 {
		t.Fatal("wrong session counts", sessions.Load(), lost, restored)
	}
}
