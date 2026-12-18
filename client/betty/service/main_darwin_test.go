package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
	"rogue.local/core"
	"rogue.local/core/testutil"
	"rogue.local/journal"
)

// Use the Mac connect worker and real HTTP/2 framing without a privileged
// interface, saved credentials, DNS changes or an external gateway.
func TestMacTunnelDiagnostics(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	t.Setenv("ROGUE_DIAGNOSTICS", "1")
	const session = "0123456789abcdef0123456789abcdef"
	const gatewayBuild = session + session
	server, ca, _ := testutil.Identity(t, "gateway.test")
	_, cert, key := testutil.Identity(t, "client.test")
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(cert)
	dev, peer := testMacDevice(t)

	frame := make([]byte, 4+20)
	binary.BigEndian.PutUint32(frame, unix.AF_INET)
	ip := frame[4:]
	ip[0], ip[3], ip[9] = 0x45, byte(len(ip)), 1
	copy(ip[12:], dev.addr[:])
	copy(ip[16:], []byte{192, 0, 2, 4})
	received := bytes.Clone(frame)
	copy(received[16:], ip[16:])
	copy(received[20:], dev.addr[:])

	gateway := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.URL.Path != "/packets" || r.Header.Get(journal.BuildHeader) != executableHash() {
			t.Error("missing primary build metadata")
		}
		w.Header().Set(journal.SessionHeader, session)
		w.Header().Set(journal.BuildHeader, gatewayBuild)
		io.WriteString(w, "ROGUE-FLOWS-1\n")
		w.(http.Flusher).Flush()
		var batch [22]byte
		if _, err := io.ReadFull(r.Body, batch[:]); err != nil || binary.BigEndian.Uint16(batch[:]) != 20 || !bytes.Equal(batch[2:], ip) {
			t.Error("incorrect outbound batch", err)
			return
		}
		copy(batch[2:], received[4:])
		w.Write(batch[:])
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	gateway.EnableHTTP2 = true
	gateway.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted}
	gateway.StartTLS()
	defer gateway.Close()
	addr := netip.MustParseAddrPort(gateway.Listener.Addr().String())
	cfg, err := core.ClientTLS("gateway.test", ca, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	relay := core.Gateway{Address: addr.String(), TLS: cfg}
	ctx, cancel := context.WithCancelCause(t.Context())
	h := macHost{logs: t.TempDir(), cancel: cancel, done: make(chan error, 1), dials: new(dialHistory)}
	go func() {
		diag := startClientLog(h.logs, "full")
		err := h.runSession(ctx, func(context.Context) (*macDevice, error) { return dev, nil }, addr.Addr(), relay.Relay, diag)
		diag.finish(ctx, "connect", err)
		h.done <- err
	}()
	defer h.stop()
	if _, err := unix.Write(peer, frame); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(peer, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		t.Fatal(err)
	}
	var reply [64]byte
	n, err := unix.Read(peer, reply[:])
	if err != nil || !bytes.Equal(reply[:n], received) || !h.online.Load() {
		t.Fatal("no round trip through Mac worker", err)
	}
	if reply := h.handle("status", ""); reply.Dials != nil || reply.State != "on" {
		t.Fatal("ordinary Mac status included diagnostics or lost the session")
	}
	dials := h.handle("status", "observer-v1").Dials
	if dials == nil || len(dials.Events) != 1 || dials.Events[0].Role != "main" || dials.Events[0].Port == 0 {
		t.Fatal("missing diagnostic for the outer TCP connection", dials)
	}
	h.stop()
	if h.handle("status", "observer-v1").Dials != nil {
		t.Fatal("dial history survived disconnect")
	}
	if h.online.Load() {
		t.Fatal("worker still online")
	}

	var connected, stopped bool
	var minuteBytes uint64
	for _, r := range clientRows(t, h.logs) {
		switch r.Event {
		case "connected":
			connected = r.SessionID == session && r.PeerBuild == gatewayBuild && len(r.Hash) == 64
		case "client_minute":
			if r.SessionID != session || r.Minute == nil {
				t.Fatal("minute without session")
			}
			minuteBytes += r.Minute.SentBytes
		case "disconnected":
			window, total := r.ClientData.Stats, r.ClientData.Totals
			stopped = r.SessionID == session && r.Reason == "user_stop" &&
				total.SentBytes == 20 && total.ReceivedBytes == 20 && window.RSSKiB > 0 &&
				window.Channels.Main.BatchWrite.Count == 1 && window.Channels.Main.QueueWait.Count == 1
		}
	}
	if !connected || !stopped || minuteBytes != 20 {
		t.Fatalf("connected=%v stopped=%v minute bytes=%d", connected, stopped, minuteBytes)
	}
}
