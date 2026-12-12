package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"rogue.local/journal"

	"rogue.local/core/testutil"
)

func testWebGateway(t *testing.T, handler http.Handler, h2 bool) (string, *tls.Config) {
	t.Helper()
	server, ca, _ := testutil.Identity(t, "gateway.test")
	_, peer, key := testutil.Identity(t, "peer.test")
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(peer)
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cfg, err := ClientTLS("gateway.test", ca, peer, key)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Listener.Addr().String(), cfg
}

func TestOptionalSessionMetadata(t *testing.T) {
	const id = "00112233445566778899aabbccddeeff"
	const client = id + id
	const gateway = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, test := range []struct {
		name              string
		ids, builds       []string
		wantID, wantBuild string
	}{
		{"legacy", nil, nil, "", ""},
		{"valid", []string{id}, []string{gateway}, id, gateway},
		{"duplicate", []string{id, id}, []string{gateway}, "", gateway},
		{"private", []string{"private.example"}, []string{"Bearer secret"}, "", ""},
		{"invalid-build", []string{id}, []string{gateway, gateway}, id, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			addr, cfg := testWebGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(journal.BuildHeader) != client || len(r.Header.Values(journal.SessionHeader)) != 0 {
					t.Error("primary request must contain only the local build metadata")
				}
				for _, v := range test.ids {
					w.Header().Add(journal.SessionHeader, v)
				}
				for _, v := range test.builds {
					w.Header().Add(journal.BuildHeader, v)
				}
				w.Write([]byte(flowGreeting))
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}), true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			activated := errors.New("stop after admission")
			calls := 0
			observer := Observer{Metrics: new(Metrics), BuildSHA256: client, Admitted: func(sid, build string) {
				calls++
				if sid != test.wantID || build != test.wantBuild {
					t.Error("incorrect peer metadata")
				}
			}}
			err := RelayWithObserver(ctx, nil, addr, cfg, func() error {
				if calls != 1 {
					t.Error("metadata unavailable during activation")
				}
				return activated
			}, observer)
			if !errors.Is(err, activated) || calls != 1 {
				t.Fatal(err, calls)
			}
		})
	}
}

func TestLoopbackAdmission(t *testing.T) {
	for _, name := range []string{"wrong-name", "foreign-ca", "cancel-before-greeting", "denied", "old-greeting", "no-h2", "good"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 || r.Method != "POST" || r.URL.Path != "/packets" || len(r.TLS.VerifiedChains) == 0 {
					t.Error("unexpected request")
					return
				}
				switch name {
				case "cancel-before-greeting":
					w.(http.Flusher).Flush()
					cancel()
				case "denied":
					http.NotFound(w, r)
					return
				case "old-greeting":
					w.Write([]byte("ROGUE-TUN-1\n"))
				case "good":
					w.Write([]byte(flowGreeting))
				default:
					t.Error("untrusted connection reached handler")
					return
				}
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			})
			addr, cfg := testWebGateway(t, handler, name != "no-h2")
			if name == "wrong-name" {
				cfg.ServerName = "wrong.test"
			}
			if name == "foreign-ca" {
				_, foreign, _ := testutil.Identity(t, "foreign.test")
				cfg.RootCAs = x509.NewCertPool()
				cfg.RootCAs.AppendCertsFromPEM(foreign)
			}
			activateErr := errors.New("activation stopped by test")
			calls := 0
			err := Relay(ctx, nil, addr, cfg, func() error {
				calls++
				return activateErr
			})
			if name == "good" {
				if !errors.Is(err, activateErr) || calls != 1 {
					t.Fatal("activation failure not propagated", err, calls)
				}
				return
			}
			if calls != 0 {
				t.Fatal("premature connected status")
			}
			var hostErr x509.HostnameError
			var caErr x509.UnknownAuthorityError
			switch name {
			case "wrong-name":
				if !errors.As(err, &hostErr) {
					t.Fatal(err)
				}
			case "foreign-ca":
				if !errors.As(err, &caErr) {
					t.Fatal(err)
				}
			case "cancel-before-greeting":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "denied":
				if !errors.Is(err, ErrNotAdmitted) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, ErrIncompatibleGateway) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestUDPFailureOwnsRelayShutdown(t *testing.T) {
	addr, config := testWebGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/packets":
			w.Write([]byte(flowGreeting))
			w.(http.Flusher).Flush()
			var invitation [34]byte
			if _, err := io.ReadFull(r.Body, invitation[:]); err != nil {
				t.Error(err)
			}
			<-r.Context().Done()
		case "/datagrams":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Error("unexpected channel")
		}
	}), true)
	dev := &udpDevice{queued{packets: [][]byte{packet(40, true)}}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	metrics := new(Metrics)
	err := RelayWithObserver(ctx, dev, addr, config, nil, Observer{Metrics: metrics, UDPReady: func(time.Duration) { t.Error("rejected UDP channel marked ready") }})
	var e *RelayError
	if !errors.As(err, &e) || e.Channel != "udp" || e.Stage != "connect" || !errors.Is(err, ErrGatewayUnavailable) || metrics.Sent.Load() != 40 {
		t.Fatal(e, metrics.Sent.Load())
	}
}

type udpDevice struct{ queued }

func (d *udpDevice) ReadPacket(ctx context.Context, b []byte, wait bool) (int, error) {
	if len(d.packets) == 0 && wait {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return d.queued.ReadPacket(ctx, b, wait)
}
