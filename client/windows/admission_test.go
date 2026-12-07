package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"rogue.local/journal"
)

// Each side has its own disposable, explicitly trusted certificate. The fixture
// exercises the client up to admission without a tunnel adapter or a live profile.
func testIdentity(t *testing.T, name string) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	priv := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec})
	pair, err := tls.X509KeyPair(crt, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pair, crt, priv
}

func testWebGateway(t *testing.T, handler http.Handler, h2 bool) (string, *tls.Config) {
	t.Helper()
	server, ca, _ := testIdentity(t, "gateway.test")
	_, peer, key := testIdentity(t, "peer.test")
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
	cfg, err := clientTLS("gateway.test", ca, peer, key)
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
			observer := relayObserver{metrics: new(clientMetrics), buildSHA256: client, admitted: func(sid, build string) {
				calls++
				if sid != test.wantID || build != test.wantBuild {
					t.Error("incorrect peer metadata")
				}
			}}
			err := observedRelay(ctx, nil, addr, cfg, func() error {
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
				_, foreign, _ := testIdentity(t, "foreign.test")
				cfg.RootCAs = x509.NewCertPool()
				cfg.RootCAs.AppendCertsFromPEM(foreign)
			}
			activateErr := errors.New("activation stopped by test")
			calls := 0
			err := webRelay(ctx, nil, addr, cfg, func() error {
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
				if !errors.Is(err, errNotAdmitted) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, errIncompatibleGateway) {
					t.Fatal(err)
				}
			}
		})
	}
}
