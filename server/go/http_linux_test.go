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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFixtureAllowed(t *testing.T) {
	const allowed = "10.246.3.3/32"
	if !fixtureAllowed(allowed, "93.184.216.203/32") {
		t.Fatal("valid capability")
	}
	for _, bad := range []string{"", "10.246.3.4/32", "10.246.3.0/24", "0.0.0.0/0"} {
		if fixtureAllowed(bad, "") {
			t.Fatalf("bad allow %s", bad)
		}
	}
	for _, deny := range []string{"10.246.3.3/32", "10.0.0.0/8", "invalid"} {
		if fixtureAllowed(allowed, deny) {
			t.Fatalf("bad deny %s", deny)
		}
	}
}

func TestStreamRequiresCurrentPrimary(t *testing.T) {
	g := new(gateway)
	main := new(tls.Conn)
	g.active = newSession(-1, main, true, "adaptive")
	defer g.active.cancel()
	for _, conn := range []*tls.Conn{new(tls.Conn), main} {
		if conn == main {
			g.active.cancel()
		}
		w := httptest.NewRecorder()
		g.streamRequest(w, httptest.NewRequest("POST", "/streams", nil), conn, false)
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
	s := newSession(-1, a, true, "adaptive")
	defer s.cancel()
	if !boundStream(s, a, "", true) || !boundStream(s, b, ka, true) ||
		boundStream(s, b, ka, false) || boundStream(s, b, kb, true) || boundStream(s, b, "", true) ||
		boundStream(s, b, ka[:49]+"!", true) || boundStream(s, a, ka, true) {
		t.Fatal("incorrect admission")
	}
	s.cancel()
	if boundStream(s, b, ka, true) {
		t.Fatal("cancelled session admitted")
	}
}

func TestHTTP2AuthAndScope(t *testing.T) {
	t.Setenv("ROGUE_BENCH", "1")
	t.Setenv("ROGUE_ALLOWED_NETWORK", "10.246.3.3/32")
	t.Setenv("ROGUE_BLOCKED_NETWORKS", "93.184.216.203/32")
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
			g := &gateway{config: &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: roots,
				ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}}
			if authorized {
				g.pin = pin[:]
			}
			// A sentinel session prevents opening a TUN even with a valid pin.
			g.active = newSession(-1, nil, true, "adaptive")
			defer g.active.cancel()
			done := make(chan error, 1)
			go func() { done <- g.serveHTTP(l, "streams") }()
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}}, ForceAttemptHTTP2: true}
			defer tr.CloseIdleConnections()
			for path, want := range map[string]int{"/packets": 503, "/streams": 404, "/unknown": 404} {
				if !authorized {
					want = 404
				}
				req, _ := http.NewRequest("POST", "https://"+l.Addr().String()+path, nil)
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
			l.Close()
			<-done
		}()
	}
}

func TestBridgeBidirectional(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, b := net.Pipe()
		go func() { defer a.Close(); io.Copy(a, a) }()
		bridge(w, r, b)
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
