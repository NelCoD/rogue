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
	"testing"
	"time"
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

func TestLoopbackAdmission(t *testing.T) {
	server, ca, _ := testIdentity(t, "gateway.test")
	_, peer, key := testIdentity(t, "peer.test")
	_, foreign, _ := testIdentity(t, "foreign.test")
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(peer)
	for _, name := range []string{"wrong-name", "foreign-ca", "cancel-before-greeting", "good"} {
		t.Run(name, func(t *testing.T) {
			ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13,
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			handshake := make(chan error, 1)
			release := make(chan struct{})
			defer close(release)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					handshake <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				err = conn.(*tls.Conn).Handshake()
				handshake <- err
				if err == nil && name == "good" {
					conn.Write([]byte(greeting))
				}
				<-release
			}()
			hostname, roots := "gateway.test", ca
			if name == "wrong-name" {
				hostname = "wrong.test"
			}
			if name == "foreign-ca" {
				roots = foreign
			}
			cfg, err := clientTLS(hostname, roots, peer, key)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				conn, err := dialGateway(ctx, ln.Addr().String(), cfg)
				if conn != nil {
					conn.NetConn().Close()
				}
				done <- err
			}()
			if name == "cancel-before-greeting" {
				select {
				case err := <-handshake:
					if err != nil {
						t.Fatal(err)
					}
				case err := <-done:
					t.Fatalf("client ended before handshake: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				cancel()
			}
			select {
			case err = <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("client still waiting for admission")
			}
			var hostErr x509.HostnameError
			var caErr x509.UnknownAuthorityError
			switch name {
			case "wrong-name":
				if !errors.As(err, &hostErr) {
					t.Fatalf("want hostname error, got %v", err)
				}
			case "foreign-ca":
				if !errors.As(err, &caErr) {
					t.Fatalf("want unknown authority, got %v", err)
				}
			case "cancel-before-greeting":
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("want cancellation, got %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
