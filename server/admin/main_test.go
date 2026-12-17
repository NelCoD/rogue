package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sign(t *testing.T, key crypto.Signer, nonce string, flags byte) proof {
	t.Helper()
	rp := sha256.Sum256([]byte("betty-admin.invalid"))
	auth := append(rp[:], flags, 0, 0, 0, 1)
	data := sha256.Sum256([]byte(fmt.Sprintf("{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"https://betty-admin.invalid\",\"crossOrigin\":false}", nonce)))
	h := sha256.Sum256(append(auth, data[:]...))
	sig, err := key.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return proof{auth, sig}
}

func TestProof(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, key := range []crypto.Signer{ec, r} {
		p := sign(t, key, "challenge", 5)
		if !verify(key.Public(), "challenge", p) || verify(other.Public(), "challenge", p) || verify(key.Public(), "other", p) {
			t.Fatal("identity or challenge")
		}
		for _, flags := range []byte{0, 1, 4, 0x0d, 0x45, 0x85} {
			if verify(key.Public(), "challenge", sign(t, key, "challenge", flags)) {
				t.Fatal("unverified flags", flags)
			}
		}
		p.Auth[0] ^= 1
		if verify(key.Public(), "challenge", p) {
			t.Fatal("different relying party")
		}
	}
}

func memoryPanel(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	return panelClient(func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		server.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			defer server.Close()
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				t.Error(err)
				return
			}
			defer req.Body.Close()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			io.Copy(io.Discard, req.Body)
			w.Result().Write(server)
		}()
		return client, nil
	}, func(net.Conn) bool { return true })
}

func TestPanelIdentityCheckedBeforeSendingToken(t *testing.T) {
	client, other := net.Pipe()
	defer other.Close()
	other.SetDeadline(time.Now().Add(time.Second))
	dial := func(context.Context) (net.Conn, error) { return client, nil }
	p := panel{panelClient(dial, func(net.Conn) bool { return false }), "synthetic-token"}
	if code, _ := p.call([]byte("{}")); code != 0 {
		t.Fatal("untrusted panel returned a status")
	}
	if n, err := other.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("untrusted peer received data or stayed open: %d bytes, %v", n, err)
	}
	offline := func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
	p.client = panelClient(offline, func(net.Conn) bool { t.Error("unexpected fallback"); return false })
	if code, _ := p.call([]byte("{}")); code != 0 {
		t.Fatal("unavailable panel returned a status")
	}
}

func TestRestrictedChannel(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var hits atomic.Int32
	web := memoryPanel(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/manage" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer sample" || string(body) != "{\"Op\":\"list\"}" {
			t.Error("bad request")
		}
		fmt.Fprint(w, "{\"users\":{}}")
	})
	start := func() (net.Conn, *bufio.Reader, string) {
		a, b := net.Pipe()
		go session(a, key.Public(), panel{web, "sample"})
		t.Cleanup(func() { b.Close() })
		b.SetDeadline(time.Now().Add(2 * time.Second))
		r := bufio.NewReader(b)
		c, _ := r.ReadString('\n')
		if len(c) != 44 {
			t.Fatal("bad challenge")
		}
		return b, r, strings.TrimSpace(c)
	}
	conn, r, nonce := start()
	p := sign(t, key, nonce, 5)
	json.NewEncoder(conn).Encode(p)
	if line, _ := r.ReadString('\n'); line != "OK\n" {
		t.Fatal("no login")
	}
	fmt.Fprintln(conn, "{\"Op\":\"list\"}")
	if line, _ := r.ReadString('\n'); line != "{\"Status\":200,\"Data\":{\"users\":{}}}\n" {
		t.Fatal(line)
	}
	fmt.Fprintln(conn, "{\"Op\":\"shell\"}")
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatal("unknown operation accepted")
	}
	for _, attempt := range []any{p, map[string]string{"Op": "list"}, sign(t, key, nonce, 1)} {
		conn, r, _ = start()
		json.NewEncoder(conn).Encode(attempt)
		if line, _ := r.ReadString('\n'); line != "DENIED\n" {
			t.Fatal("replay or bypass")
		}
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected access")
	}
}
func TestNoRedirect(t *testing.T) {
	server := memoryPanel(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/manage" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/other", 307)
	})
	if code, _ := (panel{server, "sample"}).call([]byte("{}")); code != 307 {
		t.Fatal(code)
	}
}
