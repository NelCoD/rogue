package sshtransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"rogue.local/core"
	"rogue.local/core/testutil"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// All three addresses are distinct ephemeral loopback ports. A dial to the
// logical Rogue address is a test failure even when admission also fails.
type lab struct {
	cfg                                       Config
	accepted, authenticated, channels, closed atomic.Int32
	denyKey, denyChannel, stallChannel        atomic.Bool
	drop                                      context.CancelFunc
}

func newLab(t *testing.T, handler http.HandlerFunc) *lab {
	t.Helper()
	return newLabWithLink(t, handler, nil)
}

func newLabWithLink(t *testing.T, handler http.HandlerFunc, wrap func(net.Conn) net.Conn) *lab {
	t.Helper()
	trap := loopback(t)
	logical := trap.Addr().String()
	trapDone := make(chan struct{})
	go func() {
		defer close(trapDone)
		if c, err := trap.Accept(); err == nil {
			c.Close()
			t.Error("direct Rogue connection bypassed SSH")
		}
	}()
	t.Cleanup(func() { trap.Close(); <-trapDone })

	cert, ca, _ := testutil.Identity(t, "gateway.test")
	_, peer, key := testutil.Identity(t, "device.test")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(peer)
	gateway := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS.Version != tls.VersionTLS13 || r.TLS.NegotiatedProtocol != "h2" ||
			r.TLS.ServerName != "gateway.test" || len(r.TLS.VerifiedChains) == 0 || r.Host != logical {
			t.Error("lost original authority, mTLS or HTTP/2")
			w.WriteHeader(400)
			return
		}
		handler(w, r)
	}))
	gateway.EnableHTTP2 = true
	gateway.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	gateway.StartTLS()
	t.Cleanup(gateway.Close)
	cfg, err := core.ClientTLS("gateway.test", ca, peer, key)
	if err != nil {
		t.Fatal(err)
	}

	ln := loopback(t)
	host, device := signer(t), signer(t)
	l := &lab{cfg: Config{
		Server: netip.MustParseAddrPort(ln.Addr().String()), Gateway: netip.MustParseAddrPort(logical),
		Target: netip.MustParseAddrPort(gateway.Listener.Addr().String()), TLS: cfg,
		User: "betty", DeviceKey: device, HostKey: host.PublicKey(),
	}}
	auth := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if l.denyKey.Load() || m.User() != "betty" || !bytes.Equal(k.Marshal(), device.PublicKey().Marshal()) {
			return nil, errors.New("key denied")
		}
		return nil, nil
	}}
	auth.AddHostKey(host)
	// Model an OpenSSH server offering an additional, unpinned ECDSA key.
	alternate, _, _ := testutil.Identity(t, "alternate.test")
	other, err := ssh.NewSignerFromKey(alternate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	auth.AddHostKey(other)
	ctx, drop := context.WithCancel(t.Context())
	l.drop = drop
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			if wrap != nil {
				raw = wrap(raw)
			}
			l.accepted.Add(1)
			workers.Go(func() {
				defer l.closed.Add(1)
				defer raw.Close()
				stop := context.AfterFunc(ctx, func() { raw.Close() })
				defer stop()
				conn, channels, reqs, err := ssh.NewServerConn(raw, auth)
				if err != nil {
					return
				}
				defer conn.Close()
				l.authenticated.Add(1)
				workers.Go(func() { ssh.DiscardRequests(reqs) })
				for ch := range channels {
					workers.Go(func() { l.forward(t, ch) })
				}
			})
		}
	})
	t.Cleanup(func() { ln.Close(); drop(); workers.Wait() })
	return l
}

// A fixed allowlist, including destination port. No command, shell,
// arbitrary forwarding or DNS resolution is available to the client.
func (l *lab) forward(t *testing.T, ch ssh.NewChannel) {
	var req struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	target := l.cfg.Target
	if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &req) != nil ||
		req.Host != target.Addr().String() || req.Port != uint32(target.Port()) || !target.Addr().IsLoopback() {
		t.Error("unexpected SSH request")
		ch.Reject(ssh.Prohibited, "denied")
		return
	}
	l.channels.Add(1)
	if l.stallChannel.Load() {
		return
	}
	if l.denyChannel.Load() {
		ch.Reject(ssh.ConnectionFailed, "gateway unavailable")
		return
	}
	dst, err := net.DialTimeout("tcp4", target.String(), 2*time.Second)
	if err != nil {
		ch.Reject(ssh.ConnectionFailed, "unavailable")
		return
	}
	defer dst.Close()
	stream, in, err := ch.Accept()
	if err != nil {
		return
	}
	defer stream.Close()
	go ssh.DiscardRequests(in)
	done := make(chan struct{})
	go func() {
		io.Copy(stream, dst)
		stream.Close()
		close(done)
	}()
	io.Copy(dst, stream)
	dst.Close()
	<-done
}

func await(t *testing.T, cond func() bool) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for !cond() {
		if time.Now().After(until) {
			t.Fatal("timed out waiting for fixture")
		}
		time.Sleep(time.Millisecond)
	}
}

func (l *lab) check(t *testing.T, sockets, authenticated, channels int32) {
	t.Helper()
	await(t, func() bool { return l.closed.Load() >= sockets })
	if l.accepted.Load() != sockets || l.closed.Load() != sockets || l.authenticated.Load() != authenticated || l.channels.Load() != channels {
		t.Fatalf("SSH accepted=%d closed=%d authenticated=%d channels=%d", l.accepted.Load(), l.closed.Load(), l.authenticated.Load(), l.channels.Load())
	}
}
