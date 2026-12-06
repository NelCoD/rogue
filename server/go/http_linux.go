package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Isolated experiment. The TCP destination is a server-side capability,
// never an arbitrary host, name or port supplied in a request.
const fixtureTCP = "10.246.3.3:11000"

type peerConnKey struct{}

func fixtureAllowed(allowed, blocked string) bool {
	addr := netip.MustParseAddrPort(fixtureTCP).Addr()
	if allowed != addr.String()+"/32" {
		return false
	}
	for _, v := range strings.Split(blocked, ",") {
		if v == "" {
			continue
		}
		p, e := netip.ParsePrefix(strings.TrimSpace(v))
		if e != nil || p.Contains(addr) {
			return false
		}
	}
	return true
}

func (g *gateway) serveHTTP(listener net.Listener, mode string) error {
	if os.Getenv("ROGUE_BENCH") != "1" || (mode != "ip" && mode != "streams" && mode != "flows") ||
		!fixtureAllowed(os.Getenv("ROGUE_ALLOWED_NETWORK"), os.Getenv("ROGUE_BLOCKED_NETWORKS")) {
		return errors.New("HTTP experiment requires the private fixture")
	}
	limits := make(chan struct{}, 16)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := r.Context().Value(peerConnKey{}).(*tls.Conn)
		if !ok || r.ProtoMajor != 2 || r.Method != "POST" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.NotFound(w, r)
			return
		}
		hash := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(g.pin, hash[:]) != 1 {
			http.NotFound(w, r)
			return
		}
		select {
		case limits <- struct{}{}:
			defer func() { <-limits }()
		default:
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/packets":
			g.packetRequest(w, r, c, false)
		case "/datagrams":
			g.packetRequest(w, r, c, true)
		case "/streams":
			if mode == "ip" || r.Header.Get("X-Destination") != fixtureTCP {
				http.NotFound(w, r)
				return
			}
			g.streamRequest(w, r, c, mode == "flows")
		default:
			http.NotFound(w, r)
		}
	})
	srv := http.Server{Handler: handler, TLSConfig: g.config.Clone(), ReadHeaderTimeout: 8 * time.Second,
		IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0),
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 16, MaxReceiveBufferPerConnection: 4<<20 - 1,
			MaxReceiveBufferPerStream: 4<<20 - 1},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, peerConnKey{}, c) }}
	fmt.Println("listening", "http2", mode)
	return srv.ServeTLS(listener, "", "")
}

type flushed struct{ http.ResponseWriter }

func (f flushed) Write(b []byte) (int, error) {
	c := http.NewResponseController(f.ResponseWriter)
	c.SetWriteDeadline(time.Now().Add(stall))
	n, err := f.ResponseWriter.Write(b)
	if err == nil {
		err = c.Flush()
	}
	c.SetWriteDeadline(time.Time{})
	return n, err
}

// Keep all ResponseWriter operations on the handler goroutine. Cancellation
// of either half interrupts the other half and joins its worker before return.
func bridge(w http.ResponseWriter, r *http.Request, c net.Conn) {
	defer c.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		return
	}
	stop := context.AfterFunc(r.Context(), func() { c.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(c, r.Body)
		if tcp, ok := c.(*net.TCPConn); ok && err == nil {
			tcp.CloseWrite()
		} else {
			c.Close()
		}
	}()
	io.Copy(flushed{w}, c)
	c.Close()
	r.Body.Close()
	<-done
}

func (g *gateway) packetRequest(w http.ResponseWriter, r *http.Request, c *tls.Conn, secondary bool) {
	g.mu.Lock()
	s := g.active
	if secondary {
		g.mu.Unlock()
		if s == nil || s.main == c || !s.allow || s.ctx.Err() != nil {
			http.NotFound(w, r)
			return
		}
		a, b := net.Pipe()
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			if !s.join(a) {
				a.Close()
			}
		}()
		bridge(w, r, b)
		<-joined
		return
	}
	if s != nil || clearFlows() != nil {
		g.mu.Unlock()
		w.WriteHeader(503)
		return
	}
	fd, err := openTun(g.mode == "bounded")
	if err != nil {
		g.mu.Unlock()
		w.WriteHeader(503)
		return
	}
	s = newSession(fd, c, g.allow, g.mode)
	g.active = s
	g.mu.Unlock()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer a.Close()
		a.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if _, err := io.WriteString(a, "ROGUE-TUN-1\n"); err == nil {
			fmt.Println("authenticated")
			s.run(a)
		}
		s.cancel()
	}()
	bridge(w, r, b)
	s.cancel()
	<-done
	// Block new flow admissions before waiting for the last dial or copy.
	g.mu.Lock()
	s.activeStreams.Wait()
	unix.Close(fd)
	if clearFlows() != nil {
		fmt.Println("gateway_cleanup_failed")
	}
	g.active = nil
	g.mu.Unlock()
	fmt.Println("disconnected")
}

// A second, independently authenticated HTTP/2 connection may join the
// live session only with a proof derived from its primary TLS handshake.
func boundStream(s *session, c *tls.Conn, auth string, parallel bool) bool {
	if s == nil || s.main == nil || c == nil || s.ctx.Err() != nil {
		return false
	}
	if c == s.main {
		return auth == ""
	}
	if !parallel || len(auth) != 50 || !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	state := s.main.ConnectionState()
	if !state.HandshakeComplete {
		return false
	}
	want, err := state.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
	if err != nil {
		return false
	}
	defer clear(want)
	got, err := base64.RawURLEncoding.Strict().DecodeString(auth[7:])
	defer clear(got)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func (g *gateway) streamRequest(w http.ResponseWriter, r *http.Request, tlsConn *tls.Conn, parallel bool) {
	g.mu.Lock()
	s := g.active
	if !boundStream(s, tlsConn, r.Header.Get("Authorization"), parallel) {
		g.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	s.activeStreams.Add(1)
	g.mu.Unlock()
	defer s.activeStreams.Done()
	d := net.Dialer{Timeout: 8 * time.Second}
	target, err := d.DialContext(s.ctx, "tcp4", fixtureTCP)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	stop := context.AfterFunc(s.ctx, func() { target.Close() })
	defer stop()
	s.streams.Add(1)
	if s.main != tlsConn {
		s.parallelStreams.Add(1)
	}
	bridge(w, r, target)
}
