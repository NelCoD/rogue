package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
	"rogue.local/gateway/access"
	"rogue.local/journal"
)

const (
	maxFlows    = 256
	maxRequests = maxFlows + 2 // Reserve /packets and /datagrams under load.
	flowVersion = "tcp-fin-v1"
)

type peerConnKey struct{}

// net/http reports failures before a handler exists through ErrorLog. Inspect
// only fixed markers. The text contains peer addresses and certificate data.
type handshakeLog struct{ diag *journal.Logger }

func (l handshakeLog) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("http: TLS handshake error from ")) {
		e := journal.Event{Name: "tls_failed", Stage: "tls", Reason: "handshake_failed"}
		if bytes.Contains(p, []byte("client didn't provide a certificate")) ||
			bytes.Contains(p, []byte("failed to verify certificate")) || bytes.Contains(p, []byte("client certificate")) {
			e.Name, e.Reason = "auth_rejected", "certificate_invalid"
		}
		l.diag.Log(e)
	}
	return len(p), nil
}

func (g *gateway) Retire() {
	g.mu.Lock()
	g.stopping = true
	s := g.active
	g.mu.Unlock()
	if s != nil {
		s.stop("", "shutdown", errServerStop)
		<-s.done
	}
}

func (g *gateway) serveHTTP(listener net.Listener) error {
	g.limits = make(chan struct{}, maxRequests)
	g.streams = make(chan struct{}, maxFlows)
	var registry access.Registry[*gateway]
	if g.feed != nil {
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			registry.Run(ctx, g.feed, func(slot uint8, lim *rate.Limiter) *gateway {
				var down *rate.Limiter
				if g.sshGateway {
					down = rate.NewLimiter(50*125000, 64<<10)
				}
				return &gateway{slot: slot, limiter: lim, download: down, policy: g.policy, mode: g.mode, dial: g.dial, diag: g.diag,
					buildSHA256: g.buildSHA256, limits: make(chan struct{}, maxRequests), streams: make(chan struct{}, maxFlows)}
			})
		}()
		defer func() { cancel(); <-stopped }()
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := r.Context().Value(peerConnKey{}).(*tls.Conn)
		if !ok || r.ProtoMajor != 2 || r.Method != "POST" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.NotFound(w, r)
			return
		}
		hash := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		peer := g
		if subtle.ConstantTimeCompare(g.pin, hash[:]) != 1 {
			peer, ok = registry.Lookup(hash, time.Now())
			if !ok {
				g.diag.Log(journal.Event{Name: "auth_rejected", Stage: "pin", Reason: "pin_mismatch"})
				http.NotFound(w, r)
				return
			}
		}
		limits, streams := peer.limits, peer.streams
		select {
		case limits <- struct{}{}:
			defer func() { <-limits }()
		default:
			g.diag.Log(journal.Event{Name: "capacity_reached", Stage: "requests"})
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/packets", "/datagrams":
			w = access.Pace(w, r, peer.limiter)
			peer.packetRequest(w, r, c, r.URL.Path == "/datagrams")
		case "/streams":
			select {
			case streams <- struct{}{}:
				defer func() { <-streams }()
			default:
				g.diag.Log(journal.Event{Name: "capacity_reached", Stage: "streams"})
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			peer.streamRequest(w, r, c)
		default:
			http.NotFound(w, r)
		}
	})
	srv := http.Server{Handler: handler, TLSConfig: g.config.Clone(), ReadHeaderTimeout: 8 * time.Second,
		IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(handshakeLog{g.diag}, "", 0),
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: maxRequests, MaxReceiveBufferPerConnection: 4<<20 - 1,
			MaxReceiveBufferPerStream: 4<<20 - 1},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, peerConnKey{}, c) }}
	fmt.Println("listening http2 flows")
	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(listener, "", "") }()
	select {
	case err := <-served:
		return err
	case <-g.shutdown:
		// Record the administrative stop before closing HTTP/2 wakes every
		// stream. Wait for the final counters and conntrack cleanup.
		g.mu.Lock()
		g.stopping = true
		s := g.active
		g.mu.Unlock()
		if s != nil {
			s.stop("", "shutdown", errServerStop)
		}
		err := srv.Close()
		<-served
		if s != nil {
			<-s.done
		}
		return err
	}
}

type flushed struct{ http.ResponseWriter }

func (f flushed) Write(b []byte) (int, error) {
	n, _, err := access.WritePaced(f.ResponseWriter, b, writeFlushed)
	return n, err
}

func writeFlushed(w http.ResponseWriter, b []byte) (int, error) {
	c := http.NewResponseController(w)
	c.SetWriteDeadline(time.Now().Add(stall))
	n, err := w.Write(b)
	if err == nil {
		err = c.Flush()
	}
	c.SetWriteDeadline(time.Time{})
	return n, err
}

func (m *metrics) writeClient(w http.ResponseWriter, frame []byte, lane int) (int, error) {
	timings := m.measurements(lane)
	n, waited, err := access.WritePaced(w, frame, func(dst http.ResponseWriter, b []byte) (int, error) {
		start := time.Now()
		n, err := writeFlushed(dst, b)
		duration := time.Since(start)
		timings.clientWrite.Observe(duration)
		if len(frame) > 2 { // The legacy maximum excludes FIN.
			m.written(lane, duration.Microseconds())
		}
		return n, err
	})
	if waited > 0 {
		timings.rateWait.Observe(waited)
	}
	return n, err
}

// Keep all ResponseWriter operations on the handler goroutine. Cancellation
// of either half interrupts the other half and joins its worker before return.
func bridge(w http.ResponseWriter, r *http.Request, c net.Conn, ended func(error)) {
	defer c.Close()
	finish := func(err error) {
		if err == nil {
			err = io.EOF
		}
		ended(err)
		c.Close()
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		ended(err)
		return
	}
	stop := context.AfterFunc(r.Context(), func() { finish(r.Context().Err()) })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(c, r.Body)
		finish(err)
	}()
	_, err := io.Copy(flushed{w}, c)
	finish(err)
	r.Body.Close()
	<-done
}

func (g *gateway) packetRequest(w http.ResponseWriter, r *http.Request, c *tls.Conn, secondary bool) {
	requested := time.Now()
	g.mu.Lock()
	if g.stopping {
		g.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s := g.active
	if secondary {
		g.mu.Unlock()
		if s == nil || s.main == c || s.ctx.Err() != nil {
			g.diag.Log(journal.Event{Name: "auth_rejected", Stage: "udp_proof", Reason: "invalid_proof"})
			http.NotFound(w, r)
			return
		}
		a, b := net.Pipe()
		candidate := &udpCandidate{Conn: a, transport: c}
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			if !s.join(candidate) {
				if s.ctx.Err() == nil {
					g.diag.Log(journal.Event{Name: "auth_rejected", Stage: "udp_proof", Reason: "invalid_proof"})
				}
				a.Close()
			}
		}()
		bridge(w, r, b, func(err error) {
			if candidate.accepted.Load() {
				s.stop("udp", "bridge", err)
			}
		})
		<-joined
		return
	}
	if s != nil {
		g.mu.Unlock()
		g.diag.Log(journal.Event{Name: "capacity_reached", Stage: "session"})
		w.WriteHeader(503)
		return
	}
	if err := clearFlows(g.slot); err != nil {
		g.mu.Unlock()
		g.diag.Log(journal.Event{Name: "gateway_error", Stage: "conntrack", Err: err})
		w.WriteHeader(503)
		return
	}
	fd, err := openTun(g.mode == "bounded", g.slot)
	if err != nil {
		g.mu.Unlock()
		g.diag.Log(journal.Event{Name: "gateway_error", Stage: "tun", Err: err})
		w.WriteHeader(503)
		return
	}
	s = newSession(fd, c, g.policy, g.mode)
	s.slot = g.slot
	w.Header().Set("X-Rogue-Flow-Limit", strconv.Itoa(maxFlows))
	s.begin(g, requested, r.Header, w.Header())
	g.active = s
	g.mu.Unlock()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer a.Close()
		a.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if _, err := io.WriteString(a, "ROGUE-FLOWS-1\n"); err == nil {
			fmt.Println("authenticated")
			s.run(a)
		} else {
			s.stop("main", "greeting", err)
		}
	}()
	bridge(w, r, b, func(err error) { s.stop("main", "bridge", err) })
	<-done
	// Block new flow admissions before waiting for the last dial or copy.
	g.mu.Lock()
	s.activeStreams.Wait()
	if err := unix.Close(fd); err != nil {
		g.diag.Log(journal.Event{Name: "gateway_error", Stage: "tun", SessionID: s.id, Err: err})
	}
	s.report(time.Now(), true)
	if err := clearFlows(g.slot); err != nil {
		g.diag.Log(journal.Event{Name: "gateway_error", Stage: "conntrack", Err: err})
		fmt.Println("gateway_cleanup_failed")
	}
	g.active = nil
	close(s.done)
	g.mu.Unlock()
	fmt.Println("disconnected")
}

// A second, independently authenticated HTTP/2 connection may join the
// live session only with a proof derived from its primary TLS handshake.
func boundStream(s *session, c *tls.Conn, auth string) bool {
	if s == nil || s.main == nil || c == nil || s.ctx.Err() != nil {
		return false
	}
	if c == s.main {
		return auth == ""
	}
	if len(auth) != 50 || !strings.HasPrefix(auth, "Bearer ") {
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

func (p *addressPolicy) destination(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	dst, err := netip.ParseAddrPort(values[0])
	if err != nil || dst.Port() == 0 || dst.String() != values[0] || !p.permits(dst.Addr()) {
		return "", false
	}
	return dst.String(), true
}

// Allocate the journal.Event frame only on a rejected stream.
//
//go:noinline
func (g *gateway) logInvalidStreamProof() {
	g.diag.Log(journal.Event{Name: "auth_rejected", Stage: "stream_proof", Reason: "invalid_proof"})
}

func (g *gateway) streamRequest(w http.ResponseWriter, r *http.Request, tlsConn *tls.Conn) {
	dst, ok := g.policy.destination(r.Header.Values("X-Destination"))
	if !ok || len(r.Header.Values("Authorization")) > 1 || r.Header.Get("X-Rogue-Flow") != flowVersion {
		http.NotFound(w, r)
		return
	}
	g.mu.Lock()
	s := g.active
	if !boundStream(s, tlsConn, r.Header.Get("Authorization")) {
		g.mu.Unlock()
		g.logInvalidStreamProof()
		http.NotFound(w, r)
		return
	}
	s.activeStreams.Add(1)
	lane := mainLink
	if s.main != tlsConn {
		lane = parallelLink
	}
	s.metrics.slot(lane, 1)
	g.mu.Unlock()
	defer s.activeStreams.Done()
	defer s.metrics.slot(lane, -1)
	if lane == parallelLink {
		s.trackParallel(tlsConn)
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// Canceling the dial/target does not wake an HTTP/2 response writer
	// waiting for WINDOW_UPDATE. On loss of the entire session, interrupt
	// its authenticated parallel connection too. A single request reset
	// must never close the shared socket. run already interrupts main.
	stop := context.AfterFunc(s.ctx, func() {
		cancel()
		if lane == parallelLink {
			abort(tlsConn)
		}
	})
	defer stop()
	started := time.Now()
	target, err := g.dial(ctx, "tcp4", dst)
	s.finishedDial(lane, time.Since(started), err)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	// Tie both token waits to the lifetime of this stream, including
	// cancellation of its parent session.
	r = r.WithContext(ctx)
	w = access.Pace(w, r, g.limiter)
	w = access.PaceDownload(w, r, g.download)
	bridgeTCP(ctx, s.ctx, w, r.Body, target.(*net.TCPConn), 15*time.Minute, &s.metrics, lane)
}

// END_STREAM on a Go HTTP response can interrupt an ongoing upload. Send
// the remote FIN in-band and keep the request open until both halves finish.
// An aborted stream (including truncation before FIN) means reset.
func bridgeTCP(ctx, sessionCtx context.Context, w http.ResponseWriter, body io.ReadCloser, c *net.TCPConn, idle time.Duration, m *metrics, lane int) {
	defer c.Close()
	result := &bridgeResult{ctx: ctx, session: sessionCtx}
	timings := m.measurements(lane)
	opened := time.Now()
	defer func() { m.finishedBridge(lane, time.Since(opened), bridgeCause(result.first.Load())) }()
	w.Header().Set("X-Rogue-Flow", flowVersion)
	w.Header().Set("Content-Type", "application/octet-stream")
	started := time.Now()
	flushErr := http.NewResponseController(w).Flush()
	m.flushedHeaders(lane, time.Since(started), flushErr)
	if flushErr != nil {
		result.failed(headerFlush, flushErr)
		return
	}
	abort := func() {
		c.SetLinger(0)
		c.Close()
		body.Close()
	}
	stop := context.AfterFunc(ctx, func() {
		result.failed(requestCanceled, ctx.Err())
		abort()
	})
	defer stop()
	timer := time.AfterFunc(idle, func() {
		result.record(idleTimeout)
		abort()
	})
	defer timer.Stop()
	uploaded := make(chan error, 1)
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, err := body.Read(buf)
			if err != nil && err != io.EOF {
				result.failed(clientRead, err)
			}
			if n > 0 {
				timer.Reset(idle)
				c.SetWriteDeadline(time.Now().Add(stall))
				start := time.Now()
				written, e := c.Write(buf[:n])
				timings.targetWrite.Observe(time.Since(start))
				m.received.Add(uint64(written))
				if e != nil {
					result.failed(targetWrite, e)
					err = e
				}
			}
			if err != nil {
				if err == io.EOF {
					err = c.CloseWrite()
					if err != nil {
						result.failed(targetCloseWrite, err)
					}
				}
				if err != nil {
					abort()
				}
				uploaded <- err
				return
			}
		}
	}()
	buf := make([]byte, 16<<10)
	for {
		n, err := c.Read(buf[2:])
		if err != nil && err != io.EOF {
			result.failed(targetRead, err)
		}
		if n > 0 {
			timer.Reset(idle)
			binary.BigEndian.PutUint16(buf, uint16(n))
			written, e := m.writeClient(w, buf[:n+2], lane)
			m.sent.Add(uint64(max(0, written-2)))
			if e != nil {
				result.failed(clientWrite, e)
				err = e
			}
		}
		if err == nil {
			continue
		}
		if err == io.EOF {
			_, err = m.writeClient(w, []byte{0, 0}, lane)
			if err != nil {
				result.failed(clientWrite, err)
			}
		}
		if err != nil {
			abort()
		}
		if uploadErr := <-uploaded; err != nil || uploadErr != nil {
			panic(http.ErrAbortHandler)
		}
		result.record(bridgeComplete)
		return
	}
}
