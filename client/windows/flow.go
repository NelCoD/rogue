package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"rogue.local/journal"
)

const (
	flowVersion     = "tcp-fin-v1"
	flowReadLimit   = 16 << 10
	flowGreeting    = "ROGUE-FLOWS-1\n"
	legacyFlowLimit = 128
	maxFlows        = 256
)

var errIncompatibleGateway = errors.New("incompatible gateway: Rogue HTTP/2 flows v1 required")
var errGatewayUnavailable = errors.New("gateway temporarily unavailable")

// Keep the status of a rejected /streams request for diagnostics, while
// preserving the admission errors used by callers of open.
type flowHTTPStatus int

func (s flowHTTPStatus) Error() string { return fmt.Sprintf("stream HTTP status %d", s) }
func (s flowHTTPStatus) Unwrap() error {
	if s == http.StatusServiceUnavailable {
		return errGatewayUnavailable
	}
	return errNotAdmitted
}

type relayError struct {
	channel, stage string
	err            error
}

func (e *relayError) Error() string { return e.err.Error() }
func (e *relayError) Unwrap() error { return e.err }

func relayFailure(channel, stage string, err error) error {
	var prior *relayError
	if err == nil || errors.As(err, &prior) {
		return err
	}
	return &relayError{channel, stage, err}
}

// Preserve the HTTP/2 read failure that would otherwise look like EOF on
// the local pipe. Publish it before closing the peer and waking the reader.
type packetConn struct {
	net.Conn
	failure atomic.Pointer[error]
}

func (c *packetConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if cause := c.failure.Load(); err != nil && cause != nil {
		return n, *cause
	}
	return n, err
}

func (c *packetConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if cause := c.failure.Load(); err != nil && cause != nil {
		return n, *cause
	}
	return n, err
}

type webTunnel struct {
	transport *http.Transport
	url       string
	peer      tls.Certificate
	proof     string
	parallel  *webTunnel
	flowLimit int // Advertised by the authenticated primary /packets response.
	observer  relayObserver
}

func gatewayFlowLimit(values []string) int {
	if len(values) == 1 {
		n, err := strconv.ParseUint(values[0], 10, 31)
		if err == nil && n > 0 {
			return min(int(n), maxFlows)
		}
	}
	return legacyFlowLimit
}

// Only the primary tunnel exchanges diagnostics. Additional connections
// still bind to it exclusively through their existing TLS proofs.
type relayObserver struct {
	metrics     *clientMetrics
	buildSHA256 string
	admitted    func(sessionID, peerBuild string)
	udpReady    func(time.Duration)
}

// Limit a single HTTP/2 body read, never the total number of bytes.
// A large DATA frame can hold back all its bytes until its last segment arrives.
type flowReader struct {
	source io.Reader
	limit  int
}

func (r flowReader) Read(dst []byte) (int, error) {
	return r.source.Read(dst[:min(len(dst), r.limit)])
}

func newWebTunnel(address string, config *tls.Config) *webTunnel {
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	cfg := config.Clone()
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if state.NegotiatedProtocol != "h2" {
			return errIncompatibleGateway
		}
		if verify != nil {
			return verify(state)
		}
		return nil
	}
	return &webTunnel{transport: &http.Transport{TLSClientConfig: cfg, Protocols: protocols, MaxConnsPerHost: 1,
		TLSHandshakeTimeout: 8 * time.Second, DisableCompression: true,
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second, WriteByteTimeout: 30 * time.Second,
			MaxReceiveBufferPerConnection: 4<<20 - 1, MaxReceiveBufferPerStream: 4<<20 - 1}},
		url: "https://" + address, flowLimit: legacyFlowLimit}
}

// Only a concurrent application connection needs a second TCP congestion
// window. Never send the binding to a different server, even under the same CA.
func (h *webTunnel) enableParallel(state *tls.ConnectionState) error {
	key, err := state.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
	if err != nil {
		return err
	}
	defer clear(key)
	tr := h.transport.Clone()
	pinServer(tr.TLSClientConfig, state.PeerCertificates[0].Raw)
	h.parallel = &webTunnel{transport: tr, url: h.url, proof: "Bearer " + base64.RawURLEncoding.EncodeToString(key)}
	return nil
}

// Verify before transmitting a token or proof on either additional channel.
func pinServer(cfg *tls.Config, leaf []byte) {
	previous := cfg.VerifyConnection
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, leaf) {
			return errNotAdmitted
		}
		if previous != nil {
			return previous(s)
		}
		return nil
	}
}

// net/http closes the request body to interrupt a blocked Read on rejection
// or RST_STREAM. Leave the response direction usable after local FIN.
type tunnelBody struct {
	io.Reader
	conn net.Conn
}

func (b tunnelBody) Close() error { return b.conn.SetReadDeadline(time.Now()) }

func (h *webTunnel) open(ctx context.Context, path string, body tunnelBody, dst netip.AddrPort) (*http.Response, error) {
	if path == "/streams" {
		if !dst.Addr().Is4() || dst.Port() == 0 {
			return nil, errNotAdmitted
		}
		body.Reader = flowReader{body.Reader, flowReadLimit}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", h.url+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if path == "/packets" && h.observer.buildSHA256 != "" {
		req.Header.Set(journal.BuildHeader, h.observer.buildSHA256)
	}
	if path == "/streams" {
		req.Header.Set("X-Destination", dst.String())
		req.Header.Set("X-Rogue-Flow", flowVersion)
		if h.proof != "" {
			req.Header.Set("Authorization", h.proof)
		}
	}
	resp, err := h.transport.RoundTrip(req)
	if err != nil {
		// A peer can reject ALPN before VerifyConnection. For TLS over TCP
		// Go exposes its alert as a private error inside net.OpError.
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "remote error" && op.Err.Error() == tls.AlertError(120).Error() {
			return nil, errIncompatibleGateway
		}
		return nil, err
	}
	if path == "/streams" && resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, flowHTTPStatus(resp.StatusCode)
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		resp.Body.Close()
		return nil, errGatewayUnavailable
	}
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 ||
		len(resp.TLS.VerifiedChains) == 0 || (path == "/streams" && resp.Header.Get("X-Rogue-Flow") != flowVersion) {
		resp.Body.Close()
		return nil, errNotAdmitted
	}
	return resp, nil
}

// Compare each byte as it arrives. Older gateways send a shorter greeting
// and wait for input, so reading a fixed length first can stall admission.
func readGreeting(r io.Reader, expected string) error {
	var b [1]byte
	for i := range len(expected) {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if b[0] != expected[i] {
			return errIncompatibleGateway
		}
	}
	return nil
}

func (h *webTunnel) packets(parent context.Context, path string, token []byte, first *tls.Certificate) (net.Conn, error) {
	ctx, stopRequest := context.WithCancelCause(parent)
	cancel := func() { stopRequest(context.Canceled) }
	pipe, b := net.Pipe()
	a := &packetConn{Conn: pipe}
	expected := flowGreeting
	channel := "main"
	var source io.Reader = b
	if first != nil {
		channel = "udp"
		pinServer(h.transport.TLSClientConfig, first.Certificate[0])
		expected = joined
		source = io.MultiReader(bytes.NewReader(token), b)
	}
	timer := time.AfterFunc(12*time.Second, func() { stopRequest(context.DeadlineExceeded) })
	resp, err := h.open(ctx, path, tunnelBody{source, b}, netip.AddrPort{})
	timer.Stop()
	if err != nil {
		if context.Cause(ctx) == context.DeadlineExceeded {
			err = context.DeadlineExceeded
		}
		cancel()
		a.Close()
		b.Close()
		return nil, err
	}
	if first == nil {
		h.flowLimit = gatewayFlowLimit(resp.Header.Values("X-Rogue-Flow-Limit"))
		h.peer = tls.Certificate{Certificate: [][]byte{resp.TLS.PeerCertificates[0].Raw}}
		if err = h.enableParallel(resp.TLS); err != nil {
			cancel()
			resp.Body.Close()
			a.Close()
			b.Close()
			return nil, err
		}
	}
	go func() {
		defer cancel()
		defer b.Close()
		defer resp.Body.Close()
		stop := context.AfterFunc(ctx, func() { b.Close() })
		defer stop()
		if _, cause := io.Copy(b, resp.Body); cause != nil {
			a.failure.Store(&cause)
		}
	}()
	a.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err = readGreeting(a, expected); err != nil {
		cancel()
		a.Close()
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, relayFailure(channel, "greeting", fmt.Errorf("gateway greeting: %w", err))
	}
	a.SetReadDeadline(time.Time{})
	if first == nil && h.observer.admitted != nil {
		h.observer.admitted(journal.SessionFromHeader(resp.Header.Values(journal.SessionHeader)),
			journal.BuildFromHeader(resp.Header.Values(journal.BuildHeader)))
	}
	return a, nil
}

func webRelay(ctx context.Context, dev packetDevice, address string, cfg *tls.Config, ready func() error) error {
	return observedRelay(ctx, dev, address, cfg, ready, relayObserver{metrics: new(clientMetrics)})
}

func observedRelay(ctx context.Context, dev packetDevice, address string, cfg *tls.Config, ready func() error, observer relayObserver) error {
	primary := newWebTunnel(address, cfg)
	primary.observer = observer
	defer primary.transport.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	main, err := primary.packets(ctx, "/packets", nil, nil)
	if err != nil {
		return relayFailure("main", "connect", err)
	}
	defer main.Close()
	defer primary.parallel.transport.CloseIdleConnections()
	flows, err := newFlowDevice(ctx, dev, primary, observer.metrics)
	if err != nil {
		return relayFailure("tun", "bridge", err)
	}
	defer flows.close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	fmt.Println("HTTP/2 relay ready")
	fmt.Printf("flow read cap %d bytes\n", flowReadLimit)
	q := newSplitQueues()
	q.metrics = observer.metrics
	defer clear(q.token[:])
	var mu sync.Mutex
	return runChannels(ctx, func() { main.Close(); cancel() },
		func(c context.Context) error { return relayFailure("tun", "write", flows.responses(c)) },
		func(c context.Context) error { return relayFailure("tun", "read", q.read(c, flows)) },
		func(c context.Context) error { return relayFailure("main", "write", q.write(c, main, q.main)) },
		func(context.Context) error {
			return relayFailure("main", "read", receivePackets(main, splitSink{flows, &mu, false}))
		},
		func(c context.Context) error {
			select {
			case <-c.Done():
				return c.Err()
			case <-q.offered:
			}
			started := time.Now()
			aux := newWebTunnel(address, cfg)
			defer aux.transport.CloseIdleConnections()
			channel, e := aux.packets(c, "/datagrams", q.token[:], &primary.peer)
			if e != nil {
				return relayFailure("udp", "connect", e)
			}
			if observer.udpReady != nil && c.Err() == nil {
				observer.udpReady(time.Since(started))
			}
			fmt.Println("dual relay ready")
			return runChannels(c, func() { channel.Close() },
				func(child context.Context) error { return relayFailure("udp", "write", q.write(child, channel, q.udp)) },
				func(context.Context) error {
					return relayFailure("udp", "read", receivePackets(channel, splitSink{flows, &mu, true}))
				})
		})
}
