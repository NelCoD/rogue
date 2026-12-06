package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Lab-only, one allowlisted endpoint. The application still routes through
// the real TUN, and the two halves of TCP terminate in independent kernels.
const resourceTCP = "10.246.3.3:11000"
const (
	localIP    uint32 = 0x0afdf002
	virtualIP  uint32 = 0x0afdf001
	resourceIP uint32 = 0x0af60303
)

type streamDevice struct {
	packetDevice
	port uint16
}

func complement(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// RFC 1624. The unchanged payload and all TCP options retain their original
// checksum contribution. The lab TUN has no partial-checksum offload.
func rewriteTCP(p []byte, port uint16) bool {
	if !validPacket(p, true) || p[9] != 6 || len(p) < 40 || p[32]>>4 < 5 || int(p[32]>>4)*4 > len(p)-20 ||
		binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return false
	}
	dst := binary.BigEndian.Uint32(p[16:])
	srcPort, dstPort := binary.BigEndian.Uint16(p[20:]), binary.BigEndian.Uint16(p[22:])
	var src uint32
	var old, new uint16
	var field []byte
	switch {
	case dst == resourceIP && dstPort == 11000:
		src, field, old, new = virtualIP, p[22:], dstPort, port
	case dst == virtualIP && srcPort == port:
		src, field, old, new = resourceIP, p[20:], srcPort, 11000
	default:
		return false
	}
	// Local IP moves from source to destination, so only the remote IP changes.
	delta := uint32(^uint16(dst>>16)) + uint32(^uint16(dst)) + uint32(uint16(src>>16)) + uint32(uint16(src))
	ip := uint32(^binary.BigEndian.Uint16(p[10:])) + delta
	tcp := uint32(^binary.BigEndian.Uint16(p[36:])) + delta + uint32(^old) + uint32(new)
	binary.BigEndian.PutUint16(p[10:], complement(ip))
	binary.BigEndian.PutUint16(p[36:], complement(tcp))
	binary.BigEndian.PutUint32(p[12:], src)
	binary.BigEndian.PutUint32(p[16:], localIP)
	binary.BigEndian.PutUint16(field, new)
	return true
}

func (d streamDevice) ReadPacket(ctx context.Context, p []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := d.packetDevice.ReadPacket(ctx, p, wait)
		if err != nil || n == 0 {
			return n, err
		}
		if n < 20 || p[9] != 6 {
			return n, nil
		}
		if rewriteTCP(p[:n], d.port) {
			if err = d.packetDevice.WritePacket(p[:n]); err != nil {
				return 0, err
			}
		}
	}
	return 0, ctx.Err()
}

type webTunnel struct {
	transport *http.Transport
	url       string
	peer      tls.Certificate
	proof     string
	parallel  *webTunnel
	readLimit int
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
	return &webTunnel{transport: &http.Transport{TLSClientConfig: config.Clone(), ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
		ResponseHeaderTimeout: 12 * time.Second, TLSHandshakeTimeout: 8 * time.Second, DisableCompression: true,
		HTTP2: &http.HTTP2Config{MaxReceiveBufferPerConnection: 4<<20 - 1, MaxReceiveBufferPerStream: 4<<20 - 1}},
		url: "https://" + address}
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
	cfg := tr.TLSClientConfig
	previous := cfg.VerifyConnection
	leaf := bytes.Clone(state.PeerCertificates[0].Raw)
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, leaf) {
			return errNotAdmitted
		}
		if previous != nil {
			return previous(s)
		}
		return nil
	}
	h.parallel = &webTunnel{transport: tr, url: h.url, readLimit: h.readLimit, proof: "Bearer " + base64.RawURLEncoding.EncodeToString(key)}
	return nil
}

func (h *webTunnel) open(ctx context.Context, path string, source io.Reader) (*http.Response, error) {
	if path == "/streams" && h.readLimit > 0 {
		source = flowReader{source, h.readLimit}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", h.url+path, io.NopCloser(source))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if path == "/streams" {
		req.Header.Set("X-Destination", resourceTCP)
		if h.proof != "" {
			req.Header.Set("Authorization", h.proof)
		}
	}
	resp, err := h.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		resp.Body.Close()
		return nil, errNotAdmitted
	}
	return resp, nil
}

func (h *webTunnel) packets(ctx context.Context, path string, token []byte, first *tls.Certificate, parallel bool) (net.Conn, error) {
	a, b := net.Pipe()
	expected := greeting
	var source io.Reader = b
	if token != nil {
		expected = joined
		source = io.MultiReader(bytes.NewReader(token), b)
	}
	resp, err := h.open(ctx, path, source)
	if err != nil {
		a.Close()
		b.Close()
		return nil, err
	}
	if first != nil && !bytes.Equal(first.Certificate[0], resp.TLS.PeerCertificates[0].Raw) {
		resp.Body.Close()
		a.Close()
		b.Close()
		return nil, errNotAdmitted
	}
	if first == nil {
		h.peer = tls.Certificate{Certificate: [][]byte{resp.TLS.PeerCertificates[0].Raw}}
		if parallel {
			if err = h.enableParallel(resp.TLS); err != nil {
				resp.Body.Close()
				a.Close()
				b.Close()
				return nil, err
			}
		}
	}
	go func() {
		defer b.Close()
		defer resp.Body.Close()
		stop := context.AfterFunc(ctx, func() { b.Close() })
		defer stop()
		io.Copy(b, resp.Body)
	}()
	a.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, len(expected))
	if _, err = io.ReadFull(a, buf); err != nil || string(buf) != expected {
		a.Close()
		return nil, errNotAdmitted
	}
	a.SetReadDeadline(time.Time{})
	return a, nil
}

func (h *webTunnel) accept(ctx context.Context, l *net.TCPListener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	slots := make(chan struct{}, 12)
	primary := make(chan struct{}, 1)
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			return err
		}
		if !c.RemoteAddr().(*net.TCPAddr).IP.Equal(net.IPv4(10, 253, 240, 1)) {
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		lane := h
		if h.parallel != nil {
			select {
			case primary <- struct{}{}:
			default:
				lane = h.parallel
			}
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if h.parallel != nil && lane == h {
				defer func() { <-primary }()
			}
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			stream, cancel := context.WithCancel(ctx)
			defer cancel()
			resp, e := lane.open(stream, "/streams", c)
			if e != nil {
				return
			}
			defer resp.Body.Close()
			io.Copy(c, resp.Body)
		})
	}
}

func webRelay(ctx context.Context, dev packetDevice, address string, cfg *tls.Config, mode string, split bool, readLimit int) error {
	if mode != "streams" && mode != "flows" && mode != "ip" {
		return errNotAdmitted
	}
	primary := newWebTunnel(address, cfg)
	if readLimit != 0 && (mode != "flows" || (readLimit != 16384 && readLimit != 32768 && readLimit != 65536)) {
		return errNotAdmitted
	}
	primary.readLimit = readLimit
	defer primary.transport.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	main, err := primary.packets(ctx, "/packets", nil, nil, mode == "flows")
	if err != nil {
		return err
	}
	defer main.Close()
	if primary.parallel != nil {
		defer primary.parallel.transport.CloseIdleConnections()
	}
	jobs := []func(context.Context) error{}
	if mode == "streams" || mode == "flows" {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(10, 253, 240, 2)})
		if err != nil {
			return err
		}
		defer listener.Close()
		dev = streamDevice{dev, uint16(listener.Addr().(*net.TCPAddr).Port)}
		jobs = append(jobs, func(c context.Context) error { return primary.accept(c, listener) })
	}
	fmt.Println("HTTP/2 relay ready")
	if mode == "flows" {
		fmt.Printf("flow read cap %d bytes\n", readLimit)
	}
	if !split {
		jobs = append(jobs, func(c context.Context) error { return sendPackets(c, dev, main) }, func(context.Context) error { return receivePackets(main, dev) })
	} else {
		q := newSplitQueues()
		defer clear(q.token[:])
		var mu sync.Mutex
		jobs = append(jobs,
			func(c context.Context) error { return q.read(c, dev) },
			func(c context.Context) error { return q.write(c, main, q.main) },
			func(context.Context) error { return receivePackets(main, splitSink{dev, &mu, false}) },
			func(c context.Context) error {
				select {
				case <-c.Done():
					return c.Err()
				case <-q.offered:
				}
				aux := newWebTunnel(address, cfg)
				defer aux.transport.CloseIdleConnections()
				channel, e := aux.packets(c, "/datagrams", q.token[:], &primary.peer, false)
				if e != nil {
					return e
				}
				fmt.Println("dual relay ready")
				return runChannels(c, func() { channel.Close() },
					func(child context.Context) error { return q.write(child, channel, q.udp) },
					func(context.Context) error { return receivePackets(channel, splitSink{dev, &mu, true}) })
			})
	}
	return runChannels(ctx, func() { main.Close(); cancel() }, jobs...)
}
