package sshtransport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"rogue.local/core"
)

// Model a sender that can queue ciphertext much faster than its access link
// drains it. Throttling the HTTP handler would hide exactly this backlog.
type linkProfile struct {
	bitsPerSecond int
	rtt           time.Duration
	bulkBytes     int
}

type queueStats struct {
	linkProfile
	pending, peak, inFlight atomic.Int64
}

type segment struct {
	data []byte
	at   time.Time
}

type queuedSSHConn struct {
	net.Conn
	*queueStats
	write   sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	fifo    chan segment
	wire    chan segment
	workers sync.WaitGroup
}

func (q *queueStats) wrap(raw net.Conn) net.Conn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &queuedSSHConn{
		Conn: raw, queueStats: q, ctx: ctx, cancel: cancel,
		fifo: make(chan segment, 4096), wire: make(chan segment, 4096),
	}
	c.workers.Go(c.drain)
	c.workers.Go(c.deliver)
	return c
}

func (c *queuedSSHConn) Close() error {
	c.cancel()
	err := c.Conn.Close()
	c.workers.Wait()
	return err
}

func (c *queuedSSHConn) Write(p []byte) (int, error) {
	c.write.Lock()
	defer c.write.Unlock()
	const chunk = 8 << 10
	written := 0
	for len(p) != 0 {
		if c.ctx.Err() != nil {
			return written, net.ErrClosed
		}
		n := min(len(p), chunk)
		depth := c.pending.Add(int64(n))
		if depth > c.peak.Load() {
			c.peak.Store(depth)
		}
		select {
		case c.fifo <- segment{bytes.Clone(p[:n]), time.Now()}:
			written += n
			p = p[n:]
		case <-c.ctx.Done():
			c.pending.Add(-int64(n))
			return written, net.ErrClosed
		}
	}
	return written, nil
}

func (c *queuedSSHConn) waitUntil(at time.Time) bool {
	if d := time.Until(at); d > 0 {
		select {
		case <-time.After(d):
		case <-c.ctx.Done():
			return false
		}
	}
	return c.ctx.Err() == nil
}

// Use absolute departure times so timer jitter on a busy link does not
// accumulate once per write. Idle time earns no credit for the next burst.
func (c *queuedSSHConn) drain() {
	var next time.Time
	for {
		select {
		case <-c.ctx.Done():
			return
		case p := <-c.fifo:
			if p.at.After(next) {
				next = p.at
			}
			next = next.Add(time.Duration(len(p.data)*8) * time.Second / time.Duration(c.bitsPerSecond))
			if !c.waitUntil(next) {
				return
			}
			c.pending.Add(-int64(len(p.data)))
			c.inFlight.Add(int64(len(p.data)))
			p.at = next.Add(c.rtt)
			select {
			case c.wire <- p:
			case <-c.ctx.Done():
				return
			}
		}
	}
}

// All propagation delay is downstream. Many segments can be in flight at
// once while the FIFO continues to drain. Upstream reads remain untouched.
func (c *queuedSSHConn) deliver() {
	defer c.cancel()
	for {
		select {
		case <-c.ctx.Done():
			return
		case p := <-c.wire:
			if !c.waitUntil(p.at) {
				return
			}
			if _, err := c.Conn.Write(p.data); err != nil {
				return
			}
			c.inFlight.Add(-int64(len(p.data)))
		}
	}
}

// A one-byte request produces a fixed download instead of a matching upload.
// Keep the lab's normal framing, channel binding and UDP authentication.
func downloadGateway(t *testing.T, bulk, small []byte) http.HandlerFunc {
	echo := echoGateway(t)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/streams" {
			defer r.Body.Close()
			req, err := io.ReadAll(io.LimitReader(r.Body, 2))
			if err != nil || len(req) != 1 {
				t.Errorf("download request: %x %v", req, err)
				return
			}
			switch req[0] {
			case 'B':
				r.Body = io.NopCloser(bytes.NewReader(bulk))
			case 'S':
				r.Body = io.NopCloser(bytes.NewReader(small))
			default:
				t.Errorf("unexpected request: %x", req)
				return
			}
		}
		echo(w, r)
	}
}

type download struct {
	read           atomic.Int64
	started        time.Time
	first, elapsed time.Duration
	err            error
}

func (d *download) run(ctx context.Context, app *application, port uint16, request byte, want []byte) error {
	d.started = time.Now()
	conn, err := gonet.DialContextTCP(ctx, app.Stack, virtual(port), ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte{request}); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	got := make([]byte, len(want)+1)
	for n := 0; ; {
		m, err := conn.Read(got[n:])
		if n == 0 && m > 0 {
			d.first = time.Since(d.started)
		}
		n += m
		d.read.Store(int64(n))
		if n > len(want) {
			return errors.New("excess response data")
		}
		if err == io.EOF {
			d.elapsed = time.Since(d.started)
			if !bytes.Equal(got[:n], want) {
				return fmt.Errorf("invalid payload (%d of %d bytes)", n, len(want))
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func probeUDP(c *gonet.UDPConn, id byte) (time.Duration, error) {
	start := time.Now()
	if _, err := c.Write([]byte{id}); err != nil {
		return 0, err
	}
	var buf [2]byte
	n, err := c.Read(buf[:])
	if err == nil && (n != 1 || buf[0] != id) {
		err = fmt.Errorf("unexpected UDP response: %x", buf[:n])
	}
	return time.Since(start), err
}

func measureContention(t *testing.T, link linkProfile, baseline bool) int64 {
	t.Helper()
	bulk, small := make([]byte, link.bulkBytes), make([]byte, 4<<10)
	rng := rand.NewChaCha8([32]byte{})
	rng.Read(bulk)
	rng.Read(small)
	q := queueStats{linkProfile: link}
	l := newLabWithLink(t, downloadGateway(t, bulk, small), q.wrap)
	app := newApplication(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var opened atomic.Int64
	obs := core.Observer{ChannelOpened: func(role string, _ time.Time, d time.Duration) {
		if role == "parallel" {
			opened.Store(int64(d))
		}
	}}
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- l.cfg.run(ctx, obs, func(g core.Gateway) error {
			if baseline {
				g.SharedCarrier = false
			}
			return g.Relay(ctx, app, func() error { close(ready); return nil }, obs)
		})
		close(done)
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal("relay admission", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	dst := virtual(7001)
	udp, err := gonet.DialUDP(app.Stack, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	deadline, _ := ctx.Deadline()
	udp.SetDeadline(deadline)
	if _, err := probeUDP(udp, 1); err != nil {
		t.Fatal("warm-up", err)
	}
	before, err := probeUDP(udp, 2)
	if err != nil {
		t.Fatal("UDP control", err)
	}
	var big, tiny download
	var transfers sync.WaitGroup
	transfers.Go(func() {
		big.err = big.run(ctx, app, 8001, 'B', bulk)
	})
	time.Sleep(200 * time.Millisecond)
	depth, flight, read := q.pending.Load(), q.inFlight.Load(), big.read.Load()
	transfers.Go(func() {
		tiny.err = tiny.run(ctx, app, 8002, 'S', small)
	})
	delay, err := probeUDP(udp, 3)
	transfers.Wait()
	if err != nil || big.err != nil || tiny.err != nil {
		t.Fatalf("UDP: %v, bulk: %v, small: %v", err, big.err, tiny.err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("relay shutdown", err)
	}
	wantChannels := int32(2)
	if baseline {
		wantChannels++
	}
	l.check(t, 1, 1, wantChannels)
	// The first complete record may still be waiting for application CPU
	// under -race. A full record on the otherwise idle link also proves load.
	if read >= int64(len(bulk)) || (read == 0 && depth+flight < 16<<10) {
		t.Fatalf("missing overlap: bulk_read=%d queued=%d in_flight=%d", read, depth, flight)
	}
	if (opened.Load() != 0) != baseline {
		t.Fatalf("wrong channels: original=%t parallel_open=%d", baseline, opened.Load())
	}
	t.Logf("spacing=%v bulk_read=%d queued=%d in_flight=%d peak=%d parallel_open=%v small_first=%v small_full=%v UDP_before=%v UDP_loaded=%v bulk=%v Mbps=%.3f",
		tiny.started.Sub(big.started), read, depth, flight, q.peak.Load(), time.Duration(opened.Load()), tiny.first, tiny.elapsed,
		before, delay, big.elapsed, float64(len(bulk))*8/1e6/big.elapsed.Seconds())
	return q.peak.Load()
}

// BETTY_SSH_LOOPBACK=1 go test -count=1 -v -run '^TestSSHContention$' .
func TestSSHContention(t *testing.T) {
	if os.Getenv("BETTY_SSH_LOOPBACK") != "1" {
		t.Skip("opt-in SSH contention measurement on loopback")
	}
	for _, link := range []linkProfile{
		{2_270_000, 70 * time.Millisecond, 2 << 20},
		{50_000_000, 85 * time.Millisecond, 4 << 20},
	} {
		t.Run(fmt.Sprintf("%dkbps-%v", link.bitsPerSecond/1000, link.rtt), func(t *testing.T) {
			var baseline, current int64
			t.Run("original", func(t *testing.T) { baseline = measureContention(t, link, true) })
			t.Run("current", func(t *testing.T) { current = measureContention(t, link, false) })
			if !t.Failed() && baseline > 0 && current >= baseline/2 {
				t.Fatalf("peak ciphertext queue did not shrink sufficiently: original=%d current=%d", baseline, current)
			}
		})
	}
}
