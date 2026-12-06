package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	mtu       = 1400
	batchSize = 8
	stall     = 30 * time.Second
)

var invalid = errors.New("invalid tunnel frame")

func validPacket(p []byte, incoming bool) bool {
	if len(p) < 20 || len(p) > mtu || p[0] != 0x45 || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return false
	}
	if p[9] != 1 && p[9] != 6 && p[9] != 17 {
		return false
	}
	i := 16
	if incoming {
		i = 12
	}
	return binary.BigEndian.Uint32(p[i:]) == 0x0afdf002
}

type batch struct {
	data   [batchSize * (mtu + 2)]byte
	n      int
	queued time.Time
}

var batches = sync.Pool{New: func() any { return new(batch) }}

type session struct {
	ctx                 context.Context
	cancel              context.CancelFunc
	fd                  int
	main                *tls.Conn
	allow               bool
	offered             chan struct{}
	ticket              [32]byte
	claimed             atomic.Bool
	attach              chan net.Conn
	streams             atomic.Uint64
	parallelStreams     atomic.Uint64
	activeStreams       sync.WaitGroup
	ready               atomic.Bool
	q                   [2]chan *batch
	drops               [2]atomic.Uint64
	maxWrite            [2]atomic.Int64
	adaptive            bool
	expired, samples    atomic.Uint64
	maxAge, lowat, peak atomic.Int64
}

func newSession(fd int, c *tls.Conn, allow bool, mode string) *session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{ctx: ctx, cancel: cancel, fd: fd, main: c, allow: allow, offered: make(chan struct{}), attach: make(chan net.Conn)}
	depth := 64
	if mode == "bounded" {
		depth = 4
	} else if mode == "adaptive" {
		depth = 256
		s.adaptive = true
		s.maxAge.Store(int64(100 * time.Millisecond))
		s.lowat.Store(8192)
		s.peak.Store(8192)
	}
	s.q[0] = make(chan *batch, depth)
	s.q[1] = make(chan *batch, 64)
	return s
}

// Only the primary reader can offer. Closing offered publishes the token.
// The handoff is synchronous so the new socket always has a single owner.
func (s *session) claim(proof [32]byte) bool {
	return subtle.ConstantTimeCompare(proof[:], s.ticket[:]) == 1 && s.claimed.CompareAndSwap(false, true)
}
func (s *session) join(c net.Conn) bool {
	if !s.allow || s.claimed.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	c.SetReadDeadline(deadline)
	var proof [32]byte
	if _, err := io.ReadFull(c, proof[:]); err != nil {
		return false
	}
	c.SetReadDeadline(time.Time{})
	select {
	case <-ctx.Done():
		return false
	case <-s.offered:
	}
	if !s.claim(proof) {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case s.attach <- c:
		return true
	}
}

func (s *session) receive(c net.Conn, lane int) error {
	r := bufio.NewReaderSize(c, 32<<10)
	var p [mtu]byte
	offered, sawUDP := false, false
	for s.ctx.Err() == nil {
		first, err := r.ReadByte()
		if err != nil {
			return err
		}
		// A complete buffered frame needs no timer. Start the timeout only after
		// seeing a byte, so idle peers never need a heartbeat.
		if r.Buffered() == 0 {
			c.SetReadDeadline(time.Now().Add(stall))
		}
		last, err := r.ReadByte()
		if err != nil {
			return err
		}
		n := int(first)<<8 | int(last)
		if n == 0 && lane == 0 && s.allow && !offered && !sawUDP {
			c.SetReadDeadline(time.Now().Add(stall))
			if _, err = io.ReadFull(r, s.ticket[:]); err != nil {
				return err
			}
			c.SetReadDeadline(time.Time{})
			offered = true
			close(s.offered)
			continue
		}
		if n < 20 || n > mtu {
			return invalid
		}
		if r.Buffered() < n {
			c.SetReadDeadline(time.Now().Add(stall))
		}
		if _, err = io.ReadFull(r, p[:n]); err != nil {
			return err
		}
		c.SetReadDeadline(time.Time{})
		if !validPacket(p[:n], true) {
			continue
		}
		udp := p[9] == 17
		if (lane == 1 && !udp) || (lane == 0 && offered && udp) {
			return invalid
		}
		sawUDP = sawUDP || udp
		for {
			written, err := unix.Write(s.fd, p[:n])
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN {
				if err = waitTun(s.ctx, s.fd, unix.POLLOUT); err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			break
		}
	}
	return s.ctx.Err()
}

func (s *session) enqueue(lane int, b *batch) {
	if s.adaptive && lane == 0 {
		b.queued = time.Now()
	}
	select {
	case s.q[lane] <- b:
	default:
		if s.drops[lane].Add(1) == 1 {
			fmt.Println("channel_queue_full", lane)
		}
		batches.Put(b)
	}
}

func (s *session) dispatch() error {
	// One extra byte rejects truncated oversized packets. A TUN read removes
	// exactly one packet. Never wait for a second packet to fill a batch.
	var packet [mtu + 1]byte
	for s.ctx.Err() == nil {
		var buf [2]*batch
		for i := 0; i < batchSize; i++ {
			n, err := unix.Read(s.fd, packet[:])
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN {
				if i == 0 {
					if err = waitTun(s.ctx, s.fd, unix.POLLIN); err != nil {
						return err
					}
				}
				break
			}
			if err != nil {
				return err
			}
			if !validPacket(packet[:n], false) {
				continue
			}
			lane := 0
			if packet[9] == 17 && s.ready.Load() {
				lane = 1
			}
			if buf[lane] == nil {
				buf[lane] = batches.Get().(*batch)
				buf[lane].n = 0
			}
			b := buf[lane]
			binary.BigEndian.PutUint16(b.data[b.n:], uint16(n))
			b.n += 2 + copy(b.data[b.n+2:], packet[:n])
		}
		for lane, b := range buf {
			if b != nil {
				s.enqueue(lane, b)
			}
		}
	}
	return s.ctx.Err()
}

func (s *session) flush(c net.Conn, lane int) error {
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case b := <-s.q[lane]:
			start := time.Now()
			if s.adaptive && lane == 0 && start.Sub(b.queued) > time.Duration(s.maxAge.Load()) {
				s.expired.Add(1)
				batches.Put(b)
				continue
			}
			c.SetWriteDeadline(start.Add(stall))
			_, err := c.Write(b.data[:b.n])
			batches.Put(b)
			elapsed := time.Since(start).Microseconds()
			if elapsed > s.maxWrite[lane].Load() {
				s.maxWrite[lane].Store(elapsed)
			}
			if err != nil {
				return err
			}
		}
	}
}

func abort(c net.Conn) {
	if t, ok := c.(*tls.Conn); ok {
		t.NetConn().Close()
	} else {
		c.Close()
	}
}

func (s *session) secondary() error {
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-s.offered:
	}
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-time.After(15 * time.Second):
		return invalid
	case c := <-s.attach:
		defer abort(c)
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		s.ready.Store(true)
		if _, err := io.WriteString(c, "ROGUE-UDP-1\n"); err != nil {
			return err
		}
		fmt.Println("paired")
		done := make(chan struct{})
		go func() { defer close(done); defer s.cancel(); s.flush(c, 1) }()
		// Wake the reader even if only the primary failed.
		stop := context.AfterFunc(s.ctx, func() { abort(c) })
		defer stop()
		err := s.receive(c, 1)
		s.cancel()
		abort(c)
		<-done
		return err
	}
}

func (s *session) run(link net.Conn) {
	var wg sync.WaitGroup
	start := func(f func() error) { wg.Go(func() { defer s.cancel(); f() }) }
	start(s.dispatch)
	start(func() error { return s.receive(link, 0) })
	start(func() error { return s.flush(link, 0) })
	if s.adaptive {
		start(s.feedback)
	}
	if s.allow {
		start(s.secondary)
	}
	<-s.ctx.Done()
	abort(link)
	abort(s.main)
	wg.Wait()
}
