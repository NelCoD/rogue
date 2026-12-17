package main

import (
	"crypto/tls"
	"net"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/journal"
)

// Keep short HTTP/2 responses from sitting behind megabytes already
// accepted by TCP but not yet sent. Use the high end of the main lane's
// budget (16 full records). This is a wakeup threshold, not a byte cap
// on data in flight, a rate limit or permission to discard any bytes.
const parallelLowat = 256 << 10

func (s *session) trackParallel(c *tls.Conn) {
	if !s.metrics.track(c, parallelLink) || !s.adaptive {
		return
	}
	// track succeeded only on a TCP socket. Keep the kernel default on
	// failure rather than interrupting an otherwise healthy connection.
	raw, err := c.NetConn().(*net.TCPConn).SyscallConn()
	if err == nil {
		var optErr error
		err = raw.Control(func(fd uintptr) {
			optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, parallelLowat)
		})
		if err == nil {
			err = optErr
		}
	}
	if err != nil {
		s.logParallelFeedbackError(err)
	}
}

// Keep the large journal.Event off the stack of every parallel request.
//
//go:noinline
func (s *session) logParallelFeedbackError(err error) {
	s.diag.Log(journal.Event{Name: "gateway_error", Stage: "feedback", SessionID: s.id, Err: err})
}

// Limit unsent bytes to roughly 10 ms of delivered data or a quarter
// congestion window. Allow bursts during slow start. The age limit applies
// only to whole queued inner packets, never to a partial TLS record.
func budgets(info *unix.TCPInfo) (int64, time.Duration) {
	window := uint64(info.Snd_cwnd) * uint64(info.Snd_mss)
	target := max(window/4, info.Delivery_rate/100)
	lowat := int64(min(max(target, uint64(8192)), 256<<10))
	age := min(max(2*time.Duration(info.Rtt)*time.Microsecond, 100*time.Millisecond), 400*time.Millisecond)
	return lowat, age
}

func (s *session) applyFeedback(fd int, info *unix.TCPInfo) error {
	target, age := budgets(info)
	old := s.lowat.Load()
	// Zero means the socket has not yet been configured. Apply hysteresis
	// only relative to the last successful setsockopt on this connection.
	if old == 0 || target <= old-old/4 || target >= old+old/4 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, int(target)); err != nil {
			return err
		}
		s.lowat.Store(target)
		s.peak.Store(max(s.peak.Load(), target))
	}
	s.maxAge.Store(int64(age))
	s.samples.Add(1)
	return nil
}

func (s *session) feedback() error {
	raw, err := s.main.NetConn().(*net.TCPConn).SyscallConn()
	if err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-ticker.C:
			var result error
			err = raw.Control(func(fd uintptr) {
				var info *unix.TCPInfo
				info, result = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
				if result != nil {
					return
				}
				result = s.applyFeedback(int(fd), info)
			})
			if err != nil {
				return err
			}
			if result != nil {
				return result
			}
		}
	}
}
