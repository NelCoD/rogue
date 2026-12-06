package main

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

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
				target, age := budgets(info)
				s.samples.Add(1)
				s.maxAge.Store(int64(age))
				old := s.lowat.Load()
				// Hysteresis avoids a setsockopt on every small cwnd change.
				if target > old-old/4 && target < old+old/4 {
					return
				}
				result = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, int(target))
				if result == nil {
					s.lowat.Store(target)
					s.peak.Store(max(s.peak.Load(), target))
				}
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
