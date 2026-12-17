package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/journal"
)

func testPolicy(t *testing.T) *addressPolicy {
	t.Helper()
	p, err := newPolicy("", "93.184.216.203/32,8.8.8.0/24", "default via 9.9.9.1 dev eth0", []net.Addr{&net.IPNet{IP: net.ParseIP("9.9.9.2")}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRules(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/7", "172.16.0.0/11", "192.168.0.0/15", "192.168.0.1/24", "::/0", "8.8.8.8/32", "10.0.0.0/8 accept"} {
		if _, err := newPolicy(bad, "", "", nil); err == nil {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"", "10.0.0.0/8,", "invalid", "10.1.2.3/16", "::/0"} {
		if _, err := newPolicy("", bad, "", nil); err == nil {
			t.Fatal(bad)
		}
	}
	lab, err := newPolicy("10.0.0.0/8", "10.0.2.0/24,10.0.2.1/32", "default via 10.0.0.1 dev eth0", []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.2")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.0.1", "10.0.0.2", "10.0.2.12", "10.253.240.1", "1.1.1.1"} {
		if lab.permits(netip.MustParseAddr(addr)) {
			t.Fatal(addr)
		}
	}
	if !lab.permits(netip.MustParseAddr("10.0.0.3")) {
		t.Fatal("lab address denied")
	}
	policy := lab.rules()
	for _, guard := range []string{"10.0.2.0/24 drop", "10.0.0.1/32 drop", "10.0.0.2/32 drop", "10.253.240.0/30 drop", "169.254.0.0/16 drop", "ct state invalid drop", "ip saddr != 10.253.240.2 drop", "ip daddr != 10.0.0.0/8 drop", "ip protocol != { udp, icmp } drop"} {
		if !strings.Contains(policy, guard) {
			t.Fatal("missing", guard)
		}
	}
}

func TestAdaptiveBudgets(t *testing.T) {
	for _, tc := range []struct {
		info unix.TCPInfo
		want int64
		age  time.Duration
	}{
		{unix.TCPInfo{Snd_mss: 1448, Snd_cwnd: 10, Rtt: 40000, Delivery_rate: 400000}, 8192, 100 * time.Millisecond},
		{unix.TCPInfo{Snd_mss: 1400, Snd_cwnd: 200, Rtt: 90000, Delivery_rate: 4000000}, 70000, 180 * time.Millisecond},
		{unix.TCPInfo{Snd_mss: 1448, Snd_cwnd: 10, Rtt: 500000, Delivery_rate: 80000000}, 256 << 10, 400 * time.Millisecond},
	} {
		got, age := budgets(&tc.info)
		if got != tc.want || age != tc.age {
			t.Fatal(got, age)
		}
	}
}

func TestMainSocketFeedback(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	s := newSession(-1, nil, testPolicy(t), "adaptive")
	defer s.cancel()
	if err := s.applyFeedback(-1, &unix.TCPInfo{}); err == nil ||
		s.lowat.Load() != 0 || s.peak.Load() != 0 || s.samples.Load() != 0 {
		t.Fatal("reported a threshold before successful configuration")
	}
	for i, sample := range []struct {
		target, want, peak int64
	}{
		{8192, 8192, 8192},
		{10239, 8192, 8192},   // Small change inside the hysteresis band.
		{10240, 10240, 10240}, // Exactly 25% higher.
		{65536, 65536, 65536},
		{8192, 8192, 65536},
	} {
		info := &unix.TCPInfo{Snd_mss: 4, Snd_cwnd: uint32(sample.target)}
		if err := s.applyFeedback(fd, info); err != nil {
			t.Fatal(err)
		}
		got, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
		if err != nil || int64(got) != sample.want || s.lowat.Load() != sample.want ||
			s.peak.Load() != sample.peak || s.samples.Load() != uint64(i+1) {
			t.Fatalf("sample %d: kernel=%d current=%d peak=%d err=%v", i, got, s.lowat.Load(), s.peak.Load(), err)
		}
	}
}

func TestExpiredBatchDoesNotBlockFreshPackets(t *testing.T) {
	s := newSession(-1, nil, testPolicy(t), "adaptive")
	defer s.cancel()
	r, w := net.Pipe()
	defer r.Close()
	defer w.Close()
	s.q[0] <- &batch{queued: time.Now().Add(-time.Second), n: 1}
	fresh := &batch{n: 1}
	fresh.data[0] = 42
	s.enqueue(0, fresh)
	done := make(chan error, 1)
	go func() { done <- s.flush(w, 0) }()
	r.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != 42 || s.expired.Load() != 1 {
		t.Fatal(err, b)
	}
	s.cancel()
	<-done
	var window journal.ChannelStats
	s.metrics.batches[mainLink].Snapshot(&window, false)
	if window.QueueWait.Count != 2 || window.BatchWrite.Count != 1 {
		t.Fatal(window)
	}
}

func TestPin(t *testing.T) {
	file := filepath.Join(t.TempDir(), "peer.sha256")
	if p, err := loadPin(file); p != nil || err != nil {
		t.Fatal("missing pin")
	}
	for _, input := range []string{"", "\n", "aa", strings.Repeat("zz", 32), strings.Repeat("Af", 32) + "\n"} {
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := loadPin(file)
		switch {
		case strings.TrimSpace(input) == "":
			if p != nil || err != nil {
				t.Fatal("revoked")
			}
		case input[:2] == "Af":
			if err != nil || !bytes.Equal(p, bytes.Repeat([]byte{0xaf}, 32)) {
				t.Fatal("valid pin")
			}
		default:
			if err == nil {
				t.Fatal("malformed pin accepted")
			}
		}
	}
}

func TestOneUseToken(t *testing.T) {
	s := newSession(-1, nil, testPolicy(t), "bounded")
	defer s.cancel()
	s.ticket[3] = 9
	if s.claim([32]byte{}) {
		t.Fatal("wrong proof")
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if s.claim(s.ticket) {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal(successes.Load())
	}
}

func packet(protocol byte, incoming bool) []byte {
	p := make([]byte, 20)
	p[0], p[3], p[9] = 0x45, 20, protocol
	i := 16
	if incoming {
		i = 12
	}
	copy(p[28-i:], net.ParseIP("1.1.1.1").To4())
	copy(p[i:], net.ParseIP(peerIP).To4())
	return p
}

func TestPacketChecks(t *testing.T) {
	for _, proto := range []byte{1, 6, 17} {
		p := packet(proto, true)
		if !validFor(p, true, 0) || validFor(p, false, 0) {
			t.Fatal(proto)
		}
		for _, i := range []int{0, 3, 12, 15} {
			bad := bytes.Clone(p)
			bad[i]++
			if validFor(bad, true, 0) {
				t.Fatal(i)
			}
		}
	}
	if validFor(packet(47, true), true, 0) || validFor([]byte{}, true, 0) {
		t.Fatal("bad header")
	}
	for _, incoming := range []bool{false, true} {
		p := packet(17, incoming)
		offset := 16
		if incoming {
			offset = 12
		}
		copy(p[offset:], net.IPv4(10, 253, 243, 254).To4()) // slot 255
		if !validFor(p, incoming, 255) || validFor(p, !incoming, 255) || validFor(p, incoming, 0) {
			t.Fatalf("slot mismatch for incoming=%t", incoming)
		}
	}
}

func recv(t *testing.T, s *session, lane int, wire []byte) error {
	t.Helper()
	r, w := net.Pipe()
	defer r.Close()
	go func() { defer w.Close(); w.Write(wire[:1]); w.Write(wire[1:]) }()
	return s.receive(r, lane)
}

func TestFramingAndBinding(t *testing.T) {
	invitation := append([]byte{0, 0}, bytes.Repeat([]byte{7}, 32)...)
	udp := append([]byte{0, 20}, packet(17, true)...)
	tcp := append([]byte{0, 20}, packet(6, true)...)
	fragment := bytes.Clone(tcp)
	binary.BigEndian.PutUint16(fragment[2+6:], 1) // Non-initial TCP fragment without a TCP header.
	for _, tc := range []struct {
		lane int
		wire []byte
	}{
		{0, []byte{0, 19}}, {0, []byte{8, 0}}, {1, invitation},
		{0, append(invitation, invitation...)}, {0, append(invitation, udp...)}, {1, tcp}, {0, tcp}, {0, udp},
		{0, fragment}, {1, fragment},
	} {
		s := newSession(-1, nil, testPolicy(t), "bounded")
		if err := recv(t, s, tc.lane, tc.wire); !errors.Is(err, invalid) {
			t.Fatal(err)
		}
		s.cancel()
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	s := newSession(fds[0], nil, testPolicy(t), "bounded")
	defer s.cancel()
	for _, proto := range []byte{1, 17} {
		lane := 0
		if proto == 17 {
			lane = 1
		}
		for _, addr := range blockedIPs {
			bad := append([]byte{0, 20}, packet(proto, true)...)
			copy(bad[18:], net.ParseIP(addr).To4())
			if err := recv(t, s, lane, bad); !errors.Is(err, io.EOF) {
				t.Fatal(addr, err)
			}
		}
	}
	var p [mtu]byte
	if _, err := unix.Read(fds[1], p[:]); err != unix.EAGAIN {
		t.Fatal("forbidden packet reached TUN", err)
	}
	if err := recv(t, s, 1, udp); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if n, err := unix.Read(fds[1], p[:]); err != nil || !bytes.Equal(p[:n], udp[2:]) {
		t.Fatal("valid UDP not delivered")
	}
	if err := recv(t, s, 0, tcp[:5]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}

func TestIndependentQueues(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	s := newSession(fds[0], nil, testPolicy(t), "bounded")
	defer s.cancel()
	s.ready.Store(true)
	for range cap(s.q[0]) + 1 {
		s.enqueue(0, new(batch))
	}
	if s.drops[0].Load() != 1 {
		t.Fatal("not bounded")
	}
	done := make(chan struct{})
	go func() { defer close(done); s.dispatch() }()
	if _, err = unix.Write(fds[1], packet(17, false)); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-s.q[1]:
		if b.n != 22 || binary.BigEndian.Uint16(b.data[:]) != 20 || !bytes.Equal(b.data[2:22], packet(17, false)) {
			t.Fatal("bad UDP batch")
		}
	case <-time.After(time.Second):
		t.Fatal("UDP stalled behind TCP")
	}
	s.cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("TUN reader did not stop")
	}
}
