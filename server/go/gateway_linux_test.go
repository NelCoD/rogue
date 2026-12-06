package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRules(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/7", "192.168.0.1/24", "::/0", "8.8.8.8/32", "10.0.0.0/8 accept"} {
		if _, err := rules(bad, "", ""); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := rules("", "10.0.0.0/8,", ""); err == nil {
		t.Fatal("empty exclusion")
	}
	policy, err := rules("10.0.0.0/8", "10.0.2.0/24,10.0.2.1/32", "default via 10.0.0.1 dev eth0")
	if err != nil {
		t.Fatal(err)
	}
	exception := strings.Index(policy, "ip daddr 10.0.0.0/8 accept")
	for _, guard := range []string{"10.0.2.0/24 drop", "10.0.0.1/32 drop", "10.253.240.0/30 drop", "169.254.0.0/16 drop", "ct state invalid drop", "ip saddr != 10.253.240.2 drop"} {
		if ix := strings.Index(policy, guard); ix < 0 || ix >= exception {
			t.Fatal("missing or late", guard)
		}
	}
	if strings.Index(policy, "ip daddr { 10.0.0.0/8,") <= exception {
		t.Fatal("missing fallback")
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

func TestExpiredBatchDoesNotBlockFreshPackets(t *testing.T) {
	s := newSession(-1, nil, false, "adaptive")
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
	s := newSession(-1, nil, true, "bounded")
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
	copy(p[i:], net.ParseIP(peerIP).To4())
	return p
}

func TestPacketChecks(t *testing.T) {
	for _, proto := range []byte{1, 6, 17} {
		p := packet(proto, true)
		if !validPacket(p, true) || validPacket(p, false) {
			t.Fatal(proto)
		}
		for _, i := range []int{0, 3, 12, 15} {
			bad := bytes.Clone(p)
			bad[i]++
			if validPacket(bad, true) {
				t.Fatal(i)
			}
		}
	}
	if validPacket(packet(47, true), true) || validPacket([]byte{}, true) {
		t.Fatal("bad header")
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
	for _, tc := range []struct {
		lane  int
		allow bool
		wire  []byte
	}{
		{0, true, []byte{0, 19}}, {0, true, []byte{8, 0}}, {0, false, invitation}, {1, true, invitation},
		{0, true, append(invitation, invitation...)}, {0, true, append(invitation, udp...)}, {1, true, tcp},
	} {
		s := newSession(-1, nil, tc.allow, "bounded")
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
	s := newSession(fds[0], nil, true, "bounded")
	defer s.cancel()
	if !errors.Is(recv(t, s, 0, append(udp, invitation...)), invalid) {
		t.Fatal("late invitation")
	}
	var p [mtu]byte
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
	s := newSession(fds[0], nil, true, "bounded")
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
