package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDestination(t *testing.T) {
	for input, want := range map[string]string{
		"192.0.2.1:4433": "192.0.2.1:4433", "2001:db8::1:4433": "[2001:db8::1]:4433",
		"[2001:db8::1]:4433": "[2001:db8::1]:4433", "host:80": "", "": "", "0.0.0.0:80": "", "1.2.3.4:0": "", "[::]:4433": "",
	} {
		got, err := destination(input)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q => %q, %v", input, got, err)
		}
	}
}

func listenLocal(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if err = l.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return l
}

func localPair(t *testing.T, ln *net.TCPListener) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	c, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	a, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	for _, s := range []*net.TCPConn{a, c} {
		if err := s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return c, a
}

func TestProfile(t *testing.T) {
	l := listenLocal(t)
	for range 2 {
		out, in := localPair(t, l)
		for _, c := range []*net.TCPConn{in, out} {
			if err := profile(c); err != nil {
				t.Fatal(err)
			}
			if err := control(c, func(fd int) error {
				cc, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
				if err != nil || cc != "bbr" {
					t.Errorf("CC %q: %v", cc, err)
				}
				for k, want := range map[int]int{unix.TCP_NODELAY: 1, unix.TCP_NOTSENT_LOWAT: 32768} {
					n, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, k)
					if err != nil || n != want {
						t.Errorf("%d: %d != %d (%v)", k, n, want, err)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		for _, sample := range []struct {
			before, after int
			ready         bool
		}{{64, 64, false}, {384, 512, true}} {
			if err := control(in, func(fd int) error {
				return unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, sample.before<<10)
			}); err != nil {
				t.Fatal(err)
			}
			if ready, err := primeWindow(in); err != nil || ready != sample.ready {
				t.Fatalf("window: %t %v", ready, err)
			}
			if err := control(in, func(fd int) error {
				n, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
				if n != sample.after<<10 {
					t.Errorf("clamp %d", n)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestReconnectAndHalfClose(t *testing.T) {
	ln, de := listenLocal(t), listenLocal(t)
	data := bytes.Repeat([]byte("abcd"), 65536)
	for range 2 {
		c, relay := localPair(t, ln)
		done := make(chan struct{})
		go func() { defer close(done); forward(relay, de.Addr().String()) }()
		target, err := de.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { target.Close() })
		target.SetDeadline(time.Now().Add(5 * time.Second))
		for _, pair := range [][2]*net.TCPConn{{c, target}, {target, c}} {
			if _, err := pair[0].Write(data); err != nil {
				t.Fatal(err)
			}
			if err := pair[0].CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(pair[1])
			if err != nil || !bytes.Equal(data, got) {
				t.Fatalf("got %d bytes: %v", len(got), err)
			}
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("relay still active")
		}
	}
}
