package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rogue.local/core"
)

// tests/acceptance/flows_qa.py mounts an ephemeral identity and passes a TUN
// with three /32 routes inside an internal network with no default route.
func TestStreamLoop(t *testing.T) {
	if os.Getenv("ROGUE_LOOP_TUN") != "1" {
		t.Skip("requires disposable flow fixtures and TUN fd 3")
	}
	if err := unix.SetNonblock(3, true); err != nil {
		t.Fatal(err)
	}
	id, err := core.LoadImport("/peer/traffic.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- core.Relay(ctx, linuxTun(3), net.JoinHostPort(id.Endpoint.String(), "4433"), cfg, func() error {
			close(ready)
			return nil
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("relay did not join its flows")
		}
	}()
	const first = "93.184.216.202"
	const second = "93.184.216.201"
	const blocked = "93.184.216.203"
	dial := func(ip string, port, source int) (*net.TCPConn, error) {
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(core.Device.Addr().String()), Port: source}}
		if source != 0 {
			d.Control = func(_, _ string, raw syscall.RawConn) error {
				var sockErr error
				if err := raw.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) }); err != nil {
					return err
				}
				return sockErr
			}
		}
		c, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("%s:%d", ip, port))
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c.(*net.TCPConn), nil
	}
	connect := func(ip string, port, source int) *net.TCPConn {
		c, err := dial(ip, port, source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	echo := func(c *net.TCPConn) {
		c.SetDeadline(time.Now().Add(4 * time.Second))
		msg := make([]byte, 32)
		rand.Read(msg)
		if _, err := c.Write(append([]byte{'E'}, msg...)); err != nil {
			t.Fatal(err)
		}
		remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
		want := append(remote.Addr().AsSlice(), binary.BigEndian.AppendUint16(nil, remote.Port())...)
		want = append(want, msg...)
		reply := make([]byte, len(want))
		if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, want) {
			t.Fatalf("wrong response for %s: %x %v", remote, reply, err)
		}
	}
	conns := make([]*net.TCPConn, core.MaxFlows)
	for i := range conns {
		source := 0
		if i < 3 {
			source = 39123
		}
		ip := []string{first, second, first, second}[i%4]
		port := 11000 + (i/2)%2
		conns[i] = connect(ip, port, source)
		echo(conns[i])
	}
	// With all application slots in use, pairing UDP still needs a reserved slot.
	udp, err := net.DialTimeout("udp4", first+":12000", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ping := func() {
		udp.SetDeadline(time.Now().Add(3 * time.Second))
		msg := make([]byte, 64)
		rand.Read(msg)
		if _, err := udp.Write(msg); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 68)
		if n, err := udp.Read(reply); err != nil || n != len(reply) || !bytes.Equal(reply, append(id.Endpoint.AsSlice(), msg...)) {
			t.Fatal("UDP or NAT", n, err)
		}
	}
	ping()
	if c, err := dial(first, 11000, 0); err == nil {
		c.Close()
		t.Fatal("accepted excess flow")
	} else if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal("expected immediate reset", err)
	}
	for _, c := range conns {
		echo(c)
	}
	// Wait for the remote FIN. A local Close alone only queues a FIN and
	// leaves the reverse half (and its slot) active until the peer responds.
	for _, c := range conns[1:] {
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range conns[1:] {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("drain", err)
		}
		c.Close()
	}
	t.Logf("%d concurrent flows, three tuples sharing a source port, overflow RST and UDP at capacity", core.MaxFlows)
	c := connect(second, 53, 0)
	query := []byte{0, 28, 0x42, 0x17, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'r', 'o', 'g', 'u', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	if _, err = c.Write(query); err != nil {
		t.Fatal(err)
	}
	if err = c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(c)
	want := append(bytes.Clone(query), 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 93, 184, 216, 202)
	want[1], want[4], want[5], want[9] = 44, 0x81, 0x80, 1
	if err != nil || !bytes.Equal(want, answer) {
		t.Fatalf("DNS after FIN: %x %v", answer, err)
	}
	c.Close()
	c = connect(first, 11001, 0)
	if _, err = c.Write([]byte("F")); err != nil {
		t.Fatal(err)
	}
	if reply, err := io.ReadAll(c); err != nil || string(reply) != "FIN" {
		t.Fatal("server half-close", reply, err)
	}
	if _, err = c.Write([]byte("after-fin")); err != nil {
		t.Fatal(err)
	}
	c.CloseWrite()
	c.Close()
	t.Log("DNS over TCP, client FIN and server FIN with continued upload")
	reset := func(c *net.TCPConn) {
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatal("expected RST", err)
		}
		c.Close()
	}
	c = connect(first, 11000, 0)
	c.Write([]byte("R"))
	reset(c)
	c = connect(second, 11001, 39124)
	echo(c)
	c.SetLinger(0)
	c.Close()
	time.Sleep(100 * time.Millisecond)
	c = connect(second, 11001, 39124)
	echo(c)
	reset(connect(blocked, 11000, 0))
	bad, err := net.DialTimeout("udp4", blocked+":12000", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	bad.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := bad.Write([]byte("forbidden")); err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Read(make([]byte, 64)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("forbidden UDP", err)
	}
	echo(conns[0])
	ping()
	t.Log("RST in both directions, tuple reuse, denied TCP and UDP, active streams at cancellation")
}
