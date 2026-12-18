package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/core"
	"rogue.local/sshtransport"
)

func TestAndroidTerminalProblems(t *testing.T) {
	cert := &tls.CertificateVerificationError{Err: errors.New("private.gateway.test")}
	for _, cause := range []error{cert, sshtransport.ErrHostKey, sshtransport.ErrConfig, core.ErrNotAdmitted,
		core.ErrIncompatibleGateway, errProtect, errTun} {
		msg := terminalAndroidProblem(core.RelayFailure("main", "connect", cause))
		if msg == "" || strings.Contains(msg, "private.gateway.test") {
			t.Fatalf("unsafe or retryable terminal error %T", cause)
		}
	}
	for _, cause := range []error{context.DeadlineExceeded, core.ErrGatewayUnavailable} {
		if terminalAndroidProblem(core.RelayFailure("main", "connect", cause)) != "" {
			t.Fatal("temporary outage disabled recovery")
		}
	}
}

// The TUN must survive a relay retry and wake up on cancellation even if no
// further packet arrives. Use a datagram pair so no VPN privileges are needed.
func TestAndroidPacketDevice(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	addr := core.Tunnel(73).Addr().As4()
	for range 2 {
		d, err := newAndroidTun(pair[0], addr)
		if err != nil {
			t.Fatal(err)
		}
		if d.PacketAddress() != addr {
			t.Fatal("wrong tunnel address")
		}
		var out [core.MTU]byte
		if n, err := d.ReadPacket(t.Context(), out[:], false); n != 0 || err != nil {
			t.Fatal(n, err)
		}
		packet := []byte{0x45, 1, 2, 3, 4}
		if _, err := unix.Write(pair[1], packet); err != nil {
			t.Fatal(err)
		}
		n, err := d.ReadPacket(t.Context(), out[:], true)
		if err != nil || !bytes.Equal(out[:n], packet) {
			t.Fatal(n, err)
		}
		if err := d.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		n, err = unix.Read(pair[1], out[:])
		if err != nil || !bytes.Equal(out[:n], packet) {
			t.Fatal(n, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		done := make(chan error, 1)
		go func() { _, err := d.ReadPacket(ctx, out[:], true); done <- err }()
		select {
		case err := <-done:
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("cancellation did not wake the idle TUN")
		}
		d.close()
	}
}

func TestAndroidSessionOwnership(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	id := &core.Identity{PrivateKey: []byte{1, 2, 3}}
	a := &androidSession{token: 5, ctx: ctx, cancel: cancel, identity: id}
	mobile.current = a
	t.Cleanup(func() { mobile.current = nil; mobile.problem = "" })
	s := &installation{}
	if r := s.command("status", ""); !r.Running || r.State != "loading" {
		t.Fatal("premature admission")
	}
	cancelSession(4, true)
	if ctx.Err() != nil || mobile.problem != "" {
		t.Fatal("old service cancelled a newer request")
	}
	a.started = true
	a.online = true
	if s.command("status", "").State != "on" {
		t.Fatal("missing admission")
	}
	cancelSession(5, false)
	if r := s.command("status", ""); !r.Running || r.State == "on" || ctx.Err() == nil {
		t.Fatal("worker still owns the TUN during shutdown")
	}
}

func TestAndroidCancelledBeforeEstablish(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	id := &core.Identity{PrivateKey: []byte{1, 2, 3}}
	mobile.current = &androidSession{token: 7, ctx: ctx, cancel: cancel, identity: id}
	t.Cleanup(func() { mobile.current = nil; mobile.problem = "" })
	cancelSession(7, true)
	if mobile.current != nil || ctx.Err() == nil || mobile.problem == "" || !bytes.Equal(id.PrivateKey, []byte{0, 0, 0}) {
		t.Fatal("failed start retained a session or secrets")
	}
}
