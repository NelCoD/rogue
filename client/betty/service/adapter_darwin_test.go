package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/core"
)

// Exercise descriptor passing and utun's four-byte header without touching the
// host routing table. A datagram socket preserves the same packet boundaries.
func testMacDevice(t *testing.T) (*macDevice, int) {
	t.Helper()
	control, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	stream := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "control")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	host, helper := stream(control[0]), stream(control[1])
	packets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(packets[1]) })
	_, _, err = helper.WriteMsgUnix([]byte{1}, unix.UnixRights(packets[0]), nil)
	unix.Close(packets[0])
	if err != nil {
		t.Fatal(err)
	}
	f, err := receiveInterface(host)
	if err != nil {
		t.Fatal(err)
	}
	// Like the installed helper, signal completion after the host closes its end.
	go func() {
		io.Copy(io.Discard, helper)
		helper.Close()
	}()
	dev := &macDevice{file: f, control: host, addr: core.Tunnel(73).Addr().As4(), packets: make(chan []byte, 2), closed: make(chan struct{}), stopped: make(chan struct{})}
	go dev.read()
	return dev, packets[1]
}

func TestMacPacketDevice(t *testing.T) {
	dev, peer := testMacDevice(t)
	defer dev.close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	p := make([]byte, 20)
	p[0] = 0x45
	var buffer [core.MTU]byte
	if n, err := dev.ReadPacket(ctx, buffer[:], false); n != 0 || err != nil {
		t.Fatalf("empty batch: %d %v", n, err)
	}
	frame := make([]byte, len(p)+4)
	copy(frame[4:], p)
	for _, family := range []uint32{unix.AF_INET6, unix.AF_INET} {
		binary.BigEndian.PutUint32(frame[:4], family)
		if _, err := unix.Write(peer, frame); err != nil {
			t.Fatal(err)
		}
	}
	n, err := dev.ReadPacket(ctx, buffer[:], true)
	if err != nil || !bytes.Equal(buffer[:n], p) {
		t.Fatalf("utun read: %d %v", n, err)
	}
	if n, err = dev.ReadPacket(ctx, buffer[:], false); n != 0 || err != nil {
		t.Fatal("unexpected second packet")
	}
	if err = dev.WritePacket(p); err != nil {
		t.Fatal(err)
	}
	n, err = unix.Read(peer, buffer[:])
	if err != nil || !bytes.Equal(buffer[:n], frame) {
		t.Fatal("wrong utun family or payload", err)
	}
	cancel()
	if _, err = dev.ReadPacket(ctx, buffer[:], true); err != context.Canceled {
		t.Fatal("read cancellation", err)
	}
}
