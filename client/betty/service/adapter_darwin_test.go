package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/betty/service/internal/macnet"
	"rogue.local/core"
)

// Exercise descriptor passing and utun's four-byte header without touching the
// host routing table. A datagram socket preserves the same packet boundaries.
func testMacDevice(t *testing.T) (*macDevice, int) {
	t.Helper()
	dev, fd, _ := testMacPair(t)
	return dev, fd
}

func testControl(t *testing.T) (*net.UnixConn, *net.UnixConn) {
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
	return stream(control[0]), stream(control[1])
}

func TestMacDaemonHandshake(t *testing.T) {
	for _, test := range []struct {
		hello, result byte
		want          error
	}{
		{macnet.Denied, 0, errHelperDenied},
		{macnet.Busy, 0, errHelperBusy},
		{macnet.Authorized, macnet.Failed, errHelperConfig},
		{macnet.Authorized, macnet.Resumed, nil},
	} {
		host, helper := testControl(t)
		host.SetDeadline(time.Now().Add(2 * time.Second))
		helper.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := helper.Write([]byte{test.hello, test.result}); err != nil {
			t.Fatal(err)
		}
		cfg := macnet.Config{Resume: "utun5", Slot: 73}
		if _, err := exchangeDevice(host, cfg); err != test.want {
			t.Fatal(err, test.want)
		}
		host.CloseWrite()
		data, err := io.ReadAll(helper)
		if err != nil {
			t.Fatal(err)
		}
		if test.hello == macnet.Authorized {
			var got macnet.Config
			if json.Unmarshal(data, &got) != nil || got != cfg {
				t.Fatal("wrong recovery data")
			}
		} else if len(data) != 0 {
			t.Fatal("settings sent before authorization")
		}
	}
}

func TestMacRejectUnexpectedDescriptor(t *testing.T) {
	host, helper := testControl(t)
	var pipe [2]int
	if err := unix.Pipe(pipe[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	_, _, err := helper.WriteMsgUnix([]byte{macnet.Failed}, unix.UnixRights(pipe[1]), nil)
	unix.Close(pipe[1])
	if err != nil {
		t.Fatal(err)
	}
	if file, err := receiveInterface(host); file != nil || err == nil {
		t.Fatal("accepted a descriptor in a failure response")
	}
	if err := unix.SetNonblock(pipe[0], true); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := unix.Read(pipe[0], b[:]); n != 0 || err != nil {
		t.Fatal("descriptor survived a rejected response", err)
	}
}

func testMacPair(t *testing.T) (*macDevice, int, *net.UnixConn) {
	t.Helper()
	host, helper := testControl(t)
	packets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(packets[1]) })
	cfg := macnet.Config{Slot: 73}
	host.SetDeadline(time.Now().Add(3 * time.Second))
	sent := make(chan error, 1)
	go func() {
		defer unix.Close(packets[0])
		if _, err := helper.Write([]byte{macnet.Authorized}); err != nil {
			sent <- err
			return
		}
		var request macnet.Config
		if err := json.NewDecoder(helper).Decode(&request); err != nil {
			sent <- err
			return
		}
		if request != cfg {
			t.Error("wrong initial configuration")
		}
		_, _, err := helper.WriteMsgUnix([]byte{macnet.Ready}, unix.UnixRights(packets[0]), nil)
		sent <- err
	}()
	f, err := exchangeDevice(host, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	host.SetDeadline(time.Time{})
	// Like the installed helper, signal completion after the host closes its end.
	go func() {
		io.Copy(io.Discard, helper)
		helper.Close()
	}()
	dev := &macDevice{file: f, control: host, addr: core.Tunnel(73).Addr().As4(), packets: make(chan []byte, 2), closed: make(chan struct{}), stopped: make(chan struct{})}
	go dev.read()
	return dev, packets[1], helper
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
