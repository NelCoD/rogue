package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStreamLoop(t *testing.T) {
	if os.Getenv("ROGUE_LOOP_TUN") != "1" {
		t.Skip("requires a disposable TUN, fd 3")
	}
	if err := unix.SetNonblock(3, true); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(10, 253, 240, 2)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	dev := streamDevice{linuxTun(3), uint16(l.Addr().(*net.TCPAddr).Port)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var p [mtu]byte
		for ctx.Err() == nil {
			if _, e := dev.ReadPacket(ctx, p[:], true); e != nil {
				return
			}
		}
	}()
	go func() {
		c, err := l.AcceptTCP()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	c, err := net.DialTimeout("tcp4", resourceTCP, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	body := bytes.Repeat([]byte("stream-test"), 1024)
	if _, err = c.Write(body); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, len(body))
	if _, err = io.ReadFull(c, resp); err != nil || !bytes.Equal(resp, body) {
		t.Fatal("echo mismatch", err)
	}
	cancel()
	<-done
}
