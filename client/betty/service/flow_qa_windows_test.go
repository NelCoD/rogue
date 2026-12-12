package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wintun"

	"rogue.local/core"
)

type qaTrace struct {
	ring
	events atomic.Int32
}

func (d *qaTrace) trace(side string, p []byte) {
	if len(p) < 40 || p[9] != 6 || p[33]&0x06 == 0 || d.events.Add(1) > 12 {
		return
	}
	fmt.Printf("QA %s TCP %s:%d -> %s:%d flags=%02x IP=%04x TCP=%04x\n", side, net.IP(p[12:16]),
		binary.BigEndian.Uint16(p[20:]), net.IP(p[16:20]), binary.BigEndian.Uint16(p[22:]), p[33],
		qaSum(p[:20], 0), qaSum(p[20:], uint32(^qaSum(p[12:20], 0))+6+uint32(len(p)-20)))
}

func qaSum(p []byte, sum uint32) uint16 {
	for len(p) > 1 {
		sum += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) > 0 {
		sum += uint32(p[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func (d *qaTrace) ReadPacket(ctx context.Context, p []byte, wait bool) (int, error) {
	n, err := d.ring.ReadPacket(ctx, p, wait)
	if n > 0 {
		d.trace("out", p[:n])
	}
	return n, err
}

func (d *qaTrace) WritePacket(p []byte) error {
	d.trace("in", p)
	return d.ring.WritePacket(p)
}

// This is never run on the developer host. The serial console also verifies
// the QEMU manufacturer before exposing the disposable test medium.
func TestFlowWintunQA(t *testing.T) {
	path := os.Getenv("ROGUE_FLOW_QA_PROFILE")
	if path == "" {
		t.Skip("requires isolated Windows QA VM")
	}
	host, err := os.Hostname()
	if err != nil || !strings.EqualFold(host, "ROGUE-QA") {
		t.Fatal("unexpected host")
	}
	id, err := core.LoadImport(path)
	if err != nil {
		t.Fatal(err)
	}
	if id.Endpoint.String() != "10.245.3.2" || id.Port != 4433 || id.Subnet.String() != "10.245.3.8/29" {
		t.Fatal("wrong lab scope")
	}
	if os.Getenv("BETTY_MSI_QA") == "1" {
		clear(id.PrivateKey)
		runBettyQA(t, path)
		return
	}
	cfg, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := wintun.CreateAdapter("Betty Flow QA", "Betty", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	session, err := dev.StartSession(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	defer session.End()
	if err = configure(dev, core.Device, netip.Addr{}, []netip.Prefix{id.Subnet}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- core.Relay(ctx, &qaTrace{ring: ring{session, new(core.Metrics)}}, "10.245.3.2:4433", cfg, func() error {
			close(ready)
			return nil
		})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			t.Log("relay stopped", err)
		case <-time.After(5 * time.Second):
			t.Error("relay shutdown timeout")
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	verifyFlowTraffic(t)
}

func verifyFlowTraffic(t *testing.T) {
	udp, err := net.DialTimeout("udp4", "10.245.3.10:12000", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	source := []byte{10, 245, 3, 2}
	ping := func() error {
		p := make([]byte, 512)
		rand.Read(p)
		udp.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e := udp.Write(p); e != nil {
			return e
		}
		reply := make([]byte, len(p)+5)
		n, e := udp.Read(reply)
		if e != nil {
			return e
		}
		if !bytes.Equal(reply[:n], append(source, p...)) {
			return fmt.Errorf("incorrect UDP data or NAT")
		}
		return nil
	}
	if err = ping(); err != nil {
		t.Fatal(err)
	}
	t.Log("UDP verified through Wintun")
	var flows [2]net.Conn
	for i, dst := range []string{"10.245.3.10:11000", "10.245.3.11:11001"} {
		c, e := net.DialTimeout("tcp4", dst, 7*time.Second)
		if e != nil {
			t.Fatalf("flow %d: %v", i, e)
		}
		defer c.Close()
		if c.LocalAddr().(*net.TCPAddr).IP.String() != "10.253.240.2" {
			t.Fatal("wrong source")
		}
		flows[i] = c
	}
	for i := range 4 {
		for _, c := range flows {
			c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := make([]byte, 65536)
			rand.Read(msg)
			binary.BigEndian.PutUint32(msg, uint32(i))
			if _, e := c.Write(msg); e != nil {
				t.Fatal(e)
			}
			reply := make([]byte, len(msg)+4)
			if _, e := io.ReadFull(c, reply); e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(reply, append(source, msg...)) {
				t.Fatal("bad TCP data or egress")
			}
		}
		if err = ping(); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("verified 2 concurrent TCP sockets, 524288 bytes each direction, 5 UDP echoes")
	time.Sleep(1500 * time.Millisecond)
}
