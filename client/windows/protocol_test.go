package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/iotest"
	"time"
)

func packet(size int, outbound bool) []byte {
	p := make([]byte, size)
	p[0], p[9] = 0x45, 17
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	offset := 16
	if outbound {
		offset = 12
	}
	copy(p[offset:], device.Addr().AsSlice())
	return p
}
func frame(p []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...) }

func TestWireStream(t *testing.T) {
	if len(greeting) != 12 {
		t.Fatal("wrong greeting length")
	}
	var buf [mtu]byte
	for _, chunked := range []bool{false, true} {
		a, b := packet(20, false), packet(mtu, false)
		wire := append([]byte(greeting), frame(a)...)
		wire = append(wire, frame(b)...)
		var reader io.Reader = bytes.NewReader(wire)
		if chunked {
			reader = iotest.OneByteReader(reader)
		}
		if err := readGreeting(reader); err != nil {
			t.Fatal(err)
		}
		for _, want := range [][]byte{a, b} {
			p, err := readFrame(reader, buf[:])
			if err != nil || !bytes.Equal(p, want) || !validPacket(p, false) {
				t.Fatal("frame mismatch", err)
			}
		}
		if _, err := readFrame(reader, buf[:]); err != io.EOF {
			t.Fatal(err)
		}
	}
	for i := 0; i < len(greeting); i++ {
		if readGreeting(bytes.NewBufferString(greeting[:i])) == nil {
			t.Fatal("partial admission")
		}
	}
	if readGreeting(bytes.NewBufferString("ROGUE-TUN-1\r\n")) == nil {
		t.Fatal("accepted CRLF")
	}
	for _, data := range [][]byte{{0}, {0, 19}, {5, 121}, {0, 20, 1}, {255, 255}} {
		if _, err := readFrame(bytes.NewReader(data), buf[:]); err == nil {
			t.Fatal("bad frame")
		}
	}
}

func TestGatewayPacketPolicy(t *testing.T) {
	for _, out := range []bool{true, false} {
		p := packet(mtu, out)
		if !validPacket(p, out) || validPacket(p, !out) {
			t.Fatal("device address direction")
		}
		for _, proto := range []byte{1, 6, 17} {
			p[9] = proto
			if !validPacket(p, out) {
				t.Fatal("protocol")
			}
		}
		p[6] = 0x20 // Server permits IPv4 fragments.
		if !validPacket(p, out) {
			t.Fatal("fragment")
		}
		for _, change := range []struct {
			offset int
			value  byte
		}{{0, 0x46}, {0, 0x60}, {9, 2}, {2, 0}} {
			b := bytes.Clone(p)
			b[change.offset] = change.value
			if validPacket(b, out) {
				t.Fatal("malformed IP accepted")
			}
		}
		if validPacket(p[:19], out) || validPacket(append(p, 0), out) {
			t.Fatal("size")
		}
	}
}

type queued struct{ packets [][]byte }

func (q *queued) ReadPacket(_ context.Context, b []byte, wait bool) (int, error) {
	if len(q.packets) == 0 {
		if wait {
			return 0, io.EOF
		}
		return 0, nil
	}
	n := copy(b, q.packets[0])
	q.packets = q.packets[1:]
	return n, nil
}
func (*queued) WritePacket([]byte) error { return errors.New("unexpected write") }

type recorder struct {
	net.Conn
	writes [][]byte
}

func (r *recorder) SetWriteDeadline(time.Time) error { return nil }
func (r *recorder) Write(b []byte) (int, error) {
	r.writes = append(r.writes, bytes.Clone(b))
	return len(b), nil
}

func TestImmediateOrderedBatches(t *testing.T) {
	for _, n := range []int{1, 8, 9} {
		q := new(queued)
		c := new(recorder)
		var wire []byte
		for i := 0; i < n; i++ {
			p := packet(32, true)
			p[20] = byte(i)
			q.packets = append(q.packets, p)
			wire = append(wire, frame(p)...)
		}
		if err := sendPackets(context.Background(), q, c); err != io.EOF {
			t.Fatal(err)
		}
		if len(c.writes) != (n+7)/8 || !bytes.Equal(wire, bytes.Join(c.writes, nil)) {
			t.Fatal("batch or ordering")
		}
	}
}

func TestFullRoutesKeepOnlyEndpoint(t *testing.T) {
	for _, input := range []string{"0.0.0.0", "203.0.113.42", "10.253.240.4", "255.255.255.255"} {
		ip := netip.MustParseAddr(input)
		routes := fullRoutes(ip)
		var count uint64
		for i, r := range routes {
			if r.Contains(ip) {
				t.Fatal("endpoint loop")
			}
			for _, other := range routes[:i] {
				if r.Overlaps(other) {
					t.Fatal("overlap")
				}
			}
			count += uint64(1) << (32 - r.Bits())
		}
		if count != 1<<32-1 {
			t.Fatal("route gap")
		}
	}
}

func TestProfileDefaultsAndConflicts(t *testing.T) {
	p := settings{Endpoint: netip.MustParseAddr("203.0.113.42"), Subnet: netip.MustParsePrefix("10.77.0.0/24"), DNS: netip.MustParseAddr("1.1.1.1")}
	if err := p.validate(); err != nil || p.Port != 4433 || p.ServerName != p.Endpoint.String() {
		t.Fatal("defaults", err)
	}
	for _, cidr := range []string{"0.0.0.0/0", "10.253.0.0/16", "10.77.0.9/24", "::/0"} {
		bad := p
		bad.Subnet = netip.MustParsePrefix(cidr)
		if bad.validate() == nil {
			t.Fatal(cidr)
		}
	}
}
