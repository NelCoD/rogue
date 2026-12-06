package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"
)

type receiveStream struct {
	net.Conn
	src     io.Reader
	armed   bool
	changes int
}

func (c *receiveStream) Read(p []byte) (int, error) {
	return c.src.Read(p)
}

func (c *receiveStream) SetReadDeadline(t time.Time) error {
	c.armed = !t.IsZero()
	c.changes++
	return nil
}

type packetSink struct {
	packetDevice
	count   int
	save    bool
	packets [][]byte
}

func (s *packetSink) WritePacket(p []byte) error {
	s.count++
	if s.save {
		s.packets = append(s.packets, bytes.Clone(p))
	}
	return nil
}

func TestReceiveBoundaries(t *testing.T) {
	var wire []byte
	for i := 0; i < 40; i++ {
		p := packet(mtu, i == 12)
		p[20] = byte(i)
		wire = append(wire, frame(p)...)
	}
	for _, fragmented := range []bool{false, true} {
		c := &receiveStream{src: bytes.NewReader(wire)}
		if fragmented {
			c.src = iotest.OneByteReader(c.src)
		}
		sink := &packetSink{save: true}
		if err := receivePackets(c, sink); err != io.EOF || c.armed || sink.count != 39 {
			t.Fatalf("end: %v, deadline %v, packets %d", err, c.armed, sink.count)
		}
		for i, p := range sink.packets {
			want := i
			if i >= 12 {
				want++
			}
			if p[20] != byte(want) {
				t.Fatal("reordered or malformed packet")
			}
		}
		if fragmented && c.changes != 80 {
			t.Fatal("missing partial-frame bound", c.changes)
		}
	}
	for _, bad := range [][]byte{{0}, {0, 19}, {5, 121}, {0, 20, 1}} {
		c := &receiveStream{src: bytes.NewReader(bad)}
		sink := new(packetSink)
		if err := receivePackets(c, sink); err == nil || err == io.EOF || sink.count != 0 {
			t.Fatal("invalid frame", err)
		}
	}
}

func TestReceiveReadyBatchWithoutDeadlines(t *testing.T) {
	data := bytes.Repeat(frame(packet(mtu, false)), 8)
	c := &receiveStream{src: bytes.NewReader(data)}
	sink := new(packetSink)
	if err := receivePackets(c, sink); err != io.EOF || c.changes != 0 || sink.count != 8 {
		t.Fatalf("end: %v, deadline changes %d, packets %d", err, c.changes, sink.count)
	}
}

// Present eight ready frames per read, as a TLS read can do on a busy tunnel.
type batchSource struct {
	batch             []byte
	remaining, offset int
}

func (s *batchSource) Read(p []byte) (int, error) {
	if s.remaining == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.batch[s.offset:])
	s.offset += n
	if s.offset == len(s.batch) {
		s.remaining--
		s.offset = 0
	}
	return n, nil
}

func BenchmarkReceiveBatch(b *testing.B) {
	data := bytes.Repeat(frame(packet(mtu, false)), 8)
	c := &receiveStream{src: &batchSource{batch: data, remaining: b.N}}
	sink := new(packetSink)
	b.SetBytes(8 * mtu)
	b.ReportAllocs()
	b.ResetTimer()
	err := receivePackets(c, sink)
	if !errors.Is(err, io.EOF) || sink.count != b.N*8 {
		b.Fatal(err, sink.count)
	}
}
