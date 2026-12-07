package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type memoryConn struct {
	net.Conn
	bytes.Buffer
	timed bool
}

func (c *memoryConn) SetReadDeadline(d time.Time) error {
	c.timed = !d.IsZero()
	return nil
}
func (c *memoryConn) Read(p []byte) (int, error) {
	// Fragment both the batch header and the payload.
	return c.Buffer.Read(p[:min(1, len(p))])
}
func (c *memoryConn) Write(p []byte) (int, error) { return c.Buffer.Write(p) }

func TestBatches(t *testing.T) {
	wire := new(memoryConn)
	link := &labUDPConn{Conn: wire}
	var expected []byte
	for _, n := range []int{22, 62, 126, labSmall, labSmall + 1, 1402, labMaxBatch} {
		input := bytes.Repeat([]byte{byte(n)}, n)
		expected = append(expected, input...)
		before := wire.Len()
		written, err := link.Write(input)
		extra := wire.Len() - before - n
		if err != nil || written != n || extra < 3 || extra > 3+labMaxPad || (n > labSmall && extra != 3) {
			t.Fatalf("bad length %d, overhead %d, err %v", n, extra, err)
		}
	}
	var got bytes.Buffer
	buf := make([]byte, 17)
	for got.Len() < len(expected) {
		n, err := link.Read(buf)
		if err != nil || n == 0 || wire.timed {
			t.Fatal("partial read or missed deadline reset", err)
		}
		got.Write(buf[:n])
	}
	if !bytes.Equal(got.Bytes(), expected) || wire.Len() != 0 {
		t.Fatal("stream changed")
	}
}

func TestMalformed(t *testing.T) {
	for _, raw := range [][]byte{{0, 24, 0}, {128, 0, 0}, {255, 255, 0}, {128, 22, 16}, {130, 1, 1}} {
		wire := new(memoryConn)
		wire.Write(raw)
		link := &labUDPConn{Conn: wire}
		if n, err := link.Read(make([]byte, 37)); n != 0 || !errors.Is(err, errLabBatch) {
			t.Fatalf("bad header accepted %v", raw)
		}
	}
	for _, raw := range [][]byte{{128}, {128, 4}, {128, 4, 2, 1, 2, 3, 4}} {
		wire := new(memoryConn)
		wire.Write(raw)
		link := &labUDPConn{Conn: wire}
		if _, err := link.Read(make([]byte, 2)); !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			t.Fatalf("accepted truncated batch %v", raw)
		}
	}
	link := new(labUDPConn)
	for _, size := range []int{0, labMaxBatch + 1} {
		if _, err := link.Write(make([]byte, size)); !errors.Is(err, errLabBatch) {
			t.Fatal("accepted invalid length")
		}
	}
}
