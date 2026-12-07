// Used only by the temporary Go overlays of the isolated Linux TUN bench.
// Wrap a complete UDP batch after admission. The inner frame parser, tunnel
// MTU and authentication are unchanged. No timer waits to collect traffic.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	labMaxBatch = 8 * (1400 + 2)
	labMaxPad   = 15
	labSmall    = 512
	labTag      = 0x8000
)

var errLabBatch = errors.New("invalid laboratory UDP batch")

// One independent reader and writer, as on the existing datagram channel.
type labUDPConn struct {
	net.Conn
	in      [labMaxBatch + labMaxPad]byte
	out     [3 + labMaxBatch + labMaxPad]byte
	pending []byte
}

func (c *labUDPConn) Write(p []byte) (int, error) {
	if len(p) == 0 || len(p) > labMaxBatch {
		return 0, errLabBatch
	}
	pad := 0
	if len(p) <= labSmall {
		var sample [1]byte
		rand.Read(sample[:])
		pad = int(sample[0]) & labMaxPad
	}
	size := 3 + len(p) + pad
	binary.BigEndian.PutUint16(c.out[:2], uint16(len(p))|labTag)
	c.out[2] = byte(pad)
	copy(c.out[3:], p)
	clear(c.out[3+len(p) : size])
	n, err := c.Conn.Write(c.out[:size])
	if err != nil {
		return 0, err
	}
	if n != size {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *labUDPConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		var header [3]byte
		// Idle is allowed. Bound the wait after the first byte of a batch.
		if _, err := io.ReadFull(c.Conn, header[:1]); err != nil {
			return 0, err
		}
		if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(c.Conn, header[1:]); err != nil {
			return 0, err
		}
		marked := binary.BigEndian.Uint16(header[:2])
		n, pad := int(marked&^labTag), int(header[2])
		if marked&labTag == 0 || n == 0 || n > labMaxBatch || pad > labMaxPad || (n > labSmall && pad != 0) {
			return 0, errLabBatch
		}
		if _, err := io.ReadFull(c.Conn, c.in[:n+pad]); err != nil {
			return 0, err
		}
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			return 0, err
		}
		c.pending = c.in[:n]
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
