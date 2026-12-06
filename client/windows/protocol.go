package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const mtu = 1400
const greeting = "ROGUE-TUN-1\n"

var errNotAdmitted = errors.New("gateway did not admit device")

var device = netip.MustParsePrefix("10.253.240.2/30")

func clientTLS(name string, ca, cert, key []byte) (*tls.Config, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("profile CA is not a PEM certificate")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid or mismatched device certificate and key")
	}
	return &tls.Config{ServerName: name, RootCAs: roots, Certificates: []tls.Certificate{pair},
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, nil
}

// The server checks its enrolled fingerprint AFTER the TLS handshake.
func dialGateway(ctx context.Context, address string, config *tls.Config) (*tls.Conn, error) {
	dial := net.Dialer{Timeout: 8 * time.Second, KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}
	raw, err := dial.DialContext(ctx, "tcp4", address)
	if err != nil {
		return nil, fmt.Errorf("TCP connect: %w", err)
	}
	c := tls.Client(raw, config)
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	// HandshakeContext stops watching ctx after TLS completes. Keep the
	// admission read interruptible during a disconnect or route change.
	stopCancel := context.AfterFunc(ctx, func() { raw.Close() })
	if err = c.HandshakeContext(ctx); err == nil {
		err = readGreeting(c)
		if err != nil {
			err = fmt.Errorf("%w: %w", errNotAdmitted, err)
		}
	}
	if !stopCancel() {
		return nil, ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return c, nil
}

func readGreeting(r io.Reader) error {
	var hello [len(greeting)]byte
	if _, err := io.ReadFull(r, hello[:]); err != nil {
		return err
	}
	if string(hello[:]) != greeting {
		return errors.New("wrong gateway greeting")
	}
	return nil
}

func validPacket(packet []byte, outbound bool) bool {
	if len(packet) < 20 || len(packet) > mtu || packet[0] != 0x45 ||
		int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	switch packet[9] {
	case 1, 6, 17:
	default:
		return false
	}
	offset := 16
	if outbound {
		offset = 12
	}
	addr := device.Addr().As4()
	return bytes.Equal(packet[offset:offset+4], addr[:])
}

func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size < 20 || size > mtu {
		return nil, errors.New("invalid frame size")
	}
	p := buf[:size]
	_, err := io.ReadFull(r, p)
	return p, err
}

// ReadPacket waits only when wait is true. An empty nonblocking read ends a batch.
type packetDevice interface {
	ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error)
	WritePacket([]byte) error
}

func sendPackets(ctx context.Context, dev packetDevice, c net.Conn) error {
	var frames [8 * (mtu + 2)]byte
	for ctx.Err() == nil {
		used := 0
		for i := 0; i < 8; i++ {
			slot := frames[used+2 : used+2+mtu]
			n, err := dev.ReadPacket(ctx, slot, i == 0)
			if err != nil {
				return err
			}
			if n == 0 {
				break
			}
			if validPacket(slot[:n], true) {
				binary.BigEndian.PutUint16(frames[used:], uint16(n))
				used += 2 + n
			}
		}
		if used > 0 {
			c.SetWriteDeadline(time.Now().Add(30 * time.Second))
			n, err := c.Write(frames[:used])
			if err != nil {
				return err
			}
			if n != used {
				return io.ErrShortWrite
			}
		}
	}
	return ctx.Err()
}

func receivePackets(c net.Conn, dev packetDevice) error {
	// A single TLS read can contain a whole batch. Process complete frames
	// in place, without starting a timer or allocating a reader per packet.
	r := bufio.NewReaderSize(c, 16*1024)
	var partial [mtu]byte
	for {
		// Only the wait for the first byte of a new frame is unbounded.
		if _, err := r.Peek(1); err != nil {
			return err
		}
		ready, _ := r.Peek(r.Buffered())
		if len(ready) >= 2 {
			size := int(binary.BigEndian.Uint16(ready))
			if size < 20 || size > mtu {
				return errors.New("invalid frame size")
			}
			if len(ready) >= size+2 {
				p := ready[2 : size+2]
				if validPacket(p, false) {
					if err := dev.WritePacket(p); err != nil {
						return err
					}
				}
				r.Discard(size + 2)
				continue
			}
		}
		if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return err
		}
		p, err := readFrame(r, partial[:])
		if err != nil {
			return err
		}
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
		if validPacket(p, false) {
			if err := dev.WritePacket(p); err != nil {
				return err
			}
		}
	}
}

func relay(ctx context.Context, dev packetDevice, c *tls.Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 2)
	go func() { done <- sendPackets(ctx, dev, c) }()
	go func() { done <- receivePackets(c, dev) }()
	select {
	case err := <-done:
		cancel()
		c.NetConn().Close()
		<-done
		return err
	case <-ctx.Done():
		cancel()
		c.NetConn().Close()
		<-done
		<-done
		return ctx.Err()
	}
}
