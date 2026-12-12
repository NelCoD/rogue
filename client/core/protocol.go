package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

const MTU = 1400

var ErrNotAdmitted = errors.New("gateway did not admit device")

var Device = netip.MustParsePrefix("10.253.240.2/30")

func ClientTLS(name string, ca, cert, key []byte) (*tls.Config, error) {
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

func ValidPacket(packet []byte, outbound bool) bool {
	return ValidPacketFor(packet, outbound, Device.Addr().As4())
}

// Wrappers propagate the authenticated device's address per relay. The
// previous fixed address remains the default for standalone profiles.
func PacketAddress(dev PacketDevice) [4]byte {
	if named, ok := dev.(interface{ PacketAddress() [4]byte }); ok {
		return named.PacketAddress()
	}
	return Device.Addr().As4()
}
func ValidPacketFor(packet []byte, outbound bool, addr [4]byte) bool {
	if len(packet) < 20 || len(packet) > MTU || packet[0] != 0x45 ||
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
	return bytes.Equal(packet[offset:offset+4], addr[:])
}

func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size < 20 || size > MTU {
		return nil, errors.New("invalid frame size")
	}
	p := buf[:size]
	_, err := io.ReadFull(r, p)
	return p, err
}

// ReadPacket waits only when wait is true. An empty nonblocking read ends a batch.
type PacketDevice interface {
	ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error)
	WritePacket([]byte) error
}

func receivePackets(c net.Conn, dev PacketDevice) error {
	// A single TLS read can contain a whole batch. Process complete frames
	// in place, without starting a timer or allocating a reader per packet.
	addr := PacketAddress(dev)
	r := bufio.NewReaderSize(c, 16*1024)
	var partial [MTU]byte
	for {
		// Only the wait for the first byte of a new frame is unbounded.
		if _, err := r.Peek(1); err != nil {
			return err
		}
		ready, _ := r.Peek(r.Buffered())
		if len(ready) >= 2 {
			size := int(binary.BigEndian.Uint16(ready))
			if size < 20 || size > MTU {
				return errors.New("invalid frame size")
			}
			if len(ready) >= size+2 {
				p := ready[2 : size+2]
				if ValidPacketFor(p, false, addr) {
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
		if ValidPacketFor(p, false, addr) {
			if err := dev.WritePacket(p); err != nil {
				return err
			}
		}
	}
}
