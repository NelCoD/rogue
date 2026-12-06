package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// SeparateUDP is optional. TCP-only sessions use the original single channel.
// The second peer must present the same certificate and a fresh token carried
// inside both authenticated connections. No extra public ports are required.
const joined = "ROGUE-UDP-1\n"
const splitQueueDepth = 64

type splitSink struct {
	packetDevice
	mu  *sync.Mutex
	udp bool
}

func (s splitSink) WritePacket(p []byte) error {
	if (p[9] == 17) != s.udp {
		return errors.New("packet on wrong gateway channel")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.packetDevice.WritePacket(p)
}

// Stop all participants on the first error. No old reader or writer may
// survive a reconnect or a Wintun session shutdown.
func runChannels(parent context.Context, shutdown func(), jobs ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan error, len(jobs))
	for _, job := range jobs {
		go func() { done <- job(ctx) }()
	}
	remaining := len(jobs)
	var err error
	select {
	case err = <-done:
		remaining--
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	shutdown()
	for ; remaining > 0; remaining-- {
		<-done
	}
	return err
}

func joinUDP(ctx context.Context, address string, cfg *tls.Config, primary *tls.Conn, token []byte) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}, Config: cfg}
	raw, err := d.DialContext(ctx, "tcp4", address)
	if err != nil {
		return nil, err
	}
	c := raw.(*tls.Conn)
	if !c.ConnectionState().PeerCertificates[0].Equal(primary.ConnectionState().PeerCertificates[0]) {
		c.NetConn().Close()
		return nil, errors.New("server identity changed during pairing")
	}
	stop := context.AfterFunc(ctx, func() { c.NetConn().Close() })
	var reply [len(joined)]byte
	if _, err = c.Write(token); err == nil {
		_, err = io.ReadFull(c, reply[:])
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil || subtle.ConstantTimeCompare(reply[:], []byte(joined)) != 1 {
		c.NetConn().Close()
		return nil, errNotAdmitted
	}
	return c, nil
}

type splitQueues struct {
	main, udp chan []byte
	offered   chan struct{}
	token     [32]byte
	dropped   [2]bool
}

func newSplitQueues() *splitQueues {
	q := &splitQueues{main: make(chan []byte, splitQueueDepth), udp: make(chan []byte, splitQueueDepth), offered: make(chan struct{})}
	rand.Read(q.token[:])
	return q
}

// Route all IPv4 fragments using the protocol field, including non-initial
// fragments. As with a finite TUN ring, congestion sheds only that lane's
// data. The one control message may never be dropped.
func (q *splitQueues) read(ctx context.Context, dev packetDevice) error {
	var packet [mtu]byte
	requested := false
	for ctx.Err() == nil {
		var batches [2][]byte
		for i := 0; i < 8; i++ {
			n, err := dev.ReadPacket(ctx, packet[:], i == 0)
			if err != nil {
				return err
			}
			if n == 0 {
				break
			}
			if !validPacket(packet[:n], true) {
				continue
			}
			lane := 0
			if packet[9] == 17 {
				lane = 1
				if !requested {
					select {
					case q.main <- nil:
						requested = true
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
			batches[lane] = binary.BigEndian.AppendUint16(batches[lane], uint16(n))
			batches[lane] = append(batches[lane], packet[:n]...)
		}
		for i, out := range [2]chan []byte{q.main, q.udp} {
			if len(batches[i]) != 0 {
				select {
				case out <- batches[i]:
				default:
					if !q.dropped[i] {
						q.dropped[i] = true
						log.Print("channel_queue_full ", i)
					}
				}
			}
		}
	}
	return ctx.Err()
}

func (q *splitQueues) write(ctx context.Context, c net.Conn, in <-chan []byte) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case b := <-in:
			control := b == nil
			if control {
				b = append([]byte{0, 0}, q.token[:]...)
			}
			if err := c.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
				return err
			}
			n, err := c.Write(b)
			if err != nil {
				return err
			}
			if n != len(b) {
				return io.ErrShortWrite
			}
			if control {
				close(q.offered)
			}
		}
	}
}

func relaySeparate(ctx context.Context, dev packetDevice, primary *tls.Conn, address string, cfg *tls.Config, onPair func()) error {
	q := newSplitQueues()
	defer clear(q.token[:])
	var mu sync.Mutex
	return runChannels(ctx, func() { primary.NetConn().Close() },
		func(ctx context.Context) error { return q.read(ctx, dev) },
		func(ctx context.Context) error { return q.write(ctx, primary, q.main) },
		func(context.Context) error { return receivePackets(primary, splitSink{dev, &mu, false}) },
		func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-q.offered:
			}
			aux, err := joinUDP(ctx, address, cfg, primary, q.token[:])
			if err != nil {
				return err
			}
			if onPair != nil {
				onPair()
			}
			return runChannels(ctx, func() { aux.NetConn().Close() },
				func(ctx context.Context) error { return q.write(ctx, aux, q.udp) },
				func(context.Context) error { return receivePackets(aux, splitSink{dev, &mu, true}) })
		})
}
