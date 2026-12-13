package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// The UDP channel presents a one-use token from the main HTTP/2 session.
const joined = "ROGUE-UDP-1\n"
const splitQueueDepth = 64

type splitSink struct {
	PacketDevice
	mu  *sync.Mutex
	udp bool
}

func (s splitSink) PacketAddress() [4]byte { return PacketAddress(s.PacketDevice) }
func (s splitSink) WritePacket(p []byte) error {
	if p[9] == 6 || (p[9] == 17) != s.udp {
		return errors.New("packet on wrong gateway channel")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.PacketDevice.WritePacket(p)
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

type queuedBatch struct {
	data   []byte
	queued time.Time
}

type splitQueues struct {
	main, udp chan queuedBatch
	offered   chan struct{}
	token     [32]byte
	dropped   [2]bool
	metrics   *Metrics
}

func newSplitQueues() *splitQueues {
	q := &splitQueues{main: make(chan queuedBatch, splitQueueDepth), udp: make(chan queuedBatch, splitQueueDepth), offered: make(chan struct{})}
	rand.Read(q.token[:])
	return q
}

// Route all IPv4 fragments using the protocol field, including non-initial
// fragments. As with a finite TUN ring, congestion sheds only that lane's
// data. The one control message may never be dropped.
func (q *splitQueues) read(ctx context.Context, dev PacketDevice) error {
	var packet [MTU]byte
	requested := false
	addr := PacketAddress(dev)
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
			if !ValidPacketFor(packet[:n], true, addr) || packet[9] == 6 {
				continue
			}
			lane := 0
			if packet[9] == 17 {
				lane = 1
				if !requested {
					select {
					case q.main <- queuedBatch{}:
						requested = true
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
			batches[lane] = binary.BigEndian.AppendUint16(batches[lane], uint16(n))
			batches[lane] = append(batches[lane], packet[:n]...)
		}
		for i, out := range [2]chan queuedBatch{q.main, q.udp} {
			if len(batches[i]) != 0 {
				select {
				case out <- queuedBatch{batches[i], time.Now()}:
				default:
					if q.metrics != nil {
						q.metrics.Dropped[i].Add(1)
					}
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

func (q *splitQueues) write(ctx context.Context, c net.Conn, in <-chan queuedBatch) error {
	lane := 0
	if in == q.udp {
		lane = 1
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case batch := <-in:
			b := batch.data
			control := b == nil
			if control {
				b = append([]byte{0, 0}, q.token[:]...)
			} else if q.metrics != nil {
				q.metrics.batches[lane].Wait.Observe(time.Since(batch.queued))
			}
			if err := c.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
				return err
			}
			start := time.Now()
			n, err := c.Write(b)
			if !control && q.metrics != nil {
				q.metrics.batches[lane].Write.Observe(time.Since(start))
			}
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
