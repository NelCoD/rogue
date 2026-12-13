package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"rogue.local/core"
)

// Wintun remains the only route for both kinds of application traffic.
// Foreign packets stay on the existing VPN fast path, with no extra queue.
// Only direct TCP/UDP flows enter the local IPv4 stack.
type directBridge struct {
	ctx     context.Context
	cancel  context.CancelFunc
	dev     core.PacketDevice
	plan    *directPlan
	metrics *core.Metrics
	index   uint32
	dialer  net.Dialer
	*core.LocalStack
	write    sync.Mutex
	stopIdle func()
	mu       sync.Mutex
	flows    sync.WaitGroup
	slots    chan struct{}
	pings    chan struct{}
}

func newDirectBridge(parent context.Context, dev core.PacketDevice, plan *directPlan, index uint32, metrics *core.Metrics) (*directBridge, error) {
	if index == 0 {
		return nil, errors.New("missing direct interface")
	}
	ctx, cancel := context.WithCancel(parent)
	b := &directBridge{ctx: ctx, cancel: cancel, dev: dev, plan: plan, index: index, metrics: metrics,
		slots: make(chan struct{}, 1024), pings: make(chan struct{}, 16)}
	b.dialer = net.Dialer{Timeout: 10 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		// Winsock IP_UNICAST_IF takes the interface index in network byte order.
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			const ipUnicastIf = 31
			bindErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(index)))
		}); err != nil {
			return err
		}
		return bindErr
	}}
	var err error
	b.LocalStack, err = core.NewLocalStack(b.tcp, b.udp)
	if err != nil {
		cancel()
		return nil, err
	}
	b.flows.Go(b.responses)
	return b, nil
}

// Exactly one Wintun reader owns the ring. Between gateway sessions this
// reader continues to serve direct connections and discards foreign packets.
func (b *directBridge) idle() {
	ctx, cancel := context.WithCancel(b.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [core.MTU]byte
		for ctx.Err() == nil {
			if _, err := b.ReadPacket(ctx, packet[:], true); err != nil {
				return
			}
		}
	}()
	b.stopIdle = func() { cancel(); <-done }
}

func (b *directBridge) close() {
	b.mu.Lock()
	b.cancel()
	b.mu.Unlock()
	if b.stopIdle != nil {
		b.stopIdle()
	}
	b.Stack.Close()
	b.flows.Wait()
	b.Stack.Wait()
	b.Link.Close()
}

func (b *directBridge) ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := b.dev.ReadPacket(ctx, dst, wait)
		if err != nil || n == 0 {
			return n, err
		}
		p := dst[:n]
		if !b.directPacket(p, true) {
			return n, nil
		}
		b.metrics.DirectPath().Sent.Add(uint64(n))
		if p[9] == 1 {
			// Never let the virtual stack synthesize a successful echo.
			b.echo(p)
		} else {
			b.Inject(p)
		}
		// Do not starve a pending VPN batch under continuous direct traffic.
		if !wait {
			return 0, nil
		}
	}
	return 0, ctx.Err()
}

func (b *directBridge) PacketAddress() [4]byte { return core.PacketAddress(b.dev) }
func (b *directBridge) directPacket(p []byte, outbound bool) bool {
	if !core.ValidPacketFor(p, outbound, b.PacketAddress()) {
		return false
	}
	offset := 12
	if outbound {
		offset = 16
	}
	ip := binary.BigEndian.Uint32(p[offset:])
	return b.plan.contains(ip) || b.plan.sshPacket(p, ip, outbound)
}

func (b *directBridge) WritePacket(p []byte) error {
	b.write.Lock()
	defer b.write.Unlock()
	return b.dev.WritePacket(p)
}

func (b *directBridge) directError() {
	if b.ctx.Err() == nil {
		b.metrics.DirectPath().Failures.Add(1)
	}
}

func (b *directBridge) writeDirect(p []byte) {
	if err := b.WritePacket(p); err != nil {
		b.directError()
		return
	}
	b.metrics.DirectPath().Received.Add(uint64(len(p)))
}

func (b *directBridge) responses() {
	for b.ctx.Err() == nil {
		pkt := b.Link.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		p := view.AsSlice()
		if b.directPacket(p, false) {
			b.writeDirect(p)
		}
		view.Release()
	}
}

// No new workers may enter after cancellation, including callbacks that
// were queued in netstack just before the uplink changed.
func (b *directBridge) acquire(pool chan struct{}) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return false
	}
	select {
	case pool <- struct{}{}:
		b.flows.Add(1)
		return true
	default:
		b.directError()
		return false
	}
}

func (b *directBridge) release(pool chan struct{}) {
	<-pool
	b.flows.Done()
}

func (b *directBridge) target(id stack.TransportEndpointID, protocol uint8) (string, bool) {
	addr := netip.AddrFrom4(id.LocalAddress.As4())
	ip := ipv4Number(addr)
	ssh := protocol == 6 && id.LocalPort == 22 && b.plan.sshHost(ip)
	if id.LocalPort == 0 || id.LocalPort == 53 || (!ssh && !b.plan.contains(ip)) {
		return "", false
	}
	return netip.AddrPortFrom(addr, id.LocalPort).String(), true
}

func (b *directBridge) tcp(r *tcp.ForwarderRequest) {
	target, ok := b.target(r.ID(), 6)
	if !ok || !b.acquire(b.slots) {
		r.Complete(true)
		return
	}
	defer b.release(b.slots)
	remote, err := b.dialer.DialContext(b.ctx, "tcp4", target)
	if err != nil {
		b.directError()
		r.Complete(true)
		return
	}
	defer remote.Close()
	var q waiter.Queue
	ep, e := r.CreateEndpoint(&q)
	r.Complete(e != nil)
	if e != nil {
		b.directError()
		return
	}
	b.metrics.DirectPath().TCP.Add(1)
	local := gonet.NewTCPConn(&q, ep)
	defer local.Close()
	stop := context.AfterFunc(b.ctx, func() { remote.Close(); local.Close() })
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(remote, local)
		if err != nil {
			remote.Close()
		} else {
			remote.(*net.TCPConn).CloseWrite()
		}
		done <- err
	}()
	if _, err = io.Copy(local, remote); err != nil {
		local.Close()
	} else {
		local.CloseWrite()
	}
	if uploadErr := <-done; uploadErr != nil || err != nil {
		b.directError()
	}
}

func (b *directBridge) udp(r *udp.ForwarderRequest) bool {
	target, ok := b.target(r.ID(), 17)
	if !ok || !b.acquire(b.slots) {
		return false
	}
	// Register synchronously so a burst to the same tuple uses one socket.
	var q waiter.Queue
	ep, e := r.CreateEndpoint(&q)
	if e != nil {
		b.directError()
		b.release(b.slots)
		return false
	}
	go func() {
		defer b.release(b.slots)
		local := gonet.NewUDPConn(&q, ep)
		defer local.Close()
		remote, err := b.dialer.DialContext(b.ctx, "udp4", target)
		if err != nil {
			b.directError()
			return
		}
		b.metrics.DirectPath().UDP.Add(1)
		defer remote.Close()
		stop := context.AfterFunc(b.ctx, func() { remote.Close(); local.Close() })
		defer stop()
		// Keep packet boundaries, including zero-byte and fragmented UDP.
		var first sync.Once
		copyPackets := func(dst, src net.Conn) {
			defer remote.Close()
			defer local.Close()
			var failure error
			defer first.Do(func() {
				var timeout net.Error
				if !errors.As(failure, &timeout) || !timeout.Timeout() {
					b.directError()
				}
			})
			buf := make([]byte, 65535)
			for {
				deadline := time.Now().Add(90 * time.Second)
				src.SetReadDeadline(deadline)
				dst.SetReadDeadline(deadline)
				n, err := src.Read(buf)
				if err != nil {
					failure = err
					return
				}
				if _, err = dst.Write(buf[:n]); err != nil {
					failure = err
					return
				}
			}
		}
		done := make(chan struct{})
		go func() { defer close(done); copyPackets(remote, local) }()
		copyPackets(local, remote)
		<-done
	}()
	return true
}
