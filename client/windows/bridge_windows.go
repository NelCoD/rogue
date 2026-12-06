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
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Wintun remains the only route for both kinds of application traffic.
// Foreign packets stay on the existing VPN fast path, with no extra queue.
// Only direct TCP/UDP flows enter the local IPv4 stack.
type directBridge struct {
	ctx      context.Context
	cancel   context.CancelFunc
	dev      packetDevice
	plan     *directPlan
	index    uint32
	dialer   net.Dialer
	stack    *stack.Stack
	link     *channel.Endpoint
	write    sync.Mutex
	stopIdle func()
	mu       sync.Mutex
	flows    sync.WaitGroup
	slots    chan struct{}
	pings    chan struct{}
}

func newDirectBridge(parent context.Context, dev packetDevice, plan *directPlan, index uint32) (*directBridge, error) {
	if index == 0 {
		return nil, errors.New("missing direct interface")
	}
	ctx, cancel := context.WithCancel(parent)
	b := &directBridge{ctx: ctx, cancel: cancel, dev: dev, plan: plan, index: index,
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
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	b.stack = s
	b.link = channel.New(512, mtu, "")
	tcpForward := tcp.NewForwarder(s, 0, 256, b.tcp)
	udpForward := udp.NewForwarder(s, b.udp)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForward.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForward.HandlePacket)
	if err := s.CreateNIC(1, b.link); err != nil {
		b.close()
		return nil, errors.New(err.String())
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		b.close()
		return nil, errors.New(err.String())
	}
	if err := s.SetSpoofing(1, true); err != nil {
		b.close()
		return nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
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
		var packet [mtu]byte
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
	b.stack.Close()
	b.flows.Wait()
	b.stack.Wait()
	b.link.Close()
}

func (b *directBridge) ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := b.dev.ReadPacket(ctx, dst, wait)
		if err != nil || n == 0 {
			return n, err
		}
		p := dst[:n]
		if !validPacket(p, true) || !b.plan.contains(binary.BigEndian.Uint32(p[16:20])) {
			return n, nil
		}
		if p[9] == 1 {
			// Never let the virtual stack synthesize a successful echo.
			b.echo(p)
		} else {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
			b.link.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
		// Do not starve a pending VPN batch under continuous direct traffic.
		if !wait {
			return 0, nil
		}
	}
	return 0, ctx.Err()
}

func (b *directBridge) WritePacket(p []byte) error {
	b.write.Lock()
	defer b.write.Unlock()
	return b.dev.WritePacket(p)
}

func (b *directBridge) responses() {
	for b.ctx.Err() == nil {
		pkt := b.link.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		p := view.AsSlice()
		if validPacket(p, false) && b.plan.contains(binary.BigEndian.Uint32(p[12:16])) {
			b.WritePacket(p)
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
		return false
	}
}

func (b *directBridge) release(pool chan struct{}) {
	<-pool
	b.flows.Done()
}

func (b *directBridge) target(id stack.TransportEndpointID) (string, bool) {
	addr := netip.AddrFrom4(id.LocalAddress.As4())
	if id.LocalPort == 0 || id.LocalPort == 53 || !b.plan.contains(ipv4Number(addr)) {
		return "", false
	}
	return netip.AddrPortFrom(addr, id.LocalPort).String(), true
}

func (b *directBridge) tcp(r *tcp.ForwarderRequest) {
	target, ok := b.target(r.ID())
	if !ok || !b.acquire(b.slots) {
		r.Complete(true)
		return
	}
	defer b.release(b.slots)
	remote, err := b.dialer.DialContext(b.ctx, "tcp4", target)
	if err != nil {
		r.Complete(true)
		return
	}
	defer remote.Close()
	var q waiter.Queue
	ep, e := r.CreateEndpoint(&q)
	r.Complete(e != nil)
	if e != nil {
		return
	}
	local := gonet.NewTCPConn(&q, ep)
	defer local.Close()
	stop := context.AfterFunc(b.ctx, func() { remote.Close(); local.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(remote, local); err != nil {
			remote.Close()
			return
		}
		remote.(*net.TCPConn).CloseWrite()
	}()
	if _, err = io.Copy(local, remote); err != nil {
		local.Close()
	} else {
		local.CloseWrite()
	}
	<-done
}

func (b *directBridge) udp(r *udp.ForwarderRequest) bool {
	target, ok := b.target(r.ID())
	if !ok || !b.acquire(b.slots) {
		return false
	}
	// Register synchronously so a burst to the same tuple uses one socket.
	var q waiter.Queue
	ep, e := r.CreateEndpoint(&q)
	if e != nil {
		b.release(b.slots)
		return false
	}
	go func() {
		defer b.release(b.slots)
		local := gonet.NewUDPConn(&q, ep)
		defer local.Close()
		remote, err := b.dialer.DialContext(b.ctx, "udp4", target)
		if err != nil {
			return
		}
		defer remote.Close()
		stop := context.AfterFunc(b.ctx, func() { remote.Close(); local.Close() })
		defer stop()
		// Keep packet boundaries, including zero-byte and fragmented UDP.
		copyPackets := func(dst, src net.Conn) {
			defer remote.Close()
			defer local.Close()
			buf := make([]byte, 65535)
			for {
				deadline := time.Now().Add(90 * time.Second)
				src.SetReadDeadline(deadline)
				dst.SetReadDeadline(deadline)
				n, err := src.Read(buf)
				if err != nil {
					return
				}
				if _, err = dst.Write(buf[:n]); err != nil {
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
