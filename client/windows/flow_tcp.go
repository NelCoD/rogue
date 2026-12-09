package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const maxFlows = 128

var errFlowOpenTimeout = errors.New("flow open timeout")
var errApplicationReset = errors.New("application reset")

type flowDevice struct {
	*localStack
	dev         packetDevice
	primary     *webTunnel
	metrics     *clientMetrics
	ctx         context.Context
	cancel      context.CancelFunc
	write       sync.Mutex
	mu          sync.Mutex
	workers     sync.WaitGroup
	active      int
	primaryBusy bool
}

func newFlowDevice(parent context.Context, dev packetDevice, primary *webTunnel, metrics *clientMetrics) (*flowDevice, error) {
	ctx, cancel := context.WithCancel(parent)
	d := &flowDevice{ctx: ctx, cancel: cancel, dev: dev, primary: primary, metrics: metrics}
	var err error
	d.localStack, err = newLocalStack(d.accept, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	return d, nil
}

func (d *flowDevice) close() {
	d.mu.Lock()
	d.cancel()
	d.mu.Unlock()
	d.stack.Close()
	d.workers.Wait()
	d.stack.Wait()
	d.link.Close()
}

func (d *flowDevice) ReadPacket(ctx context.Context, p []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := d.dev.ReadPacket(ctx, p, wait)
		if n > 0 {
			d.metrics.sent.Add(uint64(n))
		}
		if err != nil || n < 20 || p[9] != 6 {
			return n, err
		}
		if validPacket(p[:n], true) {
			d.inject(p[:n])
		}
		if !wait {
			return 0, nil
		}
	}
	return 0, ctx.Err()
}

func (d *flowDevice) WritePacket(p []byte) error {
	if len(p) < 20 || p[9] == 6 {
		return errors.New("unexpected TCP on packet channel")
	}
	return d.writePacket(p)
}

func (d *flowDevice) writePacket(p []byte) error {
	d.write.Lock()
	defer d.write.Unlock()
	if err := d.dev.WritePacket(p); err != nil {
		return relayFailure("tun", "write", err)
	}
	d.metrics.received.Add(uint64(len(p)))
	return nil
}

func (d *flowDevice) responses(ctx context.Context) error {
	// One writer owns the scratch buffer. Flatten the header and payload
	// directly into it instead of allocating another view per segment.
	var scratch [mtu]byte
	for ctx.Err() == nil {
		pkt := d.link.ReadContext(ctx)
		if pkt == nil {
			return ctx.Err()
		}
		if pkt.Size() > len(scratch) {
			pkt.DecRef()
			return errors.New("netstack exceeded TUN MTU")
		}
		views, offset := pkt.AsViewList()
		n := 0
		for v := views.Front(); v != nil; v = v.Next() {
			b := v.AsSlice()
			skip := min(offset, len(b))
			offset -= skip
			n += copy(scratch[n:], b[skip:])
		}
		pkt.DecRef()
		p := scratch[:n]
		if validPacket(p, false) && p[9] == 6 {
			if err := d.writePacket(p); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

// Serialize admission with shutdown. netstack owns the full tuple, TCP
// sequence numbers, retransmissions and TIME_WAIT, including reused ports.
func (d *flowDevice) acquire() *webTunnel {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil {
		return nil
	}
	if d.active >= maxFlows {
		d.metrics.mu.Lock()
		d.metrics.openReasons.Capacity++
		d.metrics.mu.Unlock()
		return nil
	}
	d.workers.Add(1)
	d.active++
	d.metrics.stream(1)
	if d.primaryBusy {
		return d.primary.parallel
	}
	d.primaryBusy = true
	return d.primary
}

func (d *flowDevice) release(lane *webTunnel) {
	d.mu.Lock()
	if lane == d.primary {
		d.primaryBusy = false
	}
	d.active--
	d.metrics.stream(-1)
	d.mu.Unlock()
	d.workers.Done()
}

func (d *flowDevice) accept(r *tcp.ForwarderRequest) {
	id := r.ID()
	if id.LocalPort == 0 || id.RemotePort == 0 || id.RemoteAddress.As4() != device.Addr().As4() {
		r.Complete(true)
		return
	}
	lane := d.acquire()
	if lane == nil {
		r.Complete(true)
		return
	}
	defer d.release(lane)
	dst := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	r.Complete(err != nil)
	if err != nil {
		if d.ctx.Err() == nil {
			d.metrics.mu.Lock()
			d.metrics.openReasons.LocalEndpoint++
			d.metrics.mu.Unlock()
		}
		return
	}
	local := gonet.NewTCPConn(&q, ep)
	defer local.Close()
	ctx, cancel := context.WithCancelCause(d.ctx)
	defer cancel(nil)
	// Catch a reset even if upload already finished or is flow-controlled.
	// netstack also notifies EventErr on an orderly transition to TIME_WAIT.
	checkReset := func(waiter.EventMask) {
		if tcp.EndpointState(ep.State()) == tcp.StateError {
			cancel(errApplicationReset)
		}
	}
	reset := waiter.NewFunctionEntry(waiter.EventErr, checkReset)
	q.EventRegister(&reset)
	defer q.EventUnregister(&reset)
	checkReset(waiter.EventErr)
	abort := sync.OnceFunc(ep.Abort)
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	// Transport.ResponseHeaderTimeout starts only after uploading the body.
	var trace flowOpenTrace
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaders: trace.wroteHeaders, GotFirstResponseByte: trace.gotFirstByte,
	})
	expired := make(chan struct{})
	timer := time.AfterFunc(12*time.Second, func() {
		cancel(errFlowOpenTimeout)
		close(expired)
	})
	resp, e := lane.open(ctx, "/streams", tunnelBody{local, local}, dst)
	if !timer.Stop() {
		<-expired
	}
	cause := context.Cause(ctx)
	if e == nil && cause == errFlowOpenTimeout {
		resp.Body.Close()
		e = cause
	}
	d.metrics.finishedOpen(lane != d.primary, &trace, e, cause, d.ctx.Err() != nil)
	if e != nil {
		abort()
		return
	}
	defer resp.Body.Close()
	if err := receiveFlow(local, resp.Body); err != nil {
		if d.ctx.Err() == nil {
			d.metrics.aborted.Add(1)
		}
		cancel(nil)
		abort()
	}
}

type flowSink interface {
	io.Writer
	CloseWrite() error
}

// A zero length delivers FIN without ending the request body. EOF before
// that marker or any bytes after it indicate a broken stream.
func receiveFlow(local flowSink, body io.Reader) error {
	buf := make([]byte, flowReadLimit)
	for {
		if _, err := io.ReadFull(body, buf[:2]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(buf))
		if n == 0 {
			if err := local.CloseWrite(); err != nil {
				return err
			}
			if _, err := io.ReadFull(body, buf[:1]); err != io.EOF {
				return errors.New("invalid flow termination")
			}
			return nil
		}
		if n > len(buf) {
			return errors.New("oversized flow record")
		}
		if _, err := io.ReadFull(body, buf[:n]); err != nil {
			return err
		}
		if _, err := local.Write(buf[:n]); err != nil {
			return err
		}
	}
}
