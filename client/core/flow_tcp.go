package core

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

var ErrFlowOpenTimeout = errors.New("flow open timeout")
var ErrApplicationReset = errors.New("application reset")

type flowDevice struct {
	*LocalStack
	dev         PacketDevice
	primary     *webTunnel
	metrics     *Metrics
	ctx         context.Context
	cancel      context.CancelFunc
	write       sync.Mutex
	mu          sync.Mutex
	workers     sync.WaitGroup
	active      int
	primaryBusy bool
}

func newFlowDevice(parent context.Context, dev PacketDevice, primary *webTunnel, metrics *Metrics) (*flowDevice, error) {
	ctx, cancel := context.WithCancel(parent)
	d := &flowDevice{ctx: ctx, cancel: cancel, dev: dev, primary: primary, metrics: metrics}
	var err error
	d.LocalStack, err = NewLocalStack(d.accept, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	return d, nil
}

func (d *flowDevice) PacketAddress() [4]byte { return PacketAddress(d.dev) }
func (d *flowDevice) close() {
	d.mu.Lock()
	d.cancel()
	d.mu.Unlock()
	d.Stack.Close()
	d.workers.Wait()
	d.Stack.Wait()
	d.Link.Close()
}

func (d *flowDevice) ReadPacket(ctx context.Context, p []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := d.dev.ReadPacket(ctx, p, wait)
		if n > 0 {
			d.metrics.Sent.Add(uint64(n))
		}
		if err != nil || n < 20 || p[9] != 6 {
			return n, err
		}
		if ValidPacketFor(p[:n], true, d.PacketAddress()) {
			d.Inject(p[:n])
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
		return RelayFailure("tun", "write", err)
	}
	d.metrics.Received.Add(uint64(len(p)))
	return nil
}

func (d *flowDevice) responses(ctx context.Context) error {
	// One writer owns the scratch buffer. Flatten the header and payload
	// directly into it instead of allocating another view per segment.
	var scratch [MTU]byte
	for ctx.Err() == nil {
		pkt := d.Link.ReadContext(ctx)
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
		if ValidPacketFor(p, false, d.PacketAddress()) && p[9] == 6 {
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
	if d.active >= d.primary.flowLimit {
		d.metrics.mu.Lock()
		d.metrics.openReasons.Capacity++
		d.metrics.mu.Unlock()
		return nil
	}
	d.workers.Add(1)
	d.active++
	if d.primary.parallel == nil {
		d.metrics.stream(false, 1)
		return d.primary
	}
	d.metrics.stream(d.primaryBusy, 1)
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
	d.metrics.stream(lane != d.primary, -1)
	d.mu.Unlock()
	d.workers.Done()
}

func (d *flowDevice) accept(r *tcp.ForwarderRequest) {
	id := r.ID()
	if id.LocalPort == 0 || id.RemotePort == 0 || id.RemoteAddress.As4() != d.PacketAddress() {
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
			cancel(ErrApplicationReset)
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
	var trace FlowOpenTrace
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaders: trace.wroteHeaders, GotFirstResponseByte: trace.gotFirstByte,
	})
	expired := make(chan struct{})
	timer := time.AfterFunc(12*time.Second, func() {
		cancel(ErrFlowOpenTimeout)
		close(expired)
	})
	resp, e := lane.open(ctx, "/streams", tunnelBody{local, local}, dst)
	if !timer.Stop() {
		<-expired
	}
	cause := context.Cause(ctx)
	if e == nil && cause == ErrFlowOpenTimeout {
		resp.Body.Close()
		e = cause
	}
	d.metrics.FinishedOpen(lane != d.primary, &trace, e, cause, d.ctx.Err() != nil)
	if e != nil {
		abort()
		return
	}
	defer resp.Body.Close()
	parallel := lane != d.primary
	start := time.Now()
	stage, failure := receiveFlow(local, resp.Body, d.metrics.measurements(parallel))
	// Capture the original cause before our own cancel/Abort can produce
	// an endpoint error or a secondary context.Canceled.
	d.metrics.finishedFlow(parallel, time.Since(start), stage, failure, context.Cause(ctx), d.ctx.Err() != nil)
	if failure != nil {
		cancel(nil)
		abort()
	}
}

type flowSink interface {
	io.Writer
	CloseWrite() error
}

type flowStage uint8

const (
	flowComplete flowStage = iota
	tunnelRead
	localWrite
	localCloseWrite
	invalidEnd
	oversizedRecord
)

func recordFailure(err error) (flowStage, error) {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return invalidEnd, err
	}
	return tunnelRead, err
}

// A zero length delivers FIN without ending the request body. EOF before
// that marker or any bytes after it indicate a broken stream.
func receiveFlow(local flowSink, body io.Reader, measurements *flowMeasurements) (flowStage, error) {
	buf := make([]byte, flowReadLimit)
	for {
		start := time.Now()
		if _, err := io.ReadFull(body, buf[:2]); err != nil {
			return recordFailure(err)
		}
		n := int(binary.BigEndian.Uint16(buf))
		if n == 0 {
			if err := local.CloseWrite(); err != nil {
				return localCloseWrite, err
			}
			if _, err := io.ReadFull(body, buf[:1]); err != io.EOF {
				if err != nil {
					return tunnelRead, err
				}
				return invalidEnd, errors.New("invalid flow termination")
			}
			return flowComplete, nil
		}
		if n > len(buf) {
			return oversizedRecord, errors.New("oversized flow record")
		}
		if _, err := io.ReadFull(body, buf[:n]); err != nil {
			return recordFailure(err)
		}
		// Time waiting for a full data record, including sender idle time.
		// A FIN and a failed read are not data samples.
		measurements.recordWait.Observe(time.Since(start))
		start = time.Now()
		_, err := local.Write(buf[:n])
		measurements.localWrite.Observe(time.Since(start))
		if err != nil {
			return localWrite, err
		}
	}
}
