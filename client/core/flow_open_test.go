package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"rogue.local/journal"
)

// Two ordinary TCP endpoints exercise the production forwarder, including its
// gVisor reset notification, while the HTTP/2 peer withholds response headers.
func TestFlowOpenTimeoutAndApplicationReset(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 25*time.Second)
	defer stop()
	requests := make(chan string, 3)
	d, app := flowTestStacks(t, ctx, func(w http.ResponseWriter, r *http.Request) {
		dst := r.Header.Get("X-Destination")
		requests <- dst
		if dst == "192.0.2.1:201" {
			w.Header().Set("X-Rogue-Flow", flowVersion)
			w.(http.Flusher).Flush()
		}
		if dst == "192.0.2.1:200" {
			w.Header().Set("X-Rogue-Flow", flowVersion)
			_, _ = w.Write([]byte{0, 0})
			return
		}
		if dst == "192.0.2.1:502" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	})
	m := d.metrics
	connect := func(port uint16, want string) tcpip.Endpoint {
		t.Helper()
		ep, e := app.Stack.NewEndpoint(tcp.ProtocolNumber, header.IPv4ProtocolNumber, new(waiter.Queue))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(ep.Close)
		e = ep.Connect(tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: port})
		if _, ok := e.(*tcpip.ErrConnectStarted); e != nil && !ok {
			t.Fatal(e)
		}
		select {
		case dst := <-requests:
			if dst != want {
				t.Fatal("wrong request", dst)
			}
		case <-ctx.Done():
			t.Fatal("request did not reach gateway", ctx.Err())
		}
		return ep
	}
	waitFlows := func() {
		t.Helper()
		done := make(chan struct{})
		go func() { d.workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("flow did not finish")
		}
	}
	connect(81, "192.0.2.1:81").Abort()
	waitFlows()
	first, _ := m.Snapshot()
	want := journal.OpenErrorReasons{ApplicationReset: 1}
	if first.OpenErrors != 1 || first.OpenErrorReasons != want ||
		first.FlowOpen.Main.CanceledBeforeResponse != 1 || first.FlowOpen.Main.FirstByte.Count != 0 {
		t.Fatalf("application reset before headers: %+v", first)
	}
	connect(80, "192.0.2.1:80")
	connect(502, "192.0.2.1:502")
	waitFlows()
	total, peak := m.Snapshot()
	window := ClientDelta(total, first, peak)
	if total.OpenErrors != 3 || window.OpenErrors != 2 || window.OpenErrorReasons != (journal.OpenErrorReasons{OpenTimeout: 1, HTTP502: 1}) ||
		window.FlowOpen.Main != (journal.ClientFlowOpen{Attempts: 1, CanceledBeforeResponse: 1}) ||
		window.FlowOpen.Parallel.FirstByte.Count != 1 || window.FlowOpen.Parallel.Attempts != 1 || window.FlowOpen.Parallel.Opened != 0 ||
		window.FlowOpen.Parallel.CanceledBeforeResponse != 0 {
		t.Fatalf("timeout alongside an HTTP rejection: %+v", window)
	}
	ep := connect(200, "192.0.2.1:200")
	// Complete the upload half, so the HTTP handler can finish its response.
	ep.Shutdown(tcpip.ShutdownWrite)
	waitFlows()
	after, _ := m.Snapshot()
	if after.OpenErrors != 3 || after.FlowOpen.Main.Opened != 1 || after.FlowOpen.Main.FirstByte.Count != 1 || after.FlowEnd.Main.Completed != 1 {
		t.Fatal("successful stream", after)
	}
	ep = connect(201, "192.0.2.1:201")
	for {
		m.mu.Lock()
		opened := m.flowOpen.Main.Opened
		m.mu.Unlock()
		if opened == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("missing response headers")
		}
		time.Sleep(time.Millisecond)
	}
	ep.Abort()
	waitFlows()
	ended, measurements := m.WindowSnapshot(false)
	if ended.Aborted != 1 || ended.FlowEnd.Main.Aborted.LocalCancel != 1 ||
		ended.OpenErrors != after.OpenErrors || measurements.Channels.Main.Lifetime.Count != 1 {
		t.Fatal("post-open reset must be counted only once", ended.FlowEnd)
	}
}

func TestFlowOpenErrorCategories(t *testing.T) {
	var m Metrics
	var trace FlowOpenTrace
	for _, failure := range []error{flowHTTPStatus(404), flowHTTPStatus(503), flowHTTPStatus(400), ErrNotAdmitted, errors.New("transport failed")} {
		m.FinishedOpen(true, &trace, failure, nil, false)
	}
	m.FinishedOpen(false, &trace, context.Canceled, context.Canceled, true)
	got, _ := m.Snapshot()
	want := journal.OpenErrorReasons{HTTP404: 1, HTTP503: 1, HTTPOther: 1, Protocol: 1, Transport: 1}
	if got.OpenErrorReasons != want || got.OpenErrors != 5 || got.FlowOpen.Main.CanceledBeforeResponse != 1 {
		t.Fatal(got)
	}
}

func flowTestStacks(t *testing.T, ctx context.Context, handler http.HandlerFunc) (*flowDevice, *LocalStack) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "https://")
	cfg := server.Client().Transport.(*http.Transport).TLSClientConfig
	g := Gateway{Address: address, TLS: cfg}
	primary := g.tunnel("main", Observer{})
	primary.parallel = g.tunnel("parallel", Observer{})
	t.Cleanup(primary.transport.CloseIdleConnections)
	t.Cleanup(primary.parallel.transport.CloseIdleConnections)
	d, err := newFlowDevice(ctx, nil, primary, new(Metrics))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.close)
	app, err := NewLocalStack(func(r *tcp.ForwarderRequest) { r.Complete(true) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Stack.Close(); app.Stack.Wait(); app.Link.Close() })
	local := tcpip.AddrFrom4(Device.Addr().As4())
	if e := app.Stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	linkCtx, closeLink := context.WithCancel(ctx)
	var wires sync.WaitGroup
	forward := func(src, dst *LocalStack) {
		for {
			pkt := src.Link.ReadContext(linkCtx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			dst.Inject(view.AsSlice())
			view.Release()
			pkt.DecRef()
		}
	}
	wires.Go(func() { forward(app, d.LocalStack) })
	wires.Go(func() { forward(d.LocalStack, app) })
	t.Cleanup(func() { closeLink(); wires.Wait() })
	return d, app
}
