package main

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
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dst := r.Header.Get("X-Destination")
		requests <- dst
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
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "https://")
	cfg := server.Client().Transport.(*http.Transport).TLSClientConfig
	primary := newWebTunnel(address, cfg)
	primary.parallel = newWebTunnel(address, cfg)
	defer primary.transport.CloseIdleConnections()
	defer primary.parallel.transport.CloseIdleConnections()
	m := new(clientMetrics)
	d, err := newFlowDevice(ctx, nil, primary, m)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	app, err := newLocalStack(func(r *tcp.ForwarderRequest) { r.Complete(true) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { app.stack.Close(); app.stack.Wait(); app.link.Close() }()
	local := tcpip.AddrFrom4(device.Addr().As4())
	if e := app.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	linkCtx, closeLink := context.WithCancel(ctx)
	var wires sync.WaitGroup
	forward := func(src, dst *localStack) {
		for {
			pkt := src.link.ReadContext(linkCtx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			dst.inject(view.AsSlice())
			view.Release()
			pkt.DecRef()
		}
	}
	wires.Go(func() { forward(app, d.localStack) })
	wires.Go(func() { forward(d.localStack, app) })
	defer func() { closeLink(); wires.Wait() }()
	connect := func(port uint16, want string) tcpip.Endpoint {
		t.Helper()
		ep, e := app.stack.NewEndpoint(tcp.ProtocolNumber, header.IPv4ProtocolNumber, new(waiter.Queue))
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
	first, _ := m.snapshot()
	want := journal.OpenErrorReasons{ApplicationReset: 1}
	if first.OpenErrors != 1 || first.OpenErrorReasons != want ||
		first.FlowOpen.Main.CanceledBeforeResponse != 1 || first.FlowOpen.Main.FirstByte.Count != 0 {
		t.Fatalf("application reset before headers: %+v", first)
	}
	connect(80, "192.0.2.1:80")
	connect(502, "192.0.2.1:502")
	waitFlows()
	total, peak := m.snapshot()
	window := clientDelta(total, first, peak)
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
	after, _ := m.snapshot()
	if after.OpenErrors != 3 || after.FlowOpen.Main.Opened != 1 || after.FlowOpen.Main.FirstByte.Count != 1 {
		t.Fatal("successful stream", after)
	}
}

func TestFlowOpenErrorCategories(t *testing.T) {
	var m clientMetrics
	var trace flowOpenTrace
	for _, failure := range []error{flowHTTPStatus(404), flowHTTPStatus(503), flowHTTPStatus(400), errNotAdmitted, errors.New("transport failed")} {
		m.finishedOpen(true, &trace, failure, nil, false)
	}
	m.finishedOpen(false, &trace, context.Canceled, context.Canceled, true)
	got, _ := m.snapshot()
	want := journal.OpenErrorReasons{HTTP404: 1, HTTP503: 1, HTTPOther: 1, Protocol: 1, Transport: 1}
	if got.OpenErrorReasons != want || got.OpenErrors != 5 || got.FlowOpen.Main.CanceledBeforeResponse != 1 {
		t.Fatal(got)
	}
}
