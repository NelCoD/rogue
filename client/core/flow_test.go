package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestFlowParallelConnection(t *testing.T) {
	dst := netip.MustParseAddrPort("8.8.4.4:53")
	type arrival struct{ remote, proof, expected string }
	arrivals := make(chan arrival, 3)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.URL.Path != "/streams" || r.Header.Get("X-Destination") != dst.String() {
			w.WriteHeader(400)
			return
		}
		key, e := r.TLS.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
		if e != nil {
			t.Error(e)
			w.WriteHeader(500)
			return
		}
		arrivals <- arrival{r.RemoteAddr, r.Header.Get("Authorization"), "Bearer " + base64.RawURLEncoding.EncodeToString(key)}
		w.Header().Set("X-Rogue-Flow", flowVersion)
		io.Copy(w, r.Body)
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	g := Gateway{Address: strings.TrimPrefix(s.URL, "https://"), TLS: s.Client().Transport.(*http.Transport).TLSClientConfig}
	dials := make(chan string, 5)
	h := g.tunnel("main", Observer{TCPConnected: func(role string, start time.Time, elapsed time.Duration, port int) {
		if start.IsZero() || elapsed < 0 || port <= 0 {
			t.Error("invalid TCP observation")
		}
		dials <- role
	}})
	defer h.transport.CloseIdleConnections()
	for i := range 3 {
		lane := h
		if i > 0 {
			lane = h.parallel
		}
		a, peer := net.Pipe()
		defer a.Close()
		defer peer.Close()
		res, err := lane.open(ctx, "/streams", tunnelBody{strings.NewReader("loopback"), a}, dst)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || string(b) != "loopback" {
			t.Fatal("echo", err)
		}
		if i == 0 {
			if err = h.enableParallel(res.TLS); err != nil {
				t.Fatal(err)
			}
			defer h.parallel.transport.CloseIdleConnections()
		}
	}
	first, second, third := <-arrivals, <-arrivals, <-arrivals
	if len(dials) != 2 || <-dials != "main" || <-dials != "parallel" {
		t.Fatal("only two physical TCP dials expected for three HTTP/2 streams")
	}
	if first.proof != "" || first.remote == second.remote || second.remote != third.remote ||
		second.proof != first.expected || second.proof == second.expected || third.proof != second.proof {
		t.Fatal("unexpected channel reuse or binding")
	}
	if h.parallel.transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{}) == nil {
		t.Fatal("missing server certificate accepted")
	}
}

func TestFlowReaderDoesNotTruncate(t *testing.T) {
	data := bytes.Repeat([]byte("large enough"), 100000)
	r := flowReader{bytes.NewReader(data), 16384}
	buf := make([]byte, 512<<10)
	offset := 0
	for {
		n, err := r.Read(buf)
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 || n > r.limit || !bytes.Equal(buf[:n], data[offset:offset+n]) {
			t.Fatal("bad read", n, err)
		}
		offset += n
	}
	if offset != len(data) {
		t.Fatal("truncated body")
	}
}

type testSink struct {
	bytes.Buffer
	fin bool
}

func (s *testSink) CloseWrite() error { s.fin = true; return nil }

func TestFlowFIN(t *testing.T) {
	for _, bad := range [][]byte{nil, {0}, {0, 1}, {0, 1, 42}, {0, 0, 1}, {0x40, 1}, {0, 0, 0, 0}} {
		if _, err := receiveFlow(new(testSink), bytes.NewReader(bad), new(flowMeasurements)); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	s := new(testSink)
	if _, err := receiveFlow(s, bytes.NewReader([]byte{0, 1, 42, 0, 2, 1, 2, 0, 0}), new(flowMeasurements)); err != nil || !s.fin || !bytes.Equal(s.Bytes(), []byte{42, 1, 2}) {
		t.Fatal(err, s)
	}
}

func TestFlowCapacityAndRecovery(t *testing.T) {
	h := &webTunnel{parallel: new(webTunnel), flowLimit: MaxFlows}
	metrics := new(Metrics)
	d, err := newFlowDevice(t.Context(), nil, h, metrics)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	for i := range MaxFlows {
		lane := d.acquire()
		if lane == nil || (lane == h) != (i == 0) {
			t.Fatal("lane", i)
		}
		defer d.release(lane)
	}
	if d.acquire() != nil {
		t.Fatal("capacity exceeded")
	}
	if got, peak := metrics.Snapshot(); got.OpenErrors != 1 || got.OpenErrorReasons.Capacity != 1 || got.TCPStreams != MaxFlows || peak != MaxFlows {
		t.Fatal(got, peak)
	}
	d.release(h)
	if d.acquire() != h {
		t.Fatal("primary slot lost")
	}
}

func TestGatewayAdvertisedFlowLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   int
	}{
		{"legacy", nil, 128}, {"current", []string{"256"}, 256},
		{"smaller", []string{"64"}, 64}, {"larger", []string{"512"}, 256},
		{"duplicate", []string{"256", "256"}, 128}, {"invalid", []string{"x"}, 128},
		{"zero", []string{"0"}, 128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, cfg := testWebGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, v := range tc.values {
					w.Header().Add("X-Rogue-Flow-Limit", v)
				}
				io.WriteString(w, flowGreeting)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}), true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := (Gateway{Address: addr, TLS: cfg}).tunnel("main", Observer{})
			defer h.transport.CloseIdleConnections()
			conn, err := h.packets(ctx, "/packets", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if h.flowLimit != tc.want {
				t.Fatalf("got flow limit %d, want %d", h.flowLimit, tc.want)
			}
		})
	}
}
