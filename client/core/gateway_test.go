package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestGatewayDialRoles(t *testing.T) {
	for _, diagnostics := range []bool{false, true} {
		name := "quiet"
		if diagnostics {
			name = "observed"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			addr, cfg := testWebGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/packets" {
					t.Error("unexpected request")
				}
				io.WriteString(w, flowGreeting)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}), true)
			const logical = "127.0.0.1:1"
			unavailable := errors.New("test gateway unavailable")
			var mu sync.Mutex
			var calls, channels []string
			g := Gateway{Address: logical, TLS: cfg, DialContext: func(ctx context.Context, role, network, address string) (net.Conn, error) {
				if network != "tcp" || address != logical {
					t.Error("wrong target", network, address)
				}
				mu.Lock()
				calls = append(calls, role)
				mu.Unlock()
				if role == "udp" {
					return nil, unavailable
				}
				return new(net.Dialer).DialContext(ctx, network, addr)
			}}
			var obs Observer
			if diagnostics {
				obs.TCPConnected = func(string, time.Time, time.Duration, int) { t.Error("channel counted as external TCP") }
				obs.ChannelOpened = func(role string, _ time.Time, _ time.Duration) {
					mu.Lock()
					defer mu.Unlock()
					channels = append(channels, role)
				}
			}
			if err := g.CheckAdmission(ctx); err != nil {
				t.Fatal(err)
			}
			h := g.tunnel("main", obs)
			defer h.transport.CloseIdleConnections()
			c, err := h.packets(ctx, "/packets", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			defer h.parallel.transport.CloseIdleConnections()
			p, err := h.parallel.transport.DialContext(ctx, "tcp", logical)
			if err != nil {
				t.Fatal(err)
			}
			p.Close()
			dev := &udpDevice{queued{packets: [][]byte{packet(40, true)}}}
			err = g.Relay(ctx, dev, nil, obs)
			if !errors.Is(err, unavailable) {
				t.Fatalf("lost UDP dial failure: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, []string{"main", "main", "parallel", "main", "udp"}) {
				t.Fatal(calls)
			}
			if diagnostics && !slices.Equal(channels, []string{"main", "parallel", "main"}) {
				t.Fatal(channels)
			}
		})
	}
}
