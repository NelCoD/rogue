package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestSeparatePacketRouting(t *testing.T) {
	tcp, icmp, udp, frag := packet(64, true), packet(80, true), packet(100, true), packet(40, true)
	tcp[9], icmp[9], frag[7] = 6, 1, 2
	q := newSplitQueues()
	if err := q.read(context.Background(), &queued{packets: [][]byte{tcp, icmp}}); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if len(q.udp) != 0 || len(q.main) != 1 || !bytes.Equal(<-q.main, frame(icmp)) {
		t.Fatal("unexpected offer for non-UDP")
	}
	if err := q.read(context.Background(), &queued{packets: [][]byte{udp, tcp, frag, packet(80, false)}}); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if len(q.main) != 1 || <-q.main != nil || len(q.udp) != 1 || !bytes.Equal(<-q.udp, append(frame(udp), frame(frag)...)) {
		t.Fatal("split routing, invitation or fragment order")
	}
}

func TestBlockedChannelCannotStarveOther(t *testing.T) {
	q := newSplitQueues()
	q.metrics = new(clientMetrics)
	for i := 0; i < cap(q.udp); i++ {
		q.udp <- []byte{1}
	}
	icmp := packet(20, true)
	icmp[9] = 1
	err := q.read(context.Background(), &queued{packets: [][]byte{packet(20, true), icmp}})
	if !errors.Is(err, io.EOF) || !q.dropped[1] || q.dropped[0] || len(q.main) != 2 || <-q.main != nil || !bytes.Equal(<-q.main, frame(icmp)) {
		t.Fatal("blocked UDP stalled ICMP", err)
	}
	if got, _ := q.metrics.snapshot(); got.UDPDrops != 1 || got.MainDrops != 0 {
		t.Fatal(got)
	}
}

func TestSplitRejectsMisroutedReplies(t *testing.T) {
	dev := &packetSink{}
	var mu sync.Mutex
	for _, udp := range []bool{false, true} {
		s := splitSink{dev, &mu, udp}
		p := packet(64, false)
		if udp {
			p[9] = 1
		}
		if s.WritePacket(p) == nil {
			t.Fatal("accepted wrong lane")
		}
		if udp {
			p[9] = 17
		} else {
			p[9] = 1
		}
		if err := s.WritePacket(p); err != nil {
			t.Fatal(err)
		}
	}
	if dev.count != 2 {
		t.Fatal(dev.count)
	}
}

func TestSplitShutdownJoinsWorkers(t *testing.T) {
	marker := errors.New("peer failed")
	stopped := make(chan struct{})
	done := make(chan struct{})
	err := runChannels(context.Background(), func() { close(stopped) },
		func(context.Context) error { return marker },
		func(ctx context.Context) error { <-ctx.Done(); <-stopped; close(done); return ctx.Err() })
	if !errors.Is(err, marker) {
		t.Fatal(err)
	}
	select {
	case <-done:
	default:
		t.Fatal("leaked worker")
	}
}

func TestSeparateMutualTLS(t *testing.T) {
	for _, correct := range []bool{true, false} {
		token := newSplitQueues().token
		addr, cfg := testWebGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/packets" {
				w.Write([]byte(flowGreeting))
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			if r.URL.Path != "/datagrams" || r.ProtoMajor != 2 || len(r.TLS.VerifiedChains) == 0 {
				t.Error("unexpected datagram connection")
				return
			}
			var proof [32]byte
			if _, err := io.ReadFull(r.Body, proof[:]); err != nil || proof != token {
				t.Error("missing pairing proof")
				return
			}
			reply := joined
			if !correct {
				reply = flowGreeting
			}
			w.Write([]byte(reply))
		}), true)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		h := newWebTunnel(addr, cfg)
		primary := newWebTunnel(addr, cfg)
		main, err := primary.packets(ctx, "/packets", nil, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		aux, err := h.packets(ctx, "/datagrams", token[:], &primary.peer)
		main.Close()
		primary.transport.CloseIdleConnections()
		cancel()
		h.transport.CloseIdleConnections()
		if aux != nil {
			aux.Close()
		}
		if correct && err != nil || !correct && !errors.Is(err, errIncompatibleGateway) {
			t.Fatal("wrong admission result", err)
		}
	}
}
