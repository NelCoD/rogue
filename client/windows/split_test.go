package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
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
	if len(q.udp) != 0 || len(q.main) != 1 || !bytes.Equal(<-q.main, append(frame(tcp), frame(icmp)...)) {
		t.Fatal("unexpected offer for non-UDP")
	}
	if err := q.read(context.Background(), &queued{packets: [][]byte{udp, tcp, frag, packet(80, false)}}); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if len(q.main) != 2 || <-q.main != nil || !bytes.Equal(<-q.main, frame(tcp)) || len(q.udp) != 1 || !bytes.Equal(<-q.udp, append(frame(udp), frame(frag)...)) {
		t.Fatal("split routing, invitation or fragment order")
	}
}

func TestBlockedChannelCannotStarveOther(t *testing.T) {
	q := newSplitQueues()
	for i := 0; i < cap(q.udp); i++ {
		q.udp <- []byte{1}
	}
	tcp := packet(20, true)
	tcp[9] = 6
	err := q.read(context.Background(), &queued{packets: [][]byte{packet(20, true), tcp}})
	if !errors.Is(err, io.EOF) || !q.dropped[1] || q.dropped[0] || len(q.main) != 2 || <-q.main != nil || !bytes.Equal(<-q.main, frame(tcp)) {
		t.Fatal("blocked UDP stalled TCP", err)
	}
}

func TestSplitRejectsMisroutedReplies(t *testing.T) {
	dev := &packetSink{}
	var mu sync.Mutex
	for _, udp := range []bool{false, true} {
		s := splitSink{dev, &mu, udp}
		p := packet(64, false)
		if udp {
			p[9] = 6
		}
		if s.WritePacket(p) == nil {
			t.Fatal("accepted wrong lane")
		}
		if udp {
			p[9] = 17
		} else {
			p[9] = 6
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
	server, ca, _ := testIdentity(t, "gateway.test")
	_, peer, key := testIdentity(t, "peer.test")
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(peer)
	cfg, err := clientTLS("gateway.test", ca, peer, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, correct := range []bool{true, false} {
		ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		token := newSplitQueues().token
		done := make(chan error, 1)
		go func() {
			main, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer main.Close()
			main.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = main.Write([]byte(greeting)); err != nil {
				done <- err
				return
			}
			aux, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer aux.Close()
			aux.SetDeadline(time.Now().Add(5 * time.Second))
			var proof [32]byte
			if _, err = io.ReadFull(aux, proof[:]); err != nil || proof != token {
				done <- errors.New("missing pairing proof")
				return
			}
			reply := joined
			if !correct {
				reply = greeting
			}
			_, err = aux.Write([]byte(reply))
			done <- err
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		main, err := dialGateway(ctx, ln.Addr().String(), cfg)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		aux, err := joinUDP(ctx, ln.Addr().String(), cfg, main, token[:])
		cancel()
		main.NetConn().Close()
		if aux != nil {
			aux.NetConn().Close()
		}
		if correct && err != nil || !correct && !errors.Is(err, errNotAdmitted) {
			t.Fatal("wrong admission result", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
