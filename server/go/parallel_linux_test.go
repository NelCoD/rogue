package main

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"rogue.local/journal"
)

func TestParallelFailureEvents(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := t.TempDir()
	log := journal.NewGateway(dir)
	g := &gateway{policy: testPolicy(t), diag: log}
	s := newSession(-1, new(tls.Conn), g.policy, "adaptive")
	defer s.cancel()
	s.diag, s.id = log, "0123456789abcdef0123456789abcdef"
	g.active = s
	req := streamReq("1.1.1.1:443")
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	g.streamRequest(w, req, new(tls.Conn))
	s.logParallelFeedbackError(errors.New("private.example"))
	log.Close()

	// readJournal also checks that no raw credentials or errors escaped.
	rows := readJournal(t, dir)
	if w.Code != http.StatusNotFound || s.streams.Load() != 0 || len(rows) != 2 ||
		rows[0].Event != "auth_rejected" || rows[0].Stage != "stream_proof" || rows[0].Reason != "invalid_proof" ||
		rows[1].Event != "gateway_error" || rows[1].Stage != "feedback" || rows[1].Reason != "unknown" || rows[1].SessionID != s.id {
		t.Fatal("unexpected parallel rejection or feedback diagnostics")
	}
}

func TestParallelSocketBudget(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, mode := range []string{"stock", "bounded", "adaptive"} {
		t.Run(mode, func(t *testing.T) {
			s := newSession(-1, nil, testPolicy(t), mode)
			defer s.cancel()
			s.metrics.sockets = make(map[*tls.Conn]*socketSample)
			for _, lane := range []int{mainLink, udpLink, parallelLink, parallelLink} {
				peer, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				socket, err := ln.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				c := tls.Server(socket, new(tls.Config))
				raw, err := socket.SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				lowat := func(set int) int {
					t.Helper()
					var value int
					var sockErr error
					err := raw.Control(func(fd uintptr) {
						if set > 0 {
							if sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, set); sockErr != nil {
								return
							}
						}
						value, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
					})
					if err != nil || sockErr != nil {
						t.Fatal(err, sockErr)
					}
					return value
				}
				want := lowat(0)
				if lane == parallelLink {
					if mode == "adaptive" {
						want = parallelLowat
					}
					var wg sync.WaitGroup
					for range 32 {
						wg.Go(func() { s.trackParallel(c) })
					}
					wg.Wait()
				} else {
					s.metrics.track(c, lane)
				}
				if got := lowat(0); got != want {
					t.Fatalf("lane %d: threshold %d, want %d", lane, got, want)
				}
				if len(s.metrics.sockets) != 1 || s.metrics.sockets[c].lane != lane {
					t.Fatal("socket counted incorrectly")
				}
				if lane == parallelLink {
					lowat(32768)
					s.trackParallel(c)
					if lowat(0) != 32768 {
						t.Fatal("reapplied on an existing socket")
					}
				}
				socket.Close()
				s.metrics.sample()
				if len(s.metrics.sockets) != 0 {
					t.Fatal("closed connection retained")
				}
			}
		})
	}
}
