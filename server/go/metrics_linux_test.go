package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/journal"
)

type gatewayRecord struct {
	Minute                        *journal.Window `json:"minute_stats"`
	Event, Channel, Stage, Reason string
	SessionID                     string `json:"session_id"`
	Build                         string `json:"build_sha256"`
	PeerBuild                     string `json:"peer_build_sha256"`
	Count                         int
	Lost                          uint64
	journal.GatewayData
}

func TestGatewayMinuteWindows(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	t.Setenv("ROGUE_DIAGNOSTICS", "1")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		log := journal.NewGateway(dir)
		defer log.Close()
		s := newSession(-1, nil, nil, "bounded")
		defer s.cancel()
		time.Sleep(10 * time.Second)
		s.begin(&gateway{diag: log}, time.Now(), nil, make(http.Header))
		go s.monitor()
		synctest.Wait()
		m := &s.metrics
		socket := socketSample{lane: parallelLink, retrans: 2}
		m.slot(parallelLink, 1)
		s.finishedDial(parallelLink, 10*time.Millisecond, nil)
		m.sent.Add(135)
		m.written(parallelLink, 502)
		m.mu.Lock()
		m.observe(&unix.TCPInfo{Rtt: 55, Total_retrans: 4}, &socket)
		m.mu.Unlock()
		time.Sleep(50 * time.Second)
		synctest.Wait()
		m.mu.Lock()
		m.observe(&unix.TCPInfo{Rtt: 75, Total_retrans: 7}, &socket)
		m.mu.Unlock()
		m.sent.Add(14)
		m.written(parallelLink, 43)
		m.finishedBridge(parallelLink, time.Minute, clientRead)
		m.slot(parallelLink, -1)
		time.Sleep(14*time.Minute + 10*time.Second)
		synctest.Wait()
		m.sent.Add(2)
		s.stop("", "shutdown", errServerStop)
		synctest.Wait()
		s.report(time.Now(), true)
		log.Close()
		var minutes []*journal.Window
		var regular journal.Window
		var total journal.Counters
		for _, r := range readJournal(t, dir) {
			if r.SessionID != s.id || r.Lost != 0 {
				t.Fatal("session mismatch or missing row")
			}
			switch r.Event {
			case "session_minute":
				if r.Minute == nil || r.Minute.EndUnixMS == 0 || r.Stats != (journal.Window{}) ||
					r.Totals != (journal.Counters{}) {
					t.Fatal("minute shared regular counters")
				}
				minutes = append(minutes, r.Minute)
			case "session_stats":
				regular = r.Stats
			case "session_ended":
				total = r.Totals
			}
		}
		if len(minutes) != 16 || regular.IntervalMS != 900000 || regular.SentBytes != 149 || regular.TCPPeak != 1 ||
			regular.ParallelMaxWriteUS != 502 || regular.Parallel.Samples != 2 || regular.Parallel.Retrans != 5 ||
			regular.Parallel.RTTP99US != 75 || regular.Channels.Parallel.Dial.Count != 1 || regular.FlowEnd.Parallel.ClientRead != 1 ||
			total.SentBytes != 151 || total.FlowEnd.Parallel.ClientRead != 1 {
			t.Fatal(len(minutes), regular, total)
		}
		a, b, tail := minutes[0], minutes[1], minutes[15]
		if a.IntervalMS != 50000 || a.Channels.Parallel.Active != 1 || a.Channels.Parallel.Dial.Count != 1 || a.SentBytes != 135 ||
			a.Channels.Parallel.OpenActive != 1 || b.Channels.Parallel.OpenActive != 0 || b.Channels.Parallel.OpenPeak != 1 ||
			a.Parallel.Retrans != 2 || a.ParallelMaxWriteUS != 502 || a.Parallel.RTTP99US != 55 ||
			b.IntervalMS != 60000 || b.TCPActive != 0 || b.Channels.Parallel.Peak != 1 || b.Channels.Parallel.Dial.Count != 0 ||
			b.Parallel.Retrans != 3 || b.ParallelMaxWriteUS != 43 || b.FlowEnd.Parallel.ClientRead != 1 || b.SentBytes != 14 ||
			tail.IntervalMS != 10000 || tail.SentBytes != 2 {
			t.Fatal(a, b, tail)
		}
	})
}

func TestBoundedRTTSamples(t *testing.T) {
	var w linkWindow
	for range 5000 {
		w.observe(10, 1)
	}
	if got := w.take(); got.Samples != 4096 || got.Skipped != 904 || got.Retrans != 5000 || w.take() != (journal.Link{}) {
		t.Fatal(got)
	}
}

func readJournal(t *testing.T, dir string) []gatewayRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "gateway.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"192.0.2.1", "private.example", "Bearer", "secret"} {
		if bytes.Contains(data, []byte(private)) {
			t.Fatal("raw diagnostic leaked", private)
		}
	}
	var rows []gatewayRecord
	for line := range bytes.Lines(data) {
		var row gatewayRecord
		if err := json.Unmarshal(line, &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows
}

func TestPrimaryDiagnosticHeaders(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	const forged = "00112233445566778899aabbccddeeff"
	const client = forged + forged
	const server = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dir := t.TempDir()
	g := &gateway{diag: journal.NewGateway(dir), buildSHA256: server}
	defer g.diag.Close()
	var ids []string
	for _, values := range [][]string{{client}, nil, {"private.example"}, {client, client}} {
		s := newSession(-1, nil, nil, "bounded")
		req, resp := make(http.Header), make(http.Header)
		req.Set(journal.SessionHeader, forged)
		for _, v := range values {
			req.Add(journal.BuildHeader, v)
		}
		s.begin(g, time.Now(), req, resp)
		s.cancel()
		id := journal.SessionFromHeader(resp.Values(journal.SessionHeader))
		if id == "" || id != s.id || id == forged || resp.Get(journal.BuildHeader) != server {
			t.Fatal("invalid server metadata")
		}
		for _, previous := range ids {
			if id == previous {
				t.Fatal("session ID reused")
			}
		}
		ids = append(ids, id)
	}
	g.diag.Close()
	rows := readJournal(t, dir)
	if len(rows) != len(ids) {
		t.Fatal(len(rows))
	}
	for i, r := range rows {
		expected := ""
		if i == 0 {
			expected = client
		}
		if r.Event != "session_started" || r.SessionID != ids[i] || r.Build != server || r.PeerBuild != expected {
			t.Fatal(i, r)
		}
	}
}

func TestSessionIntervals(t *testing.T) {
	t.Setenv("ROGUE_DIAGNOSTICS", "")
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		log := journal.NewGateway(dir)
		defer log.Close()
		s := newSession(-1, nil, nil, "bounded")
		defer s.cancel()
		s.begin(&gateway{diag: log}, time.Now().Add(-7*time.Millisecond), nil, make(http.Header))
		go s.monitor()
		synctest.Wait()
		s.metrics.slot(mainLink, 1)
		s.metrics.slot(parallelLink, 1)
		s.metrics.slot(parallelLink, -1)
		s.finishedDial(mainLink, time.Millisecond, unix.ECONNREFUSED)
		s.finishedDial(parallelLink, time.Second, context.Canceled)
		s.finishedDial(parallelLink, 2*time.Millisecond, nil)
		s.metrics.flushedHeaders(parallelLink, 300*time.Millisecond, nil)
		s.metrics.received.Add(200)
		s.metrics.sent.Add(300)
		s.streams.Add(3)
		s.parallelStreams.Add(1)
		s.metrics.written(mainLink, 137)
		s.metrics.written(mainLink, 27)
		s.drops[1].Add(5)
		s.expired.Add(3)
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		s.metrics.slot(mainLink, -1)
		s.finishedDial(mainLink, 8*time.Second, context.DeadlineExceeded)
		s.metrics.flushedHeaders(parallelLink, time.Second, context.Canceled)
		s.metrics.received.Add(11)
		s.metrics.sent.Add(17)
		s.streams.Add(1)
		s.metrics.written(mainLink, 49)
		time.Sleep(5 * time.Second)
		s.stop("", "shutdown", errServerStop)
		synctest.Wait()
		s.report(time.Now(), true)
		log.Close()
		rows := readJournal(t, dir)
		if len(rows) != 3 || rows[0].Event != "session_started" || rows[0].SetupMS != 7 ||
			rows[1].Event != "session_stats" || rows[2].Event != "session_ended" || rows[2].Reason != "server_stop" ||
			len(s.id) != 32 || rows[0].SessionID != s.id || rows[1].SessionID != s.id || rows[2].SessionID != s.id {
			t.Fatal(rows)
		}
		first, last, total := rows[1].Stats, rows[2].Stats, rows[2].Totals
		if first.FlowOpen.Parallel.Dial.Count != 2 || first.FlowOpen.Parallel.DialFailed != 1 ||
			first.FlowOpen.Main.Dial.Buckets[0] != 1 || first.FlowOpen.Parallel.HeaderFlush.Buckets[5] != 1 ||
			last.FlowOpen.Parallel.Dial.Count != 0 || last.FlowOpen.Main.Dial.Buckets[9] != 1 ||
			last.FlowOpen.Parallel.HeaderFlushFailed != 1 || total.FlowOpen.Parallel.HeaderFlush.Count != 2 ||
			total.FlowOpen.Parallel.HeaderFlush.SumUS != 1300000 || total.FlowOpen.Main.DialFailed != 2 {
			t.Fatal("incorrect flow opening windows", first.FlowOpen, last.FlowOpen, total.FlowOpen)
		}
		if first.IntervalMS != 900000 || first.ReceivedBytes != 200 || first.SentBytes != 300 || first.TCPPeak != 2 ||
			first.TCPStreams != 4 || first.ParallelStreams != 2 || first.MainMaxWriteUS != 137 || first.UDPDrops != 5 ||
			first.Expired != 3 || first.DialErrors != (journal.DialErrors{Refused: 1}) || first.RSSKiB == 0 {
			t.Fatal(first)
		}
		if last.IntervalMS != 5000 || last.ReceivedBytes != 11 || last.SentBytes != 17 || last.TCPPeak != 1 ||
			last.TCPStreams != 1 || last.ParallelStreams != 0 || last.MainMaxWriteUS != 49 || last.UDPDrops != 0 ||
			last.Expired != 0 || last.DialErrors != (journal.DialErrors{Timeout: 1}) {
			t.Fatal(last)
		}
		if rows[2].DurationMS != 905000 || total.TCPPeak != 2 || total.TCPStreams != 5 || total.MainMaxWriteUS != 137 ||
			total.ReceivedBytes != 211 || total.SentBytes != 317 || total.DialErrors.Refused != 1 || total.DialErrors.Timeout != 1 ||
			s.drops[1].Load() != 5 || s.expired.Load() != 3 || s.streams.Load() != 5 {
			t.Fatal(total)
		}
	})
}

func TestQuietGatewayDay(t *testing.T) {
	t.Setenv("ROGUE_DIAGNOSTICS", "")
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		log := journal.NewGateway(dir)
		defer log.Close()
		s := newSession(-1, nil, nil, "bounded")
		defer s.cancel()
		s.begin(&gateway{diag: log}, time.Now(), nil, make(http.Header))
		go s.monitor()
		synctest.Wait()
		for range 96 {
			s.metrics.received.Add(128000)
			s.metrics.sent.Add(2048000)
			s.streams.Add(1000)
			time.Sleep(15 * time.Minute)
			synctest.Wait()
		}
		s.stop("", "shutdown", errServerStop)
		synctest.Wait()
		s.report(time.Now(), true)
		log.Close()
		rows := readJournal(t, dir)
		if len(rows) != 98 || rows[0].Event != "session_started" {
			t.Fatal("unexpected gateway volume", len(rows))
		}
		for _, r := range rows[1:97] {
			w := r.Stats
			if r.Event != "session_stats" || r.Lost != 0 || r.SessionID != s.id || w.IntervalMS != 900000 ||
				w.TCPStreams != 1000 || w.ReceivedBytes != 128000 || w.SentBytes != 2048000 {
				t.Fatal("incorrect gateway interval", w)
			}
		}
		last := rows[97]
		if last.Event != "session_ended" || last.SessionID != s.id || last.Lost != 0 || last.DurationMS != 86400000 ||
			last.Totals.TCPStreams != 96000 || last.Totals.ReceivedBytes != 96*128000 || last.Totals.SentBytes != 96*2048000 {
			t.Fatal(last)
		}
		info, err := os.Stat(filepath.Join(dir, "gateway.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("24 simulated hours: %d gateway session rows, %d bytes", len(rows), info.Size())
	})
}

func TestLinkWindow(t *testing.T) {
	var m metrics
	w := &m.regular.links[mainLink]
	socket := socketSample{retrans: 12}
	for i := uint32(1); i <= 20; i++ {
		m.observe(&unix.TCPInfo{Rtt: (21 - i) * 1000, Total_retrans: 12 + i}, &socket)
	}
	if got := w.take(); got != (journal.Link{Samples: 20, RTTP50US: 10000, RTTP95US: 19000, RTTP99US: 20000, Retrans: 20}) {
		t.Fatal(got)
	}
	m.observe(&unix.TCPInfo{Rtt: 333, Total_retrans: 34}, &socket)
	if got := w.take(); got != (journal.Link{Samples: 1, RTTP50US: 333, RTTP95US: 333, RTTP99US: 333, Retrans: 2}) {
		t.Fatal(got)
	}
}

func TestServerStopWaitsForFinalReport(t *testing.T) {
	t.Setenv("ROGUE_DIAGNOSTICS", "")
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := t.TempDir()
	log := journal.NewGateway(dir)
	defer log.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	stop := make(chan struct{})
	s := newSession(-1, nil, nil, "bounded")
	defer s.cancel()
	s.begin(&gateway{diag: log}, time.Now(), nil, make(http.Header))
	g := &gateway{config: &tls.Config{Certificates: []tls.Certificate{{}}}, active: s, diag: log, shutdown: stop}
	done := make(chan error, 1)
	go func() { done <- g.serveHTTP(l) }()
	close(stop)
	select {
	case <-s.ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("session not canceled")
	}
	select {
	case <-done:
		t.Fatal("server returned before session cleanup")
	default:
	}
	s.report(time.Now(), true)
	close(s.done)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	log.Close()
	rows := readJournal(t, dir)
	if len(rows) != 2 || rows[1].Reason != "server_stop" || rows[1].Event != "session_ended" {
		t.Fatal(rows)
	}
}

func TestFirstFailureStopsBothLanes(t *testing.T) {
	t.Setenv("ROGUE_DIAGNOSTICS", "")
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	for _, lane := range []string{"main", "udp"} {
		t.Run(lane, func(t *testing.T) {
			dir := t.TempDir()
			log := journal.NewGateway(dir)
			defer log.Close()
			fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd[0])
			defer unix.Close(fd[1])
			main, peer := net.Pipe()
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			s := newSession(fd[0], tls.Server(main, new(tls.Config)), nil, "bounded")
			s.begin(&gateway{diag: log}, time.Now(), nil, make(http.Header))
			defer s.cancel()
			done := make(chan struct{})
			go func() { defer close(done); s.run(main) }()
			// Offer UDP over the primary, attach the second pipe with its proof.
			proof := bytes.Repeat([]byte{7}, 32)
			if _, err = peer.Write(append([]byte{0, 0}, proof...)); err != nil {
				t.Fatal(err)
			}
			udp, remote := net.Pipe()
			defer remote.Close()
			remote.SetDeadline(time.Now().Add(3 * time.Second))
			joined := make(chan bool, 1)
			go func() { joined <- s.join(&udpCandidate{Conn: udp}) }()
			if _, err = remote.Write(proof); err != nil {
				t.Fatal(err)
			}
			var greeting [12]byte
			if _, err = io.ReadFull(remote, greeting[:]); err != nil || string(greeting[:]) != "ROGUE-UDP-1\n" || !<-joined {
				t.Fatal("attach", err, string(greeting[:]))
			}
			bad := peer
			if lane == "udp" {
				bad = remote
			}
			if _, err = bad.Write([]byte{0, 1}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("session still running")
			}
			s.stop("", "shutdown", errServerStop)
			s.report(time.Now(), true)
			log.Close()
			rows := readJournal(t, dir)
			if len(rows) != 4 || rows[1].Event != "udp_connected" || rows[2].Event != "channel_failed" ||
				rows[3].Event != "session_ended" || rows[2].Channel != lane || rows[3].Channel != lane ||
				rows[2].Reason != "invalid_frame" || rows[3].Reason != "invalid_frame" {
				t.Fatal(rows)
			}
		})
	}
}

func TestHandshakePrivacyAndGrouping(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "WARN")
	dir := t.TempDir()
	log := journal.NewGateway(dir)
	sink := handshakeLog{log}
	for range 100 {
		sink.Write([]byte("http: TLS handshake error from 192.0.2.1: tls: failed to verify certificate: private.example"))
	}
	sink.Write([]byte("http: TLS handshake error from 192.0.2.1: secret"))
	sink.Write([]byte("unrelated server message: Bearer secret"))
	log.Log(journal.Event{Name: "gateway_error", Stage: "tun", Err: errors.New("private.example")})
	log.Close()
	rows := readJournal(t, dir)
	if len(rows) != 4 || rows[0].Event != "auth_rejected" || rows[0].Reason != "certificate_invalid" ||
		rows[1].Event != "tls_failed" || rows[2].Event != "gateway_error" || rows[2].Reason != "unknown" || rows[3].Count != 99 {
		t.Fatal(rows)
	}
}
