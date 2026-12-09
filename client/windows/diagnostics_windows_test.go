package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"rogue.local/journal"
)

type clientRow struct {
	Event, Mode, Reason, Stage, Channel string
	Hash                                string `json:"build_sha256"`
	PeerBuild                           string `json:"peer_build_sha256"`
	SessionID                           string `json:"session_id"`
	PreviousID                          string `json:"previous_session_id"`
	Count                               uint64
	Lost                                uint64
	journal.GatewayData
	journal.ClientData
}

func clientRows(t *testing.T, dir string) []clientRow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "client.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("private.example")) || bytes.Contains(data, []byte("192.0.2.4")) {
		t.Fatal("unsafe diagnostic")
	}
	var rows []clientRow
	for line := range bytes.Lines(data) {
		var row clientRow
		if err := json.Unmarshal(line, &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows
}

func TestClientIntervalsAndRecovery(t *testing.T) {
	const first = "11111111111111111111111111111111"
	const next = "22222222222222222222222222222222"
	const peer = first + next
	t.Setenv("ROGUE_LOG_LEVEL", "")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancelCause(t.Context())
		d := startClientLog(dir, "ru-direct")
		d.attempt()
		time.Sleep(time.Second)
		d.observer().admitted(first, peer)
		d.ready(200 * time.Millisecond)
		d.udpReady(30 * time.Millisecond)
		d.metrics.sent.Add(153)
		d.metrics.finishedOpen(false, new(flowOpenTrace), context.Canceled, errApplicationReset, false)
		d.metrics.stream(1)
		d.metrics.stream(1)
		d.metrics.stream(-1)
		d.metrics.directPath().tcp.Add(1)
		time.Sleep(15*time.Minute - time.Second)
		synctest.Wait()
		d.metrics.stream(-1)
		d.metrics.received.Add(207)
		d.metrics.finishedOpen(true, new(flowOpenTrace), context.Canceled, errFlowOpenTimeout, false)
		d.metrics.wintunDrops.Add(3)
		d.metrics.dropped[1].Add(2)
		time.Sleep(time.Second)
		d.failed(relayFailure("udp", "read", fmt.Errorf("192.0.2.4: %w", syscall.ECONNRESET)), true)
		for range 3 {
			time.Sleep(2 * time.Second)
			d.attempt()
			d.failed(relayFailure("main", "connect", context.DeadlineExceeded), true)
		}
		d.metrics.directPath().received.Add(460)
		time.Sleep(2 * time.Second)
		d.attempt()
		d.observer().admitted(next, peer)
		d.ready(20 * time.Millisecond)
		d.metrics.directPath().received.Add(10)
		time.Sleep(time.Second)
		stop(errStopRequested)
		d.finish(ctx, "connect", nil)
		time.Sleep(30 * time.Minute)
	})
	rows := clientRows(t, dir)
	names := []string{"connect_requested", "connected", "udp_connected", "client_stats", "udp_failed", "connection_lost", "reconnecting", "retrying", "retrying", "reconnected", "disconnected"}
	if len(rows) != len(names) {
		for _, r := range rows {
			t.Log(r.Event, r.Count)
		}
		t.Fatal(len(rows))
	}
	for i, n := range names {
		if rows[i].Event != n || rows[i].Mode != "ru-direct" {
			t.Fatal(i, rows[i])
		}
		want, prev := "", ""
		if i >= 1 && i <= 5 {
			want = first
		}
		if i >= 6 && i <= 9 {
			prev = first
		}
		if i >= 9 {
			want = next
		}
		if rows[i].SessionID != want || rows[i].PreviousID != prev {
			t.Fatal(n, rows[i].SessionID, rows[i].PreviousID)
		}
		if (i == 1 || i == 9) && (rows[i].PeerBuild != peer || rows[i].Hash != rows[0].Hash) {
			t.Fatal("build pair missing", n)
		}
	}
	if len(rows[0].Hash) != 64 || rows[1].DurationMS != 1000 || rows[1].Startup.AdmissionUS != 200000 || rows[2].SetupMS != 30 {
		t.Fatal("startup timing")
	}
	window := rows[3].ClientData.Stats
	if window.IntervalMS != 900000 || window.ConnectedMS != 899000 || window.TCPPeak != 2 || window.TCPStreams != 2 ||
		window.SentBytes != 153 || window.Direct.TCP != 1 || window.RSSKiB == 0 || window.PeakRSSKiB < window.RSSKiB ||
		rows[3].ClientData.Totals != (journal.ClientCounters{}) {
		t.Fatal(window)
	}
	if rows[5].Channel != "udp" || rows[5].Stage != "read" || rows[5].Reason != "connection_reset" || rows[5].DurationMS != 900000 ||
		rows[8].Count != 2 || rows[9].Attempts != 4 || rows[9].DowntimeMS != 8000 || rows[9].DirectDuringOutage.ReceivedBytes != 460 {
		t.Fatal("incorrect incident accounting")
	}
	lost := rows[5].ClientData.Stats
	if window.OpenErrorReasons != (journal.OpenErrorReasons{ApplicationReset: 1}) || window.OpenErrors != 1 ||
		window.FlowOpen.Main.CanceledBeforeResponse != 1 || lost.OpenErrorReasons != (journal.OpenErrorReasons{OpenTimeout: 1}) ||
		lost.OpenErrors != 1 || lost.FlowOpen.Parallel.CanceledBeforeResponse != 1 {
		t.Fatal("opening failures across interval and session boundaries", window, lost)
	}
	if lost.IntervalMS != 1000 || lost.ReceivedBytes != 207 || lost.TCPPeak != 1 || lost.ConnectedMS != 1000 || lost.WintunDrops != 3 {
		t.Fatal(lost)
	}
	last := rows[10].ClientData.Stats
	total := rows[10].ClientData.Totals
	if total.OpenErrorReasons != (journal.OpenErrorReasons{ApplicationReset: 1, OpenTimeout: 1}) ||
		total.OpenErrors != 2 || last.OpenErrors != 0 || last.FlowOpen != (journal.FlowLanes[journal.ClientFlowOpen]{}) {
		t.Fatal("opening failures across reconnect", last, total)
	}
	if rows[10].Reason != "user_stop" || last.IntervalMS != 9000 || last.ConnectedMS != 1000 || last.TCPPeak != 0 || last.TCPStreams != 0 ||
		last.SentBytes != 0 || last.ReceivedBytes != 0 || total.SentBytes != 153 || total.ReceivedBytes != 207 || total.WintunDrops != 3 ||
		total.UDPDrops != 2 || total.Reconnects != 1 || total.DowntimeMS != 8000 || total.ConnectedMS != 901000 || total.TCPPeak != 2 ||
		total.Direct.ReceivedBytes != 470 || total.DirectDuringOutage.ReceivedBytes != 460 || total.CPUUS != window.CPUUS+lost.CPUUS+last.CPUUS {
		t.Fatal(last, total)
	}
}

func TestQuietClientDay(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	const id = "0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancelCause(t.Context())
		d := startClientLog(dir, "full")
		d.attempt()
		d.observer().admitted(id, id+id)
		d.ready(time.Millisecond)
		d.udpReady(time.Millisecond)
		for range 96 {
			for range 1000 {
				d.metrics.stream(1)
				d.metrics.sent.Add(128)
				d.metrics.received.Add(2048)
				d.metrics.stream(-1)
			}
			time.Sleep(15 * time.Minute)
			synctest.Wait()
		}
		stop(errStopRequested)
		d.finish(ctx, "connect", nil)
	})
	rows := clientRows(t, dir)
	if len(rows) != 100 || rows[0].Event != "connect_requested" || rows[1].Event != "connected" || rows[2].Event != "udp_connected" {
		t.Fatal("unexpected client volume", len(rows))
	}
	for _, r := range rows[3:99] {
		w := r.ClientData.Stats
		if r.Event != "client_stats" || r.Lost != 0 || r.SessionID != id || w.IntervalMS != 900000 || w.TCPStreams != 1000 ||
			w.SentBytes != 128000 || w.ReceivedBytes != 2048000 || w.TCPPeak != 1 {
			t.Fatal("incorrect client interval", w)
		}
	}
	last := rows[99]
	total := last.ClientData.Totals
	if last.Event != "disconnected" || last.SessionID != id || last.Lost != 0 || total.ConnectedMS != 86400000 ||
		total.TCPStreams != 96000 || total.SentBytes != 96*128000 || total.ReceivedBytes != 96*2048000 {
		t.Fatal(total)
	}
	info, err := os.Stat(filepath.Join(dir, "client.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("24 simulated hours: %d client rows, %d bytes", len(rows), info.Size())
}

func TestClientRecoveryWithUnavailableJournal(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.WriteFile(dir, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	const first = "11111111111111111111111111111111"
	const next = "22222222222222222222222222222222"
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancelCause(t.Context())
		d := startClientLog(dir, "ru-direct")
		d.attempt()
		d.observer().admitted(first, first+next)
		d.ready(time.Millisecond)
		d.udpReady(time.Millisecond)
		d.metrics.sent.Add(1234)
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		d.failed(relayFailure("udp", "read", io.EOF), true)
		synctest.Wait()
		// Only the file in this test's temporary directory blocks logging.
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		d.attempt()
		d.observer().admitted(next, first+next)
		d.ready(time.Millisecond)
		stop(errStopRequested)
		d.finish(ctx, "connect", nil)
	})
	rows := clientRows(t, dir)
	if len(rows) != 2 || rows[0].Event != "reconnected" || rows[0].Lost != 7 || rows[0].PreviousID != first || rows[0].SessionID != next ||
		rows[1].Event != "disconnected" || rows[1].Lost != 0 || rows[1].ClientData.Totals.SentBytes != 1234 ||
		rows[1].ClientData.Totals.DowntimeMS != 2000 {
		t.Fatal("incorrect recovery after journal outage", rows)
	}
}

func TestClientPathChangesAndPendingOutage(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		d := startClientLog(dir, "ru-direct")
		d.fallback(errors.New("private.example"))
		d.attempt()
		d.ready(time.Millisecond)
		d.failed(&pathChange{reason: "route_changed"}, true)
		time.Sleep(3 * time.Second)
		d.attempt()
		d.ready(time.Millisecond)
		d.failed(&pathChange{reason: "suspend_gap", gapMS: 15000}, true)
		time.Sleep(4 * time.Second)
		d.finish(t.Context(), "connect", nil)
	})
	rows := clientRows(t, dir)
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Event]++
		if r.Event != "connect_requested" && r.Mode != "full" {
			t.Fatal(r.Event, r.Mode)
		}
		if r.Event == "suspend_gap" && r.GapMS != 15000 {
			t.Fatal("gap lost")
		}
	}
	final := rows[len(rows)-1]
	if counts["mode_fallback"] != 1 || counts["network_changed"] != 1 || counts["suspend_gap"] != 1 || counts["connection_lost"] != 2 ||
		final.Reason != "interrupt" || final.ClientData.Totals.DowntimeMS != 7000 || final.ClientData.Totals.Reconnects != 1 {
		t.Fatal(counts, final)
	}
}

func TestWindowsDiagnostics(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	dir := t.TempDir()
	log := journal.NewClient(dir)
	logPolicy(log, "full", "policy", 4, 4, nil)
	logPolicy(log, "split", "verify", 0, 4, nil)
	logPolicy(log, "full", "policy", 4, 0, &guardError{"GuardPolicy", 0x80320001})
	logWindowsError(log, "adapter_error", "full", "dns", fmt.Errorf("private.example: %w", syscall.Errno(5)))
	log.Close()
	rows := clientRows(t, dir)
	if len(rows) != 3 || rows[0].Reason != "policy_mismatch" || rows[0].Blocks.Expected != 0 || rows[0].Blocks.Installed != 4 ||
		rows[1].WindowsCode != 0x80320001 || rows[2].Stage != "dns" || rows[2].WindowsCode != 5 {
		t.Fatal(rows)
	}
}

func TestSessionIDAcrossLegacyRecovery(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	const id = "0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		d := startClientLog(dir, "full")
		d.attempt()
		d.observer().admitted(id, id+id)
		d.ready(time.Millisecond)
		d.failed(io.EOF, true)
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		d.attempt()
		d.observer().admitted("", "")
		d.ready(time.Millisecond)
		d.udpReady(time.Millisecond)
		d.finish(t.Context(), "connect", nil)
	})
	var offline, recovered, udp, stopped bool
	for _, row := range clientRows(t, dir) {
		switch row.Event {
		case "client_stats":
			offline = row.SessionID == "" && row.PreviousID == id && row.ClientData.Stats.DowntimeMS == 900000
		case "reconnected":
			recovered = row.SessionID == "" && row.PreviousID == id && row.PeerBuild == ""
		case "udp_connected":
			udp = row.SessionID == "" && row.PreviousID == ""
		case "disconnected":
			stopped = row.SessionID == "" && row.PreviousID == ""
		}
	}
	if !offline || !recovered || !udp || !stopped {
		t.Fatal("stale session metadata", offline, recovered, udp, stopped)
	}
}

func TestActivationFailureUsesAdmittedSession(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	const id = "0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	d := startClientLog(dir, "full")
	d.attempt()
	d.observer().admitted(id, id+id)
	logPolicy(d, "full", "verify", 4, 2, nil)
	d.finish(t.Context(), "verify", errLocalSetup)
	rows := clientRows(t, dir)
	if len(rows) != 3 || rows[0].SessionID != "" || rows[1].Event != "wfp_error" || rows[1].SessionID != id ||
		rows[2].Event != "connect_failed" || rows[2].SessionID != id {
		t.Fatal("activation failure lost its gateway ID")
	}
}

func TestUDPFailureOwnsRelayShutdown(t *testing.T) {
	addr, config := testWebGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/packets":
			w.Write([]byte(flowGreeting))
			w.(http.Flusher).Flush()
			var invitation [34]byte
			if _, err := io.ReadFull(r.Body, invitation[:]); err != nil {
				t.Error(err)
			}
			<-r.Context().Done()
		case "/datagrams":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Error("unexpected channel")
		}
	}), true)
	dev := bridgeDevice{in: make(chan []byte, 1)}
	dev.in <- packet(40, true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	metrics := new(clientMetrics)
	err := observedRelay(ctx, dev, addr, config, nil, relayObserver{metrics: metrics, udpReady: func(time.Duration) { t.Error("rejected UDP channel marked ready") }})
	e := clientFailure("full", "connect", err)
	if e.Channel != "udp" || e.Stage != "connect" || e.Reason != "gateway_unavailable" || metrics.sent.Load() != 40 {
		t.Fatal(e, metrics.sent.Load())
	}
}
