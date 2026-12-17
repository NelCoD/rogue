package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"rogue.local/journal"

	"rogue.local/core"
)

type clientRow struct {
	Minute                              *journal.ClientWindow `json:"client_minute_stats"`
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

func TestCPUStartsAtConnectAndSharesMinuteBaseline(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	t.Setenv("ROGUE_DIAGNOSTICS", "1")
	var cpu int64
	read := func() (int64, uint64, uint64) { return cpu, 0, 0 }
	for _, baseline := range []int64{1000, 8000, -1} {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			cpu = baseline
			d := startClientLogWithUsage(dir, "full", read)
			if baseline < 0 {
				// A later successful sample must not count previous connections.
				cpu = 12000
				d.sample(time.Now(), false)
			}
			cpu += 5
			d.ready(time.Millisecond)
			cpu += 7
			first := d.sample(time.Now(), false)
			minute := d.sample(time.Now(), true)
			if first.Stats.CPUUS != 12 || first.Totals.CPUUS != 12 || minute.Stats.CPUUS != 7 {
				t.Fatal("prior process CPU or pre-admission CPU leaked", baseline, first.Stats.CPUUS, minute.Stats.CPUUS)
			}
			cpu += 4
			if got := d.sample(time.Now(), true).Stats.CPUUS; got != 4 {
				t.Fatal("minute cursor changed", got)
			}
			cpu = -1
			d.finish(t.Context(), "connect", nil)
		})
		rows := clientRows(t, dir)
		last := rows[len(rows)-1]
		if last.ClientData.Totals.CPUUS != 16 || last.ClientData.Stats.CPUUS != 4 {
			t.Fatal("unavailable CPU counter lost observed work", last.ClientData.Totals.CPUUS)
		}
	}
}

func TestClientMinuteWindowsAndReconnect(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	t.Setenv("ROGUE_DIAGNOSTICS", "1")
	const first = "11111111111111111111111111111111"
	const next = "22222222222222222222222222222222"
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		d := startClientLog(dir, "full")
		d.attempt()
		time.Sleep(5 * time.Second)
		d.observer().Admitted(first, "")
		d.ready(time.Millisecond)
		d.metrics.Stream(1)
		d.metrics.Sent.Add(10)
		time.Sleep(55 * time.Second)
		synctest.Wait()
		d.metrics.Sent.Add(17)
		d.metrics.Stream(-1)
		time.Sleep(14 * time.Minute)
		synctest.Wait()
		time.Sleep(2 * time.Second)
		d.metrics.Sent.Add(4)
		d.failed(io.EOF, true)
		time.Sleep(time.Minute)
		d.attempt()
		d.observer().Admitted(next, "")
		d.ready(time.Millisecond)
		time.Sleep(3 * time.Second)
		d.metrics.Sent.Add(8)
		d.finish(t.Context(), "connect", nil)
		time.Sleep(time.Minute)
	})
	var minutes []clientRow
	var regular, total uint64
	for _, r := range clientRows(t, dir) {
		switch r.Event {
		case "client_minute":
			if r.Minute == nil || r.Minute.EndUnixMS == 0 || r.ClientData.Stats != (journal.ClientWindow{}) ||
				r.ClientData.Totals != (journal.ClientCounters{}) || r.Lost != 0 {
				t.Fatal("minute mixed with regular data")
			}
			minutes = append(minutes, r)
		case "client_stats":
			regular += r.ClientData.Stats.SentBytes
			if r.ClientData.Stats.TCPPeak != 1 || r.ClientData.Stats.IntervalMS != 900000 {
				t.Fatal("regular peak reset")
			}
		case "disconnected":
			total = r.ClientData.Totals.SentBytes
		}
	}
	if len(minutes) != 17 || regular != 27 || total != 39 {
		t.Fatal(len(minutes), regular, total)
	}
	if minutes[0].Minute.IntervalMS != 55000 || minutes[0].Minute.TCPActive != 1 || minutes[0].Minute.SentBytes != 10 ||
		minutes[1].Minute.IntervalMS != 60000 || minutes[1].Minute.SentBytes != 17 || minutes[1].Minute.TCPPeak != 1 ||
		minutes[15].SessionID != first || minutes[15].Minute.IntervalMS != 2000 || minutes[15].Minute.SentBytes != 4 ||
		minutes[16].SessionID != next || minutes[16].Minute.IntervalMS != 3000 || minutes[16].Minute.SentBytes != 8 ||
		minutes[16].Minute.DowntimeMS != 0 {
		t.Fatal("incorrect session boundary")
	}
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
	t.Setenv("ROGUE_DIAGNOSTICS", "")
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
		d.observer().Admitted(first, peer)
		d.ready(200 * time.Millisecond)
		d.udpReady(30 * time.Millisecond)
		d.metrics.Sent.Add(153)
		d.metrics.FinishedOpen(false, new(core.FlowOpenTrace), context.Canceled, core.ErrApplicationReset, false)
		d.metrics.Stream(1)
		d.metrics.Stream(1)
		d.metrics.Stream(-1)
		d.metrics.DirectPath().TCP.Add(1)
		time.Sleep(15*time.Minute - time.Second)
		synctest.Wait()
		d.metrics.Stream(-1)
		d.metrics.Received.Add(207)
		d.metrics.FinishedOpen(true, new(core.FlowOpenTrace), context.Canceled, core.ErrFlowOpenTimeout, false)
		d.metrics.WintunDrops.Add(3)
		d.metrics.Dropped[1].Add(2)
		time.Sleep(time.Second)
		d.failed(core.RelayFailure("udp", "read", fmt.Errorf("192.0.2.4: %w", syscall.ECONNRESET)), true)
		for range 3 {
			time.Sleep(2 * time.Second)
			d.attempt()
			d.failed(core.RelayFailure("main", "connect", context.DeadlineExceeded), true)
		}
		d.metrics.DirectPath().Received.Add(460)
		time.Sleep(2 * time.Second)
		d.attempt()
		d.observer().Admitted(next, peer)
		d.ready(20 * time.Millisecond)
		d.metrics.DirectPath().Received.Add(10)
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
	t.Setenv("ROGUE_DIAGNOSTICS", "")
	t.Setenv("ROGUE_LOG_LEVEL", "")
	const id = "0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancelCause(t.Context())
		d := startClientLog(dir, "full")
		d.attempt()
		d.observer().Admitted(id, id+id)
		d.ready(time.Millisecond)
		d.udpReady(time.Millisecond)
		for range 96 {
			for range 1000 {
				d.metrics.Stream(1)
				d.metrics.Sent.Add(128)
				d.metrics.Received.Add(2048)
				d.metrics.Stream(-1)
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
	t.Setenv("ROGUE_DIAGNOSTICS", "")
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
		d.observer().Admitted(first, first+next)
		d.ready(time.Millisecond)
		d.udpReady(time.Millisecond)
		d.metrics.Sent.Add(1234)
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		d.failed(core.RelayFailure("udp", "read", io.EOF), true)
		synctest.Wait()
		// Only the file in this test's temporary directory blocks logging.
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		d.attempt()
		d.observer().Admitted(next, first+next)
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
	logPolicy(log, "ru-direct", "verify", 4, 3, nil)
	logPolicy(log, "full", "policy", 4, 0, &guardError{"GuardPolicy", 0x80320001})
	logWindowsError(log, "adapter_error", "full", "dns", fmt.Errorf("private.example: %w", syscall.Errno(5)))
	log.Close()
	rows := clientRows(t, dir)
	if len(rows) != 3 || rows[0].Reason != "policy_mismatch" || rows[0].Blocks.Expected != 4 || rows[0].Blocks.Installed != 3 ||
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
		d.observer().Admitted(id, id+id)
		d.ready(time.Millisecond)
		d.failed(io.EOF, true)
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		d.attempt()
		d.observer().Admitted("", "")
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
	d.observer().Admitted(id, id+id)
	logPolicy(d, "full", "verify", 4, 2, nil)
	d.finish(t.Context(), "verify", errLocalSetup)
	rows := clientRows(t, dir)
	if len(rows) != 3 || rows[0].SessionID != "" || rows[1].Event != "wfp_error" || rows[1].SessionID != id ||
		rows[2].Event != "connect_failed" || rows[2].SessionID != id {
		t.Fatal("activation failure lost its gateway ID")
	}
}
