package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"rogue.local/journal"

	"rogue.local/core"
)

var errStopRequested = errors.New("disconnect requested")

type pathChange struct {
	reason string
	gapMS  int64
}

func (p *pathChange) Error() string { return p.reason }

type clientPeriod struct {
	last     time.Time
	previous journal.ClientCounters
}

type clientLog struct {
	log                   *journal.Logger
	metrics               core.Metrics
	mu                    sync.Mutex
	timer                 *time.Timer
	minuteTimer           *time.Timer
	mode                  string
	build, peerBuild      string
	sessionID, previousID string
	startup               journal.Startup
	started, online, lost time.Time
	connected, down       time.Duration
	attempts, reconnects  int
	regular, minute       clientPeriod
	offlineAtLoss         journal.DirectCounters
	usage                 func() (int64, uint64, uint64)
	cpuStart, cpuElapsed  int64
}

func executableHash() string {
	name, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return ""
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func startClientLog(dir, mode string) *clientLog {
	return startClientLogWithUsage(dir, mode, processUsage)
}

func startClientLogWithUsage(dir, mode string, usage func() (int64, uint64, uint64)) *clientLog {
	now := time.Now()
	cpu, _, _ := usage()
	d := &clientLog{log: journal.NewClient(dir), started: now, regular: clientPeriod{last: now}, mode: mode,
		build: executableHash(), usage: usage, cpuStart: cpu}
	d.log.Log(journal.Event{Name: "connect_requested", Mode: mode, BuildSHA256: d.build, Transport: "http2_flows"})
	const interval = 15 * time.Minute
	d.mu.Lock()
	d.timer = time.AfterFunc(interval, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.timer == nil {
			return
		}
		data := d.sample(time.Now(), false)
		data.Totals = journal.ClientCounters{}
		d.log.Log(journal.Event{Name: "client_stats", Mode: d.mode, SessionID: d.sessionID, PreviousSessionID: d.previousID, Client: data})
		d.timer.Reset(interval)
	})
	d.mu.Unlock()
	return d
}

func (d *clientLog) observer() core.Observer {
	return core.Observer{Metrics: &d.metrics, BuildSHA256: d.build, UDPReady: d.udpReady,
		Admitted: func(id, peerBuild string) {
			d.mu.Lock()
			d.sessionID, d.peerBuild = id, peerBuild
			d.mu.Unlock()
		}}
}

// Windows setup can still fail after the gateway greeting. Associate those
// errors with the admitted session even before the UI reports "connected".
func (d *clientLog) Log(e journal.Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e.SessionID = d.sessionID
	d.log.Log(e)
}

func (d *clientLog) fallback(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mode = "full"
	d.log.Log(journal.Event{Name: "mode_fallback", Mode: d.mode, Stage: "geo", Err: err})
}

func (d *clientLog) attempt() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessionID, d.peerBuild = "", ""
	d.attempts++
	d.log.Log(journal.Event{Name: "connect_attempt", Mode: d.mode, PreviousSessionID: d.previousID})
}

func (d *clientLog) ready(admission time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	d.log.FlushRepeats()
	e := journal.Event{Name: "connected", Mode: d.mode, SessionID: d.sessionID, BuildSHA256: d.build, PeerBuildSHA256: d.peerBuild,
		Client: journal.ClientData{Attempts: d.attempts}}
	if d.lost.IsZero() {
		d.startup.AdmissionUS = admission.Microseconds()
		e.Client.Startup = d.startup
		e.Data.DurationMS = now.Sub(d.started).Milliseconds()
	} else {
		duration := now.Sub(d.lost)
		d.down += duration
		d.reconnects++
		d.lost = time.Time{}
		d.metrics.Outage.Store(false)
		e.Client.DirectDuringOutage = core.DirectDelta(d.metrics.Offline.Snapshot(), d.offlineAtLoss)
		e.Name = "reconnected"
		e.PreviousSessionID, d.previousID = d.previousID, ""
		e.Client.DowntimeMS = duration.Milliseconds()
	}
	d.attempts = 0
	d.online = now
	d.log.Log(e)
	if d.log.Minutes() {
		// Exclude downtime and any prior session. No relay worker has
		// started yet. A queued callback must not touch the next session.
		d.sample(now, true)
		var timer *time.Timer
		timer = time.AfterFunc(journal.UntilMinute(now), func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.minuteTimer != timer {
				return
			}
			d.reportMinute(time.Now())
			timer.Reset(journal.UntilMinute(time.Now()))
		})
		d.minuteTimer = timer
	}
}

func (d *clientLog) reportMinute(now time.Time) {
	window := d.sample(now, true).Stats
	d.log.Log(journal.Event{Name: "client_minute", Mode: d.mode, SessionID: d.sessionID, Client: journal.ClientData{Stats: window}})
}

func (d *clientLog) endMinutes(now time.Time) {
	if d.minuteTimer != nil {
		d.minuteTimer.Stop()
		d.minuteTimer = nil
		d.reportMinute(now)
	}
}

func (d *clientLog) udpReady(elapsed time.Duration) {
	d.Log(journal.Event{Name: "udp_connected", Mode: d.mode, Channel: "udp", Data: journal.GatewayData{SetupMS: elapsed.Milliseconds()}})
}

func clientFailure(mode, stage string, err error) journal.Event {
	e := journal.Event{Mode: mode, Stage: stage, Err: err}
	var relay *core.RelayError
	if errors.As(err, &relay) {
		e.Stage, e.Channel = relay.Stage, relay.Channel
	}
	var cert *tls.CertificateVerificationError
	var change *pathChange
	switch {
	case errors.As(err, &change):
		e.Reason = change.reason
	case errors.As(err, &cert):
		e.Stage = "tls"
	case errors.Is(err, core.ErrIncompatibleGateway):
		e.Stage, e.Reason = "protocol", "incompatible_gateway"
	case errors.Is(err, errNoUplink):
		e.Stage, e.Reason = "routes", "no_uplink"
	case errors.Is(err, core.ErrGatewayUnavailable):
		e.Reason = "gateway_unavailable"
	case errors.Is(err, core.ErrNotAdmitted):
		e.Reason = "not_admitted"
	case errors.Is(err, errLocalSetup):
		e.Reason = "setup_failed"
	}
	return e
}

// Called once per ended attempt, after joining all the relay goroutines.
// A path notification owns the cancellation it caused, not a later pipe EOF.
func (d *clientLog) failed(err error, retry bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	e := clientFailure(d.mode, "connect", err)
	e.SessionID, e.PreviousSessionID = d.sessionID, d.previousID
	var change *pathChange
	if errors.As(err, &change) {
		e.Name = "network_changed"
		if change.gapMS > 0 {
			e.Name = "suspend_gap"
			e.Client.GapMS = change.gapMS
		}
		d.log.Log(e)
	} else if e.Channel == "udp" {
		e.Name = "udp_failed"
		d.log.Log(e)
	} else if e.Channel == "tun" {
		adapter := e
		adapter.Name = "adapter_error"
		adapter.Client.WindowsCode = windowsCode(err)
		d.log.Log(adapter)
	}
	if !d.online.IsZero() {
		d.endMinutes(now)
		duration := now.Sub(d.online)
		d.connected += duration
		d.online, d.lost = time.Time{}, now
		d.offlineAtLoss = d.metrics.Offline.Snapshot()
		d.metrics.Outage.Store(true)
		e.Name = "connection_lost"
		e.Data.DurationMS = duration.Milliseconds()
		// End the partial window on this row, so the next session's
		// traffic cannot be attributed to the preceding session or vice versa.
		e.Client.Stats = d.sample(now, false).Stats
		d.previousID, d.sessionID, d.peerBuild = d.sessionID, "", ""
		d.log.Log(e)
		if retry {
			d.log.Log(journal.Event{Name: "reconnecting", Mode: d.mode, PreviousSessionID: d.previousID})
		}
	} else if retry && change == nil {
		e.Name = "retrying"
		d.log.Log(e)
	}
}

func (d *clientLog) sample(now time.Time, minute bool) journal.ClientData {
	p := &d.regular
	if minute {
		p = &d.minute
	}
	totals, window := d.metrics.WindowSnapshot(minute)
	connected, down := d.connected, d.down
	if !d.online.IsZero() {
		connected += now.Sub(d.online)
	}
	if !d.lost.IsZero() {
		down += now.Sub(d.lost)
	}
	totals.ConnectedMS, totals.DowntimeMS, totals.Reconnects = connected.Milliseconds(), down.Milliseconds(), d.reconnects
	cpu, rss, high := d.usage()
	// Both cadences share the connect baseline. On a failed read keep
	// the last valid total, or wait for the first successful baseline.
	if d.cpuStart < 0 {
		d.cpuStart = cpu
	}
	d.cpuElapsed = max(d.cpuElapsed, cpu-d.cpuStart)
	totals.CPUUS = d.cpuElapsed
	window.IntervalMS, window.EndUnixMS = now.Sub(p.last).Milliseconds(), now.UnixMilli()
	window.ClientCounters = core.ClientDelta(totals, p.previous, window.TCPPeak)
	window.RSSKiB, window.PeakRSSKiB = rss, high
	p.last, p.previous = now, totals
	return journal.ClientData{Stats: window, Totals: totals}
}

func (d *clientLog) finish(ctx context.Context, stage string, failure error) {
	d.mu.Lock()
	d.timer.Stop()
	d.timer = nil
	now := time.Now()
	d.endMinutes(now)
	data := d.sample(now, false)
	d.log.FlushRepeats()
	reason := "interrupt"
	if errors.Is(context.Cause(ctx), errStopRequested) {
		reason = "user_stop"
	}
	if failure != nil {
		e := clientFailure(d.mode, stage, failure)
		e.SessionID, e.PreviousSessionID = d.sessionID, d.previousID
		e.Name = "connect_failed"
		e.Data.DurationMS = now.Sub(d.started).Milliseconds()
		e.Client.Attempts = d.attempts
		if d.online.IsZero() && d.lost.IsZero() {
			e.Client = data
			e.Client.Attempts = d.attempts
		}
		d.log.Log(e)
		reason = "setup_failed"
	}
	if failure == nil || !d.online.IsZero() || !d.lost.IsZero() {
		d.log.Log(journal.Event{Name: "disconnected", Mode: d.mode, Reason: reason, SessionID: d.sessionID, PreviousSessionID: d.previousID,
			Data: journal.GatewayData{DurationMS: now.Sub(d.started).Milliseconds()}, Client: data})
	}
	d.mu.Unlock()
	d.log.Close()
}

type eventLogger interface{ Log(journal.Event) }

func windowsCode(err error) uint32 {
	var code syscall.Errno
	errors.As(err, &code)
	return uint32(code)
}

func logWindowsError(log eventLogger, name, mode, stage string, err error) {
	log.Log(journal.Event{Name: name, Mode: mode, Stage: stage, Err: err, Client: journal.ClientData{WindowsCode: windowsCode(err)}})
}

func logPolicy(log eventLogger, mode, stage string, expected, actual uint32, err error) {
	if err != nil {
		logWindowsError(log, "wfp_error", mode, stage, err)
	} else if expected != actual {
		log.Log(journal.Event{Name: "wfp_error", Mode: mode, Stage: stage, Reason: "policy_mismatch",
			Client: journal.ClientData{Blocks: journal.BlockCounts{Expected: expected, Installed: actual}}})
	}
}

var processMemory = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func processUsage() (cpuUS int64, rssKiB, peakKiB uint64) {
	cpuUS = -1
	h := windows.CurrentProcess()
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		ticks := func(t windows.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) }
		cpuUS = (ticks(kernel) + ticks(user)) / 10
	}
	// PROCESS_MEMORY_COUNTERS uses SIZE_T for all fields after PageFaultCount.
	var counters struct {
		Size, PageFaults           uint32
		PeakWorkingSet, WorkingSet uintptr
		QuotaAndPagefile           [6]uintptr
	}
	counters.Size = uint32(unsafe.Sizeof(counters))
	if processMemory.Find() == nil {
		if ok, _, _ := processMemory.Call(uintptr(h), uintptr(unsafe.Pointer(&counters)), uintptr(counters.Size)); ok != 0 {
			rssKiB, peakKiB = uint64(counters.WorkingSet)/1024, uint64(counters.PeakWorkingSet)/1024
		}
	}
	return
}
