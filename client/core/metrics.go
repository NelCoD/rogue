package core

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"rogue.local/journal"
)

// Shared by successive relays and direct bridges of one connect worker.
// Packet handling never waits for telemetry I/O or the reporting timer.
type Metrics struct {
	Sent, Received  atomic.Uint64
	WintunDrops     atomic.Uint64
	Dropped         [2]atomic.Uint64
	Outage          atomic.Bool
	direct, Offline directMetrics

	mu             sync.Mutex
	streams        uint64
	activity       journal.Activity
	lifetimePeak   int
	openReasons    journal.OpenErrorReasons
	flowOpen       journal.FlowLanes[journal.ClientFlowOpen]
	flowEnd        journal.FlowLanes[journal.ClientFlowEnd]
	main, parallel flowMeasurements
	batches        [2]journal.BatchTimings
}

type flowMeasurements struct {
	activity, opened                            journal.Activity
	firstByte, lifetime, recordWait, localWrite journal.Timing
}

func (m *Metrics) measurements(parallel bool) *flowMeasurements {
	if parallel {
		return &m.parallel
	}
	return &m.main
}

func (f *flowMeasurements) snapshot(minute bool) journal.ChannelStats {
	active, peak := f.activity.Snapshot(minute)
	open, openPeak := f.opened.Snapshot(minute)
	return journal.ChannelStats{Active: active, Peak: peak, OpenActive: open, OpenPeak: openPeak, FirstByte: f.firstByte.Snapshot(minute),
		Lifetime: f.lifetime.Snapshot(minute), RecordWait: f.recordWait.Snapshot(minute), LocalWrite: f.localWrite.Snapshot(minute)}
}

// net/http trace callbacks may run concurrently, including during cancellation.
type FlowOpenTrace struct {
	mu                 sync.Mutex
	headers, firstByte time.Time
}

func (t *FlowOpenTrace) wroteHeaders() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.headers.IsZero() {
		t.headers = time.Now()
	}
}

func (t *FlowOpenTrace) gotFirstByte() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.firstByte.IsZero() {
		t.firstByte = time.Now()
	}
}

func (m *Metrics) FinishedOpen(parallel bool, trace *FlowOpenTrace, err, cause error, stopping bool) {
	trace.mu.Lock()
	headers, firstByte := trace.headers, trace.firstByte
	trace.mu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	lane := m.flowOpen.Lane(parallel)
	lane.Attempts++
	if err == nil {
		lane.Opened++
		m.measurements(parallel).opened.Add(1)
	}
	if !firstByte.IsZero() {
		// The read goroutine can receive a reply before the write goroutine
		// reports WroteHeaders. Both callbacks then measure a zero lower bound.
		var elapsed time.Duration
		if !headers.IsZero() {
			elapsed = max(0, firstByte.Sub(headers))
		}
		lane.FirstByte.Observe(elapsed)
		// Keep the legacy lower bound, but only rank ordered timestamps.
		if !headers.IsZero() && !firstByte.Before(headers) {
			m.measurements(parallel).firstByte.Observe(elapsed)
		}
	}
	if err != nil && cause != nil && firstByte.IsZero() {
		lane.CanceledBeforeResponse++
	}
	if err == nil || stopping {
		return
	}
	r := &m.openReasons
	var status flowHTTPStatus
	switch {
	case errors.As(err, &status):
		switch status {
		case http.StatusNotFound:
			r.HTTP404++
		case http.StatusBadGateway:
			r.HTTP502++
		case http.StatusServiceUnavailable:
			r.HTTP503++
		default:
			r.HTTPOther++
		}
	case cause == ErrApplicationReset:
		r.ApplicationReset++
	case cause == ErrFlowOpenTimeout:
		r.OpenTimeout++
	case errors.Is(err, ErrNotAdmitted), errors.Is(err, ErrIncompatibleGateway):
		r.Protocol++
	default:
		r.Transport++
	}
}

type directMetrics struct {
	Sent, Received, TCP, UDP, Failures atomic.Uint64
}

func (m *Metrics) DirectPath() *directMetrics {
	if m.Outage.Load() {
		return &m.Offline
	}
	return &m.direct
}

func (m *Metrics) Stream(delta int) {
	m.stream(false, delta)
}

func (m *Metrics) stream(parallel bool, delta int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activity.Add(delta)
	m.measurements(parallel).activity.Add(delta)
	if delta > 0 {
		m.streams++
		m.lifetimePeak = max(m.lifetimePeak, m.activity.Current())
	}
}

func (m *Metrics) finishedFlow(parallel bool, elapsed time.Duration, stage flowStage, err, cause error, stopping bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.measurements(parallel).lifetime.Observe(elapsed)
	m.measurements(parallel).opened.Add(-1)
	end := m.flowEnd.Lane(parallel)
	r := &end.Aborted
	switch {
	case err == nil:
		end.Completed++
	case stopping:
		end.SessionCanceled++
	case cause == ErrApplicationReset:
		r.LocalCancel++
	case errors.Is(err, context.Canceled):
		r.Canceled++
	case journal.Code(err) == "timeout":
		r.Timeout++
	case stage == invalidEnd:
		r.InvalidEnd++
	case stage == oversizedRecord:
		r.Oversized++
	case stage == tunnelRead:
		r.TunnelRead++
	case stage == localWrite:
		r.LocalWrite++
	case stage == localCloseWrite:
		r.LocalCloseWrite++
	default:
		r.Other++
	}
}

func (d *directMetrics) Snapshot() journal.DirectCounters {
	return journal.DirectCounters{SentBytes: d.Sent.Load(), ReceivedBytes: d.Received.Load(),
		TCP: d.TCP.Load(), UDP: d.UDP.Load(), Errors: d.Failures.Load()}
}

func (m *Metrics) Snapshot() (journal.ClientCounters, int) {
	totals, window := m.WindowSnapshot(false)
	return totals, window.TCPPeak
}

// WindowSnapshot returns cumulative counters and the non-additive
// measurements for just this cadence, under one lifecycle lock.
func (m *Metrics) WindowSnapshot(minute bool) (journal.ClientCounters, journal.ClientWindow) {
	d, o := m.direct.Snapshot(), m.Offline.Snapshot()
	d.SentBytes += o.SentBytes
	d.ReceivedBytes += o.ReceivedBytes
	d.TCP += o.TCP
	d.UDP += o.UDP
	d.Errors += o.Errors
	m.mu.Lock()
	defer m.mu.Unlock()
	var w journal.ClientWindow
	w.TCPActive, w.TCPPeak = m.activity.Snapshot(minute)
	w.Channels.Main = m.main.snapshot(minute)
	w.Channels.Parallel = m.parallel.snapshot(minute)
	w.TimingPrecision = journal.ChannelPrecision()
	m.batches[0].Snapshot(&w.Channels.Main, minute)
	m.batches[1].Snapshot(&w.Channels.UDP, minute)
	return journal.ClientCounters{
		SentBytes: m.Sent.Load(), ReceivedBytes: m.Received.Load(),
		TCPStreams: m.streams, TCPPeak: m.lifetimePeak, OpenErrors: m.openReasons.Total(),
		Aborted: m.flowEnd.Main.Aborted.Total() + m.flowEnd.Parallel.Aborted.Total(), FlowEnd: m.flowEnd,
		OpenErrorReasons: m.openReasons, FlowOpen: m.flowOpen,
		WintunDrops: m.WintunDrops.Load(), MainDrops: m.Dropped[0].Load(), UDPDrops: m.Dropped[1].Load(),
		Direct: d, DirectDuringOutage: o,
	}, w
}

func DirectDelta(now, prev journal.DirectCounters) journal.DirectCounters {
	return journal.DirectCounters{SentBytes: now.SentBytes - prev.SentBytes, ReceivedBytes: now.ReceivedBytes - prev.ReceivedBytes,
		TCP: now.TCP - prev.TCP, UDP: now.UDP - prev.UDP, Errors: now.Errors - prev.Errors}
}

func ClientDelta(now, prev journal.ClientCounters, peak int) journal.ClientCounters {
	return journal.ClientCounters{
		ConnectedMS: now.ConnectedMS - prev.ConnectedMS, DowntimeMS: now.DowntimeMS - prev.DowntimeMS, Reconnects: now.Reconnects - prev.Reconnects,
		SentBytes: now.SentBytes - prev.SentBytes, ReceivedBytes: now.ReceivedBytes - prev.ReceivedBytes,
		TCPStreams: now.TCPStreams - prev.TCPStreams, TCPPeak: peak,
		OpenErrors: now.OpenErrors - prev.OpenErrors, Aborted: now.Aborted - prev.Aborted,
		OpenErrorReasons: now.OpenErrorReasons.Delta(prev.OpenErrorReasons), FlowOpen: now.FlowOpen.Delta(prev.FlowOpen),
		FlowEnd:     now.FlowEnd.Delta(prev.FlowEnd),
		WintunDrops: now.WintunDrops - prev.WintunDrops, MainDrops: now.MainDrops - prev.MainDrops, UDPDrops: now.UDPDrops - prev.UDPDrops,
		CPUUS: now.CPUUS - prev.CPUUS, Direct: DirectDelta(now.Direct, prev.Direct),
		DirectDuringOutage: DirectDelta(now.DirectDuringOutage, prev.DirectDuringOutage),
	}
}
