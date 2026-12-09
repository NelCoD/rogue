package main

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"rogue.local/journal"
)

// Shared by successive relays and direct bridges of one connect worker.
// Packet handling never waits for telemetry I/O or the reporting timer.
type clientMetrics struct {
	sent, received  atomic.Uint64
	aborted         atomic.Uint64
	wintunDrops     atomic.Uint64
	dropped         [2]atomic.Uint64
	outage          atomic.Bool
	direct, offline directMetrics

	mu                         sync.Mutex
	streams                    uint64
	active, peak, lifetimePeak int
	openReasons                journal.OpenErrorReasons
	flowOpen                   journal.FlowLanes[journal.ClientFlowOpen]
}

// net/http trace callbacks may run concurrently, including during cancellation.
type flowOpenTrace struct {
	mu                 sync.Mutex
	headers, firstByte time.Time
}

func (t *flowOpenTrace) wroteHeaders() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.headers.IsZero() {
		t.headers = time.Now()
	}
}

func (t *flowOpenTrace) gotFirstByte() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.firstByte.IsZero() {
		t.firstByte = time.Now()
	}
}

func (m *clientMetrics) finishedOpen(parallel bool, trace *flowOpenTrace, err, cause error, stopping bool) {
	trace.mu.Lock()
	headers, firstByte := trace.headers, trace.firstByte
	trace.mu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	lane := m.flowOpen.Lane(parallel)
	lane.Attempts++
	if err == nil {
		lane.Opened++
	}
	if !firstByte.IsZero() {
		// The read goroutine can receive a reply before the write goroutine
		// reports WroteHeaders. Both callbacks then measure a zero lower bound.
		var elapsed time.Duration
		if !headers.IsZero() {
			elapsed = max(0, firstByte.Sub(headers))
		}
		lane.FirstByte.Observe(elapsed)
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
	case cause == errApplicationReset:
		r.ApplicationReset++
	case cause == errFlowOpenTimeout:
		r.OpenTimeout++
	case errors.Is(err, errNotAdmitted), errors.Is(err, errIncompatibleGateway):
		r.Protocol++
	default:
		r.Transport++
	}
}

type directMetrics struct {
	sent, received, tcp, udp, failures atomic.Uint64
}

func (m *clientMetrics) directPath() *directMetrics {
	if m.outage.Load() {
		return &m.offline
	}
	return &m.direct
}

func (m *clientMetrics) stream(delta int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active += delta
	if delta > 0 {
		m.streams++
		m.peak = max(m.peak, m.active)
		m.lifetimePeak = max(m.lifetimePeak, m.active)
	}
}

func (d *directMetrics) snapshot() journal.DirectCounters {
	return journal.DirectCounters{SentBytes: d.sent.Load(), ReceivedBytes: d.received.Load(),
		TCP: d.tcp.Load(), UDP: d.udp.Load(), Errors: d.failures.Load()}
}

func (m *clientMetrics) snapshot() (journal.ClientCounters, int) {
	d, o := m.direct.snapshot(), m.offline.snapshot()
	d.SentBytes += o.SentBytes
	d.ReceivedBytes += o.ReceivedBytes
	d.TCP += o.TCP
	d.UDP += o.UDP
	d.Errors += o.Errors
	m.mu.Lock()
	defer m.mu.Unlock()
	peak := m.peak
	m.peak = m.active // An open stream may span multiple intervals.
	return journal.ClientCounters{
		SentBytes: m.sent.Load(), ReceivedBytes: m.received.Load(),
		TCPStreams: m.streams, TCPPeak: m.lifetimePeak, OpenErrors: m.openReasons.Total(), Aborted: m.aborted.Load(),
		OpenErrorReasons: m.openReasons, FlowOpen: m.flowOpen,
		WintunDrops: m.wintunDrops.Load(), MainDrops: m.dropped[0].Load(), UDPDrops: m.dropped[1].Load(),
		Direct: d, DirectDuringOutage: o,
	}, peak
}

func directDelta(now, prev journal.DirectCounters) journal.DirectCounters {
	return journal.DirectCounters{SentBytes: now.SentBytes - prev.SentBytes, ReceivedBytes: now.ReceivedBytes - prev.ReceivedBytes,
		TCP: now.TCP - prev.TCP, UDP: now.UDP - prev.UDP, Errors: now.Errors - prev.Errors}
}

func clientDelta(now, prev journal.ClientCounters, peak int) journal.ClientCounters {
	return journal.ClientCounters{
		ConnectedMS: now.ConnectedMS - prev.ConnectedMS, DowntimeMS: now.DowntimeMS - prev.DowntimeMS, Reconnects: now.Reconnects - prev.Reconnects,
		SentBytes: now.SentBytes - prev.SentBytes, ReceivedBytes: now.ReceivedBytes - prev.ReceivedBytes,
		TCPStreams: now.TCPStreams - prev.TCPStreams, TCPPeak: peak,
		OpenErrors: now.OpenErrors - prev.OpenErrors, Aborted: now.Aborted - prev.Aborted,
		OpenErrorReasons: now.OpenErrorReasons.Delta(prev.OpenErrorReasons), FlowOpen: now.FlowOpen.Delta(prev.FlowOpen),
		WintunDrops: now.WintunDrops - prev.WintunDrops, MainDrops: now.MainDrops - prev.MainDrops, UDPDrops: now.UDPDrops - prev.UDPDrops,
		CPUUS: now.CPUUS - prev.CPUUS, Direct: directDelta(now.Direct, prev.Direct),
		DirectDuringOutage: directDelta(now.DirectDuringOutage, prev.DirectDuringOutage),
	}
}
