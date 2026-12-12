package core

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
type Metrics struct {
	Sent, Received  atomic.Uint64
	aborted         atomic.Uint64
	WintunDrops     atomic.Uint64
	Dropped         [2]atomic.Uint64
	Outage          atomic.Bool
	direct, Offline directMetrics

	mu                         sync.Mutex
	streams                    uint64
	active, peak, lifetimePeak int
	openReasons                journal.OpenErrorReasons
	flowOpen                   journal.FlowLanes[journal.ClientFlowOpen]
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
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active += delta
	if delta > 0 {
		m.streams++
		m.peak = max(m.peak, m.active)
		m.lifetimePeak = max(m.lifetimePeak, m.active)
	}
}

func (d *directMetrics) Snapshot() journal.DirectCounters {
	return journal.DirectCounters{SentBytes: d.Sent.Load(), ReceivedBytes: d.Received.Load(),
		TCP: d.TCP.Load(), UDP: d.UDP.Load(), Errors: d.Failures.Load()}
}

func (m *Metrics) Snapshot() (journal.ClientCounters, int) {
	d, o := m.direct.Snapshot(), m.Offline.Snapshot()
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
		SentBytes: m.Sent.Load(), ReceivedBytes: m.Received.Load(),
		TCPStreams: m.streams, TCPPeak: m.lifetimePeak, OpenErrors: m.openReasons.Total(), Aborted: m.aborted.Load(),
		OpenErrorReasons: m.openReasons, FlowOpen: m.flowOpen,
		WintunDrops: m.WintunDrops.Load(), MainDrops: m.Dropped[0].Load(), UDPDrops: m.Dropped[1].Load(),
		Direct: d, DirectDuringOutage: o,
	}, peak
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
		WintunDrops: now.WintunDrops - prev.WintunDrops, MainDrops: now.MainDrops - prev.MainDrops, UDPDrops: now.UDPDrops - prev.UDPDrops,
		CPUUS: now.CPUUS - prev.CPUUS, Direct: DirectDelta(now.Direct, prev.Direct),
		DirectDuringOutage: DirectDelta(now.DirectDuringOutage, prev.DirectDuringOutage),
	}
}
