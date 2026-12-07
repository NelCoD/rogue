package main

import (
	"sync"
	"sync/atomic"

	"rogue.local/journal"
)

// Shared by successive relays and direct bridges of one connect worker.
// Packet handling never waits for telemetry I/O or the reporting timer.
type clientMetrics struct {
	sent, received      atomic.Uint64
	openErrors, aborted atomic.Uint64
	wintunDrops         atomic.Uint64
	dropped             [2]atomic.Uint64
	outage              atomic.Bool
	direct, offline     directMetrics

	mu                         sync.Mutex
	streams                    uint64
	active, peak, lifetimePeak int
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
		TCPStreams: m.streams, TCPPeak: m.lifetimePeak, OpenErrors: m.openErrors.Load(), Aborted: m.aborted.Load(),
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
		WintunDrops: now.WintunDrops - prev.WintunDrops, MainDrops: now.MainDrops - prev.MainDrops, UDPDrops: now.UDPDrops - prev.UDPDrops,
		CPUUS: now.CPUUS - prev.CPUUS, Direct: directDelta(now.Direct, prev.Direct),
		DirectDuringOutage: directDelta(now.DirectDuringOutage, prev.DirectDuringOutage),
	}
}
