package main

import (
	"crypto/tls"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/journal"
)

const (
	reportInterval = 15 * time.Minute
	mainLink       = 0
	udpLink        = 1
	parallelLink   = 2
)

type socketSample struct {
	lane    int
	retrans uint32
}

type linkWindow struct {
	rtt     []uint32
	retrans uint64
	skipped uint64
}

func (m *metrics) observe(info *unix.TCPInfo, last *socketSample) {
	// The kernel counter belongs to the TCP socket, not the HTTP/2 stream.
	delta := uint64(info.Total_retrans - last.retrans)
	last.retrans = info.Total_retrans
	m.regular.links[last.lane].observe(info.Rtt, delta)
	if m.minute != nil {
		m.minute.links[last.lane].observe(info.Rtt, delta)
	}
}

func (w *linkWindow) observe(rtt uint32, retrans uint64) {
	w.retrans += retrans
	if rtt == 0 {
		return
	}
	// Normally one sample per second per lane. Bound socket churn as well.
	if len(w.rtt) >= 4096 {
		w.skipped++
		return
	}
	w.rtt = append(w.rtt, rtt)
}

func (w *linkWindow) take() journal.Link {
	n := len(w.rtt)
	link := journal.Link{Samples: n, Retrans: w.retrans, Skipped: w.skipped}
	if n > 0 {
		slices.Sort(w.rtt)
		link.RTTP50US = w.rtt[(n-1)/2]
		link.RTTP95US = w.rtt[(95*n-1)/100]
		link.RTTP99US = w.rtt[(99*n-1)/100]
	}
	w.rtt = w.rtt[:0]
	w.retrans, w.skipped = 0, 0
	return link
}

type metricPeriod struct {
	maxWrite [3]atomic.Int64
	links    [3]linkWindow
	previous journal.Counters
	since    time.Time
}

type streamMeasurements struct {
	activity, opened                                                journal.Activity
	dial, headerFlush, lifetime, rateWait, clientWrite, targetWrite journal.Timing
}

func (f *streamMeasurements) snapshot(minute bool) journal.ChannelStats {
	active, peak := f.activity.Snapshot(minute)
	open, openPeak := f.opened.Snapshot(minute)
	return journal.ChannelStats{Active: active, Peak: peak, OpenActive: open, OpenPeak: openPeak, Dial: f.dial.Snapshot(minute),
		HeaderFlush: f.headerFlush.Snapshot(minute), Lifetime: f.lifetime.Snapshot(minute),
		RateWait: f.rateWait.Snapshot(minute), ClientWrite: f.clientWrite.Snapshot(minute), TargetWrite: f.targetWrite.Snapshot(minute)}
}

type metrics struct {
	received, sent atomic.Uint64
	regular        metricPeriod
	minute         *metricPeriod // Set only at session creation.
	main, parallel streamMeasurements
	batches        [2]journal.BatchTimings
	// Data writes never take mu. It serializes lifecycle events, socket
	// sampling and interval boundaries.
	mu       sync.Mutex
	sockets  map[*tls.Conn]*socketSample
	activity journal.Activity
	dials    journal.DialErrors
	flowOpen journal.FlowLanes[journal.GatewayFlowOpen]
	flowEnd  journal.FlowLanes[journal.GatewayFlowEnd]
	start    time.Time
	cpuStart int64
}

func (m *metrics) measurements(lane int) *streamMeasurements {
	if lane == parallelLink {
		return &m.parallel
	}
	return &m.main
}

func (m *metrics) written(lane int, elapsed int64) {
	m.regular.written(lane, elapsed)
	if m.minute != nil {
		m.minute.written(lane, elapsed)
	}
}

func (p *metricPeriod) written(lane int, elapsed int64) {
	peak := &p.maxWrite[lane]
	for old := peak.Load(); elapsed > old; old = peak.Load() {
		if peak.CompareAndSwap(old, elapsed) {
			return
		}
	}
}

func (s *session) finishedDial(lane int, elapsed time.Duration, err error) {
	m := &s.metrics
	m.mu.Lock()
	defer m.mu.Unlock()
	open := m.flowOpen.Lane(lane == parallelLink)
	open.Dial.Observe(elapsed)
	m.measurements(lane).dial.Observe(elapsed)
	if err == nil {
		s.streams.Add(1)
		if lane == parallelLink {
			s.parallelStreams.Add(1)
		}
		m.measurements(lane).opened.Add(1)
		return
	}
	open.DialFailed++
	switch journal.Code(err) {
	case "timeout":
		m.dials.Timeout++
	case "connection_refused":
		m.dials.Refused++
	case "unreachable":
		m.dials.Unreachable++
	case "canceled":
		// Session teardown or a client reset is not an upstream failure.
	default:
		m.dials.Other++
	}
}

func (m *metrics) flushedHeaders(lane int, elapsed time.Duration, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	open := m.flowOpen.Lane(lane == parallelLink)
	open.HeaderFlush.Observe(elapsed)
	m.measurements(lane).headerFlush.Observe(elapsed)
	if err != nil {
		open.HeaderFlushFailed++
	}
}

func (m *metrics) slot(lane, delta int) {
	m.mu.Lock()
	m.activity.Add(delta)
	m.measurements(lane).activity.Add(delta)
	m.mu.Unlock()
}

func tcpInfo(c *tls.Conn) *unix.TCPInfo {
	tcp, ok := c.NetConn().(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	var info *unix.TCPInfo
	if raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}) != nil {
		return nil
	}
	return info
}

// Return true only to the first stream on this socket. The socket table
// exists for every admitted session, regardless of the logging interval.
func (m *metrics) track(c *tls.Conn, lane int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c == nil || m.sockets == nil || m.sockets[c] != nil || len(m.sockets) >= maxRequests {
		return false
	}
	if info := tcpInfo(c); info != nil {
		socket := &socketSample{lane: lane, retrans: info.Total_retrans}
		m.sockets[c] = socket
		m.observe(info, socket)
		return true
	}
	return false
}

func (m *metrics) sample() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for c, socket := range m.sockets {
		if info := tcpInfo(c); info != nil {
			m.observe(info, socket)
		} else {
			delete(m.sockets, c)
		}
	}
}

func cpuTimeUS() int64 {
	var u unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return (u.Utime.Nano() + u.Stime.Nano()) / 1000
}

// Read the resident set and its high-water mark from one kernel snapshot.
func memoryKiB() (rss, peak uint64) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for line := range strings.Lines(string(data)) {
		key, value, _ := strings.Cut(line, ":")
		if key != "VmRSS" && key != "VmHWM" {
			continue
		}
		amount, _, _ := strings.Cut(strings.TrimSpace(value), " ")
		kib, _ := strconv.ParseUint(amount, 10, 64)
		if key == "VmRSS" {
			rss = kib
		} else {
			peak = kib
		}
	}
	return rss, peak
}

func (s *session) monitor() {
	sample := time.NewTicker(time.Second)
	defer sample.Stop()
	report := time.NewTicker(reportInterval)
	defer report.Stop()
	var minute *time.Timer
	var tick <-chan time.Time
	if s.metrics.minute != nil {
		minute = time.NewTimer(journal.UntilMinute(time.Now()))
		defer minute.Stop()
		tick = minute.C
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-sample.C:
			s.metrics.sample()
		case <-tick:
			if s.ctx.Err() == nil {
				s.reportMinute(time.Now())
			}
			minute.Reset(journal.UntilMinute(time.Now()))
		case <-report.C:
			s.report(time.Now(), false)
		}
	}
}

// The lab reads cumulative counters on SIGUSR1. Never reset those counters
// when taking an interval. Carry open TCP slots into the next peak.
func (s *session) window(now time.Time, p *metricPeriod) (journal.Window, journal.Counters) {
	m := &s.metrics
	minute := p == m.minute
	cpu := cpuTimeUS()
	var w journal.Window
	w.RSSKiB, w.PeakRSSKiB = memoryKiB()
	m.mu.Lock()
	defer m.mu.Unlock()
	w.IntervalMS = max(0, now.Sub(m.start).Milliseconds()-p.since.Sub(m.start).Milliseconds())
	w.EndUnixMS = now.UnixMilli()
	p.since = now
	w.Main = p.links[mainLink].take()
	w.UDP = p.links[udpLink].take()
	w.Parallel = p.links[parallelLink].take()
	w.TCPActive, w.TCPPeak = m.activity.Snapshot(minute)
	w.Channels.Main = m.main.snapshot(minute)
	w.Channels.Parallel = m.parallel.snapshot(minute)
	w.TimingPrecision = journal.ChannelPrecision()
	m.batches[mainLink].Snapshot(&w.Channels.Main, minute)
	m.batches[udpLink].Snapshot(&w.Channels.UDP, minute)
	prev := p.previous
	total := journal.Counters{
		ReceivedBytes: m.received.Load(), SentBytes: m.sent.Load(),
		TCPStreams: s.streams.Load(), ParallelStreams: s.parallelStreams.Load(),
		MainDrops: s.drops[0].Load(), UDPDrops: s.drops[1].Load(), Expired: s.expired.Load(),
		TCPPeak: max(prev.TCPPeak, w.TCPPeak), DialErrors: m.dials, FlowOpen: m.flowOpen, FlowEnd: m.flowEnd,
		CPUUS: max(prev.CPUUS, cpu-m.cpuStart),
	}
	w.ReceivedBytes = total.ReceivedBytes - prev.ReceivedBytes
	w.SentBytes = total.SentBytes - prev.SentBytes
	w.TCPStreams = total.TCPStreams - prev.TCPStreams
	w.ParallelStreams = total.ParallelStreams - prev.ParallelStreams
	w.FlowOpen = total.FlowOpen.Delta(prev.FlowOpen)
	w.FlowEnd = total.FlowEnd.Delta(prev.FlowEnd)
	w.MainDrops = total.MainDrops - prev.MainDrops
	w.UDPDrops = total.UDPDrops - prev.UDPDrops
	w.Expired = total.Expired - prev.Expired
	w.CPUUS = total.CPUUS - prev.CPUUS
	w.DialErrors = journal.DialErrors{
		Timeout: m.dials.Timeout - prev.DialErrors.Timeout, Refused: m.dials.Refused - prev.DialErrors.Refused,
		Unreachable: m.dials.Unreachable - prev.DialErrors.Unreachable, Other: m.dials.Other - prev.DialErrors.Other,
	}
	w.MainMaxWriteUS = p.maxWrite[mainLink].Swap(0)
	w.UDPMaxWriteUS = p.maxWrite[udpLink].Swap(0)
	w.ParallelMaxWriteUS = p.maxWrite[parallelLink].Swap(0)
	total.MainMaxWriteUS = max(prev.MainMaxWriteUS, w.MainMaxWriteUS)
	total.UDPMaxWriteUS = max(prev.UDPMaxWriteUS, w.UDPMaxWriteUS)
	total.ParallelMaxWriteUS = max(prev.ParallelMaxWriteUS, w.ParallelMaxWriteUS)
	p.previous = total
	return w, total
}
