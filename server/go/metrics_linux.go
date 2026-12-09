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
}

func (w *linkWindow) observe(info *unix.TCPInfo, last *socketSample) {
	// The kernel counter belongs to the TCP socket, not the HTTP/2 stream.
	w.retrans += uint64(info.Total_retrans - last.retrans)
	last.retrans = info.Total_retrans
	if info.Rtt > 0 {
		w.rtt = append(w.rtt, info.Rtt)
	}
}

func (w *linkWindow) take() journal.Link {
	n := len(w.rtt)
	link := journal.Link{Samples: n, Retrans: w.retrans}
	if n > 0 {
		slices.Sort(w.rtt)
		link.RTTP50US = w.rtt[(n-1)/2]
		link.RTTP95US = w.rtt[(95*n-1)/100]
	}
	w.rtt = w.rtt[:0]
	w.retrans = 0
	return link
}

type metrics struct {
	received, sent atomic.Uint64
	maxWrite       [3]atomic.Int64
	// Only connection admission, sampling and interval boundaries use mu.
	mu           sync.Mutex
	sockets      map[*tls.Conn]*socketSample
	links        [3]linkWindow
	active, peak int
	dials        journal.DialErrors
	flowOpen     journal.FlowLanes[journal.GatewayFlowOpen]
	previous     journal.Counters
	start, since time.Time
	cpuStart     int64
}

func (m *metrics) written(lane int, elapsed int64) {
	peak := &m.maxWrite[lane]
	for old := peak.Load(); elapsed > old; old = peak.Load() {
		if peak.CompareAndSwap(old, elapsed) {
			return
		}
	}
}

func (m *metrics) finishedDial(lane int, elapsed time.Duration, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	open := m.flowOpen.Lane(lane == parallelLink)
	open.Dial.Observe(elapsed)
	if err == nil {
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
	if err != nil {
		open.HeaderFlushFailed++
	}
}

func (m *metrics) enter() {
	m.mu.Lock()
	m.active++
	m.peak = max(m.peak, m.active)
	m.mu.Unlock()
}

func (m *metrics) leave() {
	m.mu.Lock()
	m.active--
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

func (m *metrics) track(c *tls.Conn, lane int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c == nil || m.sockets == nil || m.sockets[c] != nil || len(m.sockets) >= maxRequests {
		return
	}
	if info := tcpInfo(c); info != nil {
		socket := &socketSample{lane: lane, retrans: info.Total_retrans}
		m.sockets[c] = socket
		m.links[lane].observe(info, socket)
	}
}

func (m *metrics) sample() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for c, socket := range m.sockets {
		if info := tcpInfo(c); info != nil {
			m.links[socket.lane].observe(info, socket)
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
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-sample.C:
			s.metrics.sample()
		case <-report.C:
			s.report(time.Now(), false)
		}
	}
}

// The lab reads cumulative counters on SIGUSR1. Never reset those counters
// when taking an interval. Carry open TCP slots into the next peak.
func (s *session) window(now time.Time) (journal.Window, journal.Counters) {
	m := &s.metrics
	cpu := cpuTimeUS()
	var w journal.Window
	w.RSSKiB, w.PeakRSSKiB = memoryKiB()
	m.mu.Lock()
	defer m.mu.Unlock()
	w.IntervalMS = max(0, now.Sub(m.start).Milliseconds()-m.since.Sub(m.start).Milliseconds())
	m.since = now
	w.Main = m.links[mainLink].take()
	w.UDP = m.links[udpLink].take()
	w.Parallel = m.links[parallelLink].take()
	prev := m.previous
	total := journal.Counters{
		ReceivedBytes: m.received.Load(), SentBytes: m.sent.Load(),
		TCPStreams: s.streams.Load(), ParallelStreams: s.parallelStreams.Load(),
		MainDrops: s.drops[0].Load(), UDPDrops: s.drops[1].Load(), Expired: s.expired.Load(),
		TCPPeak: max(prev.TCPPeak, m.peak), DialErrors: m.dials, FlowOpen: m.flowOpen,
		CPUUS: max(prev.CPUUS, cpu-m.cpuStart),
	}
	w.ReceivedBytes = total.ReceivedBytes - prev.ReceivedBytes
	w.SentBytes = total.SentBytes - prev.SentBytes
	w.TCPStreams = total.TCPStreams - prev.TCPStreams
	w.ParallelStreams = total.ParallelStreams - prev.ParallelStreams
	w.FlowOpen = total.FlowOpen.Delta(prev.FlowOpen)
	w.MainDrops = total.MainDrops - prev.MainDrops
	w.UDPDrops = total.UDPDrops - prev.UDPDrops
	w.Expired = total.Expired - prev.Expired
	w.CPUUS = total.CPUUS - prev.CPUUS
	w.DialErrors = journal.DialErrors{
		Timeout: m.dials.Timeout - prev.DialErrors.Timeout, Refused: m.dials.Refused - prev.DialErrors.Refused,
		Unreachable: m.dials.Unreachable - prev.DialErrors.Unreachable, Other: m.dials.Other - prev.DialErrors.Other,
	}
	w.TCPPeak, m.peak = m.peak, m.active
	w.MainMaxWriteUS = m.maxWrite[mainLink].Swap(0)
	w.UDPMaxWriteUS = m.maxWrite[udpLink].Swap(0)
	w.ParallelMaxWriteUS = m.maxWrite[parallelLink].Swap(0)
	total.MainMaxWriteUS = max(prev.MainMaxWriteUS, w.MainMaxWriteUS)
	total.UDPMaxWriteUS = max(prev.UDPMaxWriteUS, w.UDPMaxWriteUS)
	total.ParallelMaxWriteUS = max(prev.ParallelMaxWriteUS, w.ParallelMaxWriteUS)
	m.previous = total
	return w, total
}
