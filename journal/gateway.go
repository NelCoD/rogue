package journal

// GatewayData contains only measurements. Free-form strings and errors never
// reach the asynchronous writer, even when a caller reuses its counters.
type GatewayData struct {
	DurationMS   int64    `json:"duration_ms,omitempty"`
	SetupMS      int64    `json:"setup_ms,omitempty"`
	FlowLimit    int      `json:"flow_limit,omitempty"`
	RequestLimit int      `json:"request_limit,omitempty"`
	Stats        Window   `json:"stats,omitzero"`
	Totals       Counters `json:"totals,omitzero"`
}

type DialErrors struct {
	Timeout     uint64 `json:"timeout,omitempty"`
	Refused     uint64 `json:"refused,omitempty"`
	Unreachable uint64 `json:"unreachable,omitempty"`
	Other       uint64 `json:"other,omitempty"`
}

type Counters struct {
	ReceivedBytes      uint64                     `json:"received_bytes"`
	SentBytes          uint64                     `json:"sent_bytes"`
	TCPStreams         uint64                     `json:"tcp_streams"`
	ParallelStreams    uint64                     `json:"parallel_streams"`
	TCPPeak            int                        `json:"tcp_peak"`
	DialErrors         DialErrors                 `json:"dial_errors,omitzero"`
	FlowOpen           FlowLanes[GatewayFlowOpen] `json:"flow_open,omitzero"`
	MainDrops          uint64                     `json:"main_dropped_batches"`
	UDPDrops           uint64                     `json:"udp_dropped_batches"`
	Expired            uint64                     `json:"expired_batches"`
	MainMaxWriteUS     int64                      `json:"main_max_write_us"`
	UDPMaxWriteUS      int64                      `json:"udp_max_write_us"`
	ParallelMaxWriteUS int64                      `json:"parallel_max_write_us"`
	CPUUS              int64                      `json:"cpu_us"`
}

type GatewayFlowOpen struct {
	Dial              LatencyHistogram `json:"dial,omitzero"`
	DialFailed        uint64           `json:"dial_failed,omitempty"`
	HeaderFlush       LatencyHistogram `json:"header_flush,omitzero"`
	HeaderFlushFailed uint64           `json:"header_flush_failed,omitempty"`
}

func (g GatewayFlowOpen) Delta(p GatewayFlowOpen) GatewayFlowOpen {
	return GatewayFlowOpen{Dial: g.Dial.Delta(p.Dial), DialFailed: g.DialFailed - p.DialFailed,
		HeaderFlush: g.HeaderFlush.Delta(p.HeaderFlush), HeaderFlushFailed: g.HeaderFlushFailed - p.HeaderFlushFailed}
}

type Link struct {
	Samples  int    `json:"samples"`
	RTTP50US uint32 `json:"rtt_p50_us"`
	RTTP95US uint32 `json:"rtt_p95_us"`
	Retrans  uint64 `json:"retrans"`
}

type Window struct {
	IntervalMS int64 `json:"interval_ms"`
	Counters
	Main       Link   `json:"main,omitzero"`
	Parallel   Link   `json:"parallel,omitzero"`
	UDP        Link   `json:"udp,omitzero"`
	RSSKiB     uint64 `json:"rss_kib,omitempty"`
	PeakRSSKiB uint64 `json:"process_peak_rss_kib,omitempty"`
}
