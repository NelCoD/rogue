package journal

// All client measurements are values, so queued events are immutable snapshots.
type ClientData struct {
	Attempts           int            `json:"attempts,omitempty"`
	DowntimeMS         int64          `json:"downtime_ms,omitempty"`
	GapMS              int64          `json:"gap_ms,omitempty"`
	DirectDuringOutage DirectCounters `json:"direct_during_outage,omitzero"`
	Startup            Startup        `json:"startup,omitzero"`
	WindowsCode        uint32         `json:"windows_code,omitempty"`
	Blocks             BlockCounts    `json:"blocks,omitzero"`
	Stats              ClientWindow   `json:"client_stats,omitzero"`
	Totals             ClientCounters `json:"client_totals,omitzero"`
}

type BlockCounts struct {
	Expected  uint32 `json:"expected"`
	Installed uint32 `json:"installed"`
}

type Startup struct {
	ProfileUS   int64 `json:"profile_us"`
	PolicyUS    int64 `json:"policy_us"`
	AdapterUS   int64 `json:"adapter_us"`
	AdmissionUS int64 `json:"admission_us"`
}

type DirectCounters struct {
	SentBytes     uint64 `json:"sent_bytes"`
	ReceivedBytes uint64 `json:"received_bytes"`
	TCP           uint64 `json:"tcp"`
	UDP           uint64 `json:"udp"`
	Errors        uint64 `json:"errors"`
}

type ClientCounters struct {
	ConnectedMS        int64                     `json:"connected_ms"`
	DowntimeMS         int64                     `json:"downtime_ms"`
	Reconnects         int                       `json:"reconnects"`
	SentBytes          uint64                    `json:"sent_bytes"`
	ReceivedBytes      uint64                    `json:"received_bytes"`
	TCPStreams         uint64                    `json:"tcp_streams"`
	TCPPeak            int                       `json:"tcp_peak"`
	OpenErrors         uint64                    `json:"open_errors"`
	OpenErrorReasons   OpenErrorReasons          `json:"open_error_reasons,omitzero"`
	FlowOpen           FlowLanes[ClientFlowOpen] `json:"flow_open,omitzero"`
	Aborted            uint64                    `json:"aborted_streams"`
	WintunDrops        uint64                    `json:"wintun_dropped_packets"`
	MainDrops          uint64                    `json:"main_dropped_batches"`
	UDPDrops           uint64                    `json:"udp_dropped_batches"`
	CPUUS              int64                     `json:"cpu_us"`
	Direct             DirectCounters            `json:"direct,omitzero"`
	DirectDuringOutage DirectCounters            `json:"direct_during_outage,omitzero"`
}

type OpenErrorReasons struct {
	Capacity         uint64 `json:"capacity,omitempty"`
	LocalEndpoint    uint64 `json:"local_endpoint,omitempty"`
	ApplicationReset uint64 `json:"application_reset,omitempty"`
	OpenTimeout      uint64 `json:"open_timeout,omitempty"`
	Transport        uint64 `json:"transport,omitempty"`
	Protocol         uint64 `json:"protocol,omitempty"`
	HTTP404          uint64 `json:"http_404,omitempty"`
	HTTP502          uint64 `json:"http_502,omitempty"`
	HTTP503          uint64 `json:"http_503,omitempty"`
	HTTPOther        uint64 `json:"http_other,omitempty"`
}

func (r OpenErrorReasons) Total() uint64 {
	return r.Capacity + r.LocalEndpoint + r.ApplicationReset + r.OpenTimeout + r.Transport +
		r.Protocol + r.HTTP404 + r.HTTP502 + r.HTTP503 + r.HTTPOther
}

func (r OpenErrorReasons) Delta(p OpenErrorReasons) OpenErrorReasons {
	return OpenErrorReasons{
		Capacity: r.Capacity - p.Capacity, LocalEndpoint: r.LocalEndpoint - p.LocalEndpoint,
		ApplicationReset: r.ApplicationReset - p.ApplicationReset, OpenTimeout: r.OpenTimeout - p.OpenTimeout,
		Transport: r.Transport - p.Transport, Protocol: r.Protocol - p.Protocol,
		HTTP404: r.HTTP404 - p.HTTP404, HTTP502: r.HTTP502 - p.HTTP502, HTTP503: r.HTTP503 - p.HTTP503, HTTPOther: r.HTTPOther - p.HTTPOther,
	}
}

type ClientFlowOpen struct {
	Attempts               uint64           `json:"attempts,omitempty"`
	Opened                 uint64           `json:"opened,omitempty"`
	FirstByte              LatencyHistogram `json:"headers_to_first_byte,omitzero"`
	CanceledBeforeResponse uint64           `json:"canceled_before_response,omitempty"`
}

func (c ClientFlowOpen) Delta(p ClientFlowOpen) ClientFlowOpen {
	return ClientFlowOpen{
		Attempts: c.Attempts - p.Attempts, Opened: c.Opened - p.Opened,
		FirstByte: c.FirstByte.Delta(p.FirstByte), CanceledBeforeResponse: c.CanceledBeforeResponse - p.CanceledBeforeResponse,
	}
}

type ClientWindow struct {
	IntervalMS int64 `json:"interval_ms"`
	ClientCounters
	RSSKiB     uint64 `json:"rss_kib,omitempty"`
	PeakRSSKiB uint64 `json:"process_peak_rss_kib,omitempty"`
}
