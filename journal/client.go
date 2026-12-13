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
	FlowEnd            FlowLanes[ClientFlowEnd]  `json:"flow_end,omitzero"`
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
	IntervalMS      int64           `json:"interval_ms"`
	EndUnixMS       int64           `json:"end_unix_ms,omitempty"`
	TCPActive       int             `json:"tcp_active"`
	Channels        Channels        `json:"channels,omitzero"`
	TimingPrecision TimingPrecision `json:"timing_precision,omitzero"`
	ClientCounters
	RSSKiB     uint64 `json:"rss_kib,omitempty"`
	PeakRSSKiB uint64 `json:"process_peak_rss_kib,omitempty"`
}

// Each successful open has one outcome. Session teardown was never
// counted in aborted_streams and stays separate from those reasons.
type ClientFlowEnd struct {
	Completed       uint64             `json:"completed,omitempty"`
	SessionCanceled uint64             `json:"session_canceled,omitempty"`
	Aborted         ClientAbortReasons `json:"aborted_reasons,omitzero"`
}

type ClientAbortReasons struct {
	LocalCancel     uint64 `json:"local_cancel,omitempty"`
	Canceled        uint64 `json:"canceled,omitempty"`
	TunnelRead      uint64 `json:"tunnel_read,omitempty"`
	LocalWrite      uint64 `json:"local_write,omitempty"`
	LocalCloseWrite uint64 `json:"local_close_write,omitempty"`
	InvalidEnd      uint64 `json:"invalid_end,omitempty"`
	Oversized       uint64 `json:"oversized_record,omitempty"`
	Timeout         uint64 `json:"timeout,omitempty"`
	Other           uint64 `json:"other,omitempty"`
}

func (r ClientAbortReasons) Total() uint64 {
	return r.LocalCancel + r.Canceled + r.TunnelRead + r.LocalWrite + r.LocalCloseWrite + r.InvalidEnd + r.Oversized + r.Timeout + r.Other
}

func (c ClientFlowEnd) Delta(p ClientFlowEnd) ClientFlowEnd {
	a, b := c.Aborted, p.Aborted
	return ClientFlowEnd{Completed: c.Completed - p.Completed, SessionCanceled: c.SessionCanceled - p.SessionCanceled,
		Aborted: ClientAbortReasons{
			LocalCancel: a.LocalCancel - b.LocalCancel, Canceled: a.Canceled - b.Canceled,
			TunnelRead: a.TunnelRead - b.TunnelRead, LocalWrite: a.LocalWrite - b.LocalWrite,
			LocalCloseWrite: a.LocalCloseWrite - b.LocalCloseWrite, InvalidEnd: a.InvalidEnd - b.InvalidEnd,
			Oversized: a.Oversized - b.Oversized, Timeout: a.Timeout - b.Timeout, Other: a.Other - b.Other,
		}}
}
