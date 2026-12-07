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
	ConnectedMS        int64          `json:"connected_ms"`
	DowntimeMS         int64          `json:"downtime_ms"`
	Reconnects         int            `json:"reconnects"`
	SentBytes          uint64         `json:"sent_bytes"`
	ReceivedBytes      uint64         `json:"received_bytes"`
	TCPStreams         uint64         `json:"tcp_streams"`
	TCPPeak            int            `json:"tcp_peak"`
	OpenErrors         uint64         `json:"open_errors"`
	Aborted            uint64         `json:"aborted_streams"`
	WintunDrops        uint64         `json:"wintun_dropped_packets"`
	MainDrops          uint64         `json:"main_dropped_batches"`
	UDPDrops           uint64         `json:"udp_dropped_batches"`
	CPUUS              int64          `json:"cpu_us"`
	Direct             DirectCounters `json:"direct,omitzero"`
	DirectDuringOutage DirectCounters `json:"direct_during_outage,omitzero"`
}

type ClientWindow struct {
	IntervalMS int64 `json:"interval_ms"`
	ClientCounters
	RSSKiB     uint64 `json:"rss_kib,omitempty"`
	PeakRSSKiB uint64 `json:"process_peak_rss_kib,omitempty"`
}
