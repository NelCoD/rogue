package journal

import (
	"math/bits"
	"sync/atomic"
	"time"
)

// Align both processes to UTC minutes without a new protocol exchange.
func UntilMinute(now time.Time) time.Duration {
	return now.Truncate(time.Minute).Add(time.Minute).Sub(now)
}

// Eight equal subdivisions per power of two, starting at 1 us. The
// additional zero bin and 54 bits cover the entire time.Duration range.
// One observation updates exactly one atomic. No per-call allocation or
// contention with sorting, encoding or the log writer.
const timingBins = 1 + 8*(54-3) + 8

type timingCounts [timingBins]uint64

type Timing struct {
	bins    [timingBins]atomic.Uint64
	regular timingCounts
	minute  *timingCounts
}

func (h *Timing) Observe(d time.Duration) {
	if d <= 0 {
		h.bins[0].Add(1)
		return
	}
	// Index the last whole microsecond strictly below d. Exact powers
	// of two belong to the bin ending at that value.
	us := uint64((d - 1) / time.Microsecond)
	shift := max(0, bits.Len64(us)-4)
	h.bins[1+8*shift+int(us>>shift)].Add(1)
}

func upperUS(i int) uint64 {
	if i == 0 {
		return 0
	}
	i--
	shift := max(0, i/8-1)
	return uint64(i-8*shift+1) << shift
}

// Only the new channel percentiles use this approximation. Their
// overestimate is bounded by max(1 us, 12.5% of the observation).
type TimingPrecision struct {
	UpperAbsoluteUS       uint16 `json:"upper_absolute_us"`
	UpperRelativePermille uint16 `json:"upper_relative_permille"`
}

func ChannelPrecision() TimingPrecision {
	return TimingPrecision{UpperAbsoluteUS: 1, UpperRelativePermille: 125}
}

// Coarse, non-cumulative bins for merging windows. Each limit is also
// an exact fine-bin boundary. Percentiles use the finer counts above.
var timingBoundsUS = [...]uint64{16, 128, 1024, 8192, 32768, 131072, 524288, 1 << 20, 1 << 22, 1 << 24, 1 << 26, 1 << 28, 1 << 30}

type TimingStats struct {
	Count   uint64                          `json:"count"`
	P50US   uint64                          `json:"p50_us"`
	P95US   uint64                          `json:"p95_us"`
	P99US   uint64                          `json:"p99_us"`
	Buckets [len(timingBoundsUS) + 1]uint64 `json:"buckets"`
}

// Snapshot calls are serialized by the component's metrics lock. Each
// cadence advances only its own cursor. Derive count from the bins so a
// concurrent observation belongs to exactly one window in each series.
func (h *Timing) Snapshot(minute bool) (s TimingStats) {
	prev := &h.regular
	if minute {
		if h.minute == nil {
			h.minute = new(timingCounts)
		}
		prev = h.minute
	}
	var delta timingCounts
	for i := range h.bins {
		v := h.bins[i].Load()
		delta[i], prev[i] = v-prev[i], v
		s.Count += delta[i]
	}
	if s.Count == 0 {
		return s
	}
	var n uint64
	b := 0
	for i, count := range delta {
		if count == 0 {
			continue
		}
		upper := upperUS(i)
		for b < len(timingBoundsUS) && upper > timingBoundsUS[b] {
			b++
		}
		s.Buckets[b] += count
		if n*100 < s.Count*50 {
			s.P50US = upper
		}
		if n*100 < s.Count*95 {
			s.P95US = upper
		}
		if n*100 < s.Count*99 {
			s.P99US = upper
		}
		n += count
	}
	return s
}

// Channels is an interval snapshot. Packet batches use main and udp,
// TCP streams use main and parallel. No mutable sample storage escapes.
type Channels struct {
	Main     ChannelStats `json:"main,omitzero"`
	Parallel ChannelStats `json:"parallel,omitzero"`
	UDP      ChannelStats `json:"udp,omitzero"`
}

type ChannelStats struct {
	Active      int         `json:"active"`
	Peak        int         `json:"peak"`
	OpenActive  int         `json:"open_active"`
	OpenPeak    int         `json:"open_peak"`
	Lifetime    TimingStats `json:"lifetime,omitzero"`
	FirstByte   TimingStats `json:"headers_to_first_byte,omitzero"`
	RecordWait  TimingStats `json:"record_wait,omitzero"`
	LocalWrite  TimingStats `json:"local_write,omitzero"`
	Dial        TimingStats `json:"dial,omitzero"`
	HeaderFlush TimingStats `json:"header_flush,omitzero"`
	RateWait    TimingStats `json:"rate_wait,omitzero"`
	ClientWrite TimingStats `json:"client_write,omitzero"`
	TargetWrite TimingStats `json:"target_write,omitzero"`
	QueueWait   TimingStats `json:"queue_wait,omitzero"`
	BatchWrite  TimingStats `json:"batch_write,omitzero"`
}

type BatchTimings struct {
	Wait, Write Timing
}

func (b *BatchTimings) Snapshot(dst *ChannelStats, minute bool) {
	dst.QueueWait = b.Wait.Snapshot(minute)
	dst.BatchWrite = b.Write.Snapshot(minute)
}

// Activity counts occupied stream slots, including pending opens.
// The caller holds its metrics lock across changes and snapshots.
type Activity struct {
	current          int
	peak, minutePeak int
}

func (a *Activity) Current() int { return a.current }

func (a *Activity) Add(delta int) {
	a.current += delta
	a.peak = max(a.peak, a.current)
	a.minutePeak = max(a.minutePeak, a.current)
}

func (a *Activity) Snapshot(minute bool) (current, peak int) {
	p := &a.peak
	if minute {
		p = &a.minutePeak
	}
	peak, *p = *p, a.current
	return a.current, peak
}
