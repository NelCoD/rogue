package journal

import "time"

// Each observation goes into exactly one bucket. The final bucket has no
// upper bound. Fixed-size counters can be copied into an asynchronous record.
var latencyBounds = [...]time.Duration{
	time.Millisecond, 10 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond,
	250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second,
	4 * time.Second, 8 * time.Second, 12 * time.Second,
}

type LatencyHistogram struct {
	Count   uint64                         `json:"count"`
	SumUS   uint64                         `json:"sum_us"`
	Buckets [len(latencyBounds) + 1]uint64 `json:"buckets"`
}

func (h *LatencyHistogram) Observe(elapsed time.Duration) {
	h.Count++
	h.SumUS += uint64(elapsed.Microseconds())
	for i, limit := range latencyBounds {
		if elapsed <= limit {
			h.Buckets[i]++
			return
		}
	}
	h.Buckets[len(latencyBounds)]++
}

func (h LatencyHistogram) Delta(previous LatencyHistogram) LatencyHistogram {
	h.Count -= previous.Count
	h.SumUS -= previous.SumUS
	for i := range h.Buckets {
		h.Buckets[i] -= previous.Buckets[i]
	}
	return h
}

type FlowLanes[T interface{ Delta(T) T }] struct {
	Main     T `json:"main,omitzero"`
	Parallel T `json:"parallel,omitzero"`
}

func (l *FlowLanes[T]) Lane(parallel bool) *T {
	if parallel {
		return &l.Parallel
	}
	return &l.Main
}

func (l FlowLanes[T]) Delta(previous FlowLanes[T]) FlowLanes[T] {
	return FlowLanes[T]{Main: l.Main.Delta(previous.Main), Parallel: l.Parallel.Delta(previous.Parallel)}
}
