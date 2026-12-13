package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestTimingPrecisionAndIndependentRanks(t *testing.T) {
	var h Timing
	if h.Snapshot(false) != (TimingStats{}) {
		t.Fatal("empty distribution")
	}
	for i := 1; i <= 100; i++ {
		h.Observe(time.Duration(i) * time.Microsecond)
		if i == 50 {
			part := h.Snapshot(true)
			if part.Count != 50 || part.P50US != 26 || part.P95US != 48 || part.P99US != 52 {
				t.Fatal(part)
			}
		}
	}
	all, tail := h.Snapshot(false), h.Snapshot(true)
	if all.Count != 100 || all.P50US != 52 || all.P95US != 96 || all.P99US != 104 ||
		all.Buckets[0] != 16 || all.Buckets[1] != 84 || tail.Count != 50 || tail.P50US != 80 ||
		h.Snapshot(false).Count != 0 || h.Snapshot(true).Count != 0 {
		t.Fatal(all, tail)
	}
	for _, d := range []time.Duration{0, 1, 999, 1000, 1001, 16000, 16001, 32000, 32001, time.Hour, math.MaxInt64} {
		h.Observe(d)
		s := h.Snapshot(false)
		upper := float64(s.P99US) * 1000
		if s.Count != 1 || s.P50US != s.P95US || s.P95US != s.P99US || upper < float64(d) ||
			upper > max(float64(d)+999, 1.125*float64(d)) {
			t.Fatal(d, s)
		}
	}
	h.Observe(1048576 * time.Microsecond)
	h.Observe(1048576*time.Microsecond + 1)
	if s := h.Snapshot(false); s.Buckets[7] != 1 || s.Buckets[8] != 1 {
		t.Fatal(s)
	}
}

func TestConcurrentTimingCursors(t *testing.T) {
	var h Timing
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 25000 {
				h.Observe(time.Duration(i) * time.Microsecond)
			}
		})
	}
	var regular, minute uint64
	for i := range 100 {
		minute += h.Snapshot(true).Count
		if i%15 == 0 {
			regular += h.Snapshot(false).Count
		}
	}
	wg.Wait()
	regular += h.Snapshot(false).Count
	minute += h.Snapshot(true).Count
	if regular != 200000 || minute != regular {
		t.Fatal(regular, minute)
	}
}

func TestMinuteLogPrivacyAndCompatibility(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	t.Setenv("ROGUE_DIAGNOSTICS", "1")
	dir := t.TempDir()
	l := NewClient(dir)
	if !l.Minutes() {
		t.Fatal("diagnostics disabled")
	}
	const sensitive = "private.example 192.0.2.1:443 Bearer secret"
	var w ClientWindow
	w.IntervalMS = 60000
	w.Aborted = 2
	w.FlowEnd.Main.Aborted.TunnelRead = 2
	w.Channels.Main.Lifetime = TimingStats{Count: 2, P99US: 1024}
	e := Event{Name: "client_minute", Err: errors.New(sensitive), Client: ClientData{Stats: w}}
	l.Log(e)
	e.Client.Stats.Aborted = 10
	e.SessionID = sensitive
	l.Log(e)
	l.Close()
	path := filepath.Join(dir, "client.jsonl")
	rows := readLog(t, path)
	if len(rows) != 1 || rows[0].ClientMinute == nil || *rows[0].ClientMinute != w ||
		rows[0].ClientData.Stats != (ClientWindow{}) {
		t.Fatal("lost or duplicated minute")
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("private.example")) || bytes.Contains(data, []byte("secret")) ||
		bytes.Contains(data, []byte("192.0.2.1")) || bytes.Contains(data, []byte("client_stats")) {
		t.Fatal("unsafe or duplicated fields", err)
	}
	var legacy record
	if err := json.Unmarshal([]byte(`{"v":1,"event":"client_stats","client_stats":{"aborted_streams":402}}`), &legacy); err != nil ||
		legacy.ClientData.Stats.Aborted != 402 || legacy.ClientMinute != nil {
		t.Fatal("legacy event", err)
	}
	t.Logf("timing %d B, queue slot %d B, minute line %d B", unsafe.Sizeof(Timing{}), unsafe.Sizeof(record{}), len(data))
}

func BenchmarkTimingObserve(b *testing.B) {
	var h Timing
	b.ReportAllocs()
	for b.Loop() {
		h.Observe(123 * time.Millisecond)
	}
}
