package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"rogue.local/journal"
)

// Inject one known interruption downstream of net.Pipe. This is a control
// for interpreting queue_wait vs batch_write, not a model of packet loss.
type measuredBatchWriter struct {
	out   flushed
	pause bool
	max   time.Duration
	count int
}

func (w *measuredBatchWriter) Write(b []byte) (int, error) {
	start := time.Now()
	if w.pause && w.count == 80 {
		time.Sleep(250 * time.Millisecond)
	}
	n, err := w.out.Write(b)
	w.count++
	w.max = max(w.max, time.Since(start))
	return n, err
}

func TestLoopbackDatagrams(t *testing.T) {
	if os.Getenv("ROGUE_LOOPBACK_MEASURE") != "1" {
		t.Skip("opt-in HTTP/2 load measurement")
	}
	for _, name := range []string{"even", "burst", "even-pause", "burst-pause"} {
		t.Run(name, func(t *testing.T) {
			step := 1
			if name == "burst" || name == "burst-pause" {
				step = 20
			}
			measureDatagrams(t, step, name == "even-pause" || name == "burst-pause")
		})
	}
}

func measureDatagrams(t *testing.T, step int, pause bool) {
	const groups, packets, frame = 400, 4, 1200
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	s := newSession(-1, nil, testPolicy(t), "adaptive")
	defer s.cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var writer measuredBatchWriter
	writer.pause = pause
	done := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		if r.ProtoMajor != 2 {
			t.Error("not HTTP/2")
			return
		}
		writer.out = flushed{w}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.Copy(&writer, b); err != nil {
			t.Error(err)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	defer b.Close()
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL, nil)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var queued [groups]atomic.Int64
	sender := make(chan error, 1)
	go func() { sender <- s.flush(a, udpLink) }()
	origin := time.Now()
	produced := make(chan int, 1)
	go func() {
		peak := 0
		for i := range groups {
			time.Sleep(time.Until(origin.Add(time.Duration(i/step*step) * 2500 * time.Microsecond)))
			g := batches.Get().(*batch)
			g.n = packets * (frame + 2)
			g.payload = packets * frame
			clear(g.data[:g.n])
			for j := range packets {
				p := g.data[j*(frame+2):][:frame+2]
				binary.BigEndian.PutUint16(p, frame)
				copy(p[2:], packet(17, false))
				binary.BigEndian.PutUint16(p[4:], frame)
				binary.BigEndian.PutUint32(p[30:], uint32(i*packets+j))
			}
			queued[i].Store(time.Since(origin).Nanoseconds())
			s.enqueue(udpLink, g)
			peak = max(peak, len(s.q[udpLink]))
		}
		for s.metrics.sent.Load() < (groups-s.drops[udpLink].Load())*frame*packets && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		s.cancel()
		a.Close()
		produced <- peak
	}()
	var buf [frame + 2]byte
	var delays []int64
	late, last := 0, -1
	for {
		_, err := io.ReadFull(res.Body, buf[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Error(err)
			break
		}
		id := int(binary.BigEndian.Uint32(buf[30:]))
		if id <= last || id >= groups*packets || binary.BigEndian.Uint16(buf[:]) != frame || !validFor(buf[2:], false, 0) {
			t.Error("bad order or framing")
			break
		}
		last = id
		age := (time.Since(origin) - time.Duration(queued[id/packets].Load())).Microseconds()
		if age > 131072 {
			late++
		}
		delays = append(delays, age)
	}
	peak := <-produced
	<-done
	if err := <-sender; err != context.Canceled {
		t.Fatal(err)
	}
	var window journal.ChannelStats
	s.metrics.batches[udpLink].Snapshot(&window, false)
	drops := int(s.drops[udpLink].Load())
	if len(delays) != (groups-drops)*packets || len(delays) == 0 || writer.count != groups-drops || len(s.q[udpLink]) != 0 || window.QueueWait.Count != uint64(writer.count) || window.BatchWrite.Count != window.QueueWait.Count {
		t.Fatal("unbalanced delivery", len(delays), drops, writer.count, window)
	}
	var delayed uint64
	for _, count := range window.QueueWait.Buckets[6:] {
		delayed += count
	}
	t.Logf("peak=%d sent=%d delivered=%d late=%d drops=%d missing=%d wait_tail=%d wait95_us=%d pipe99_us=%d pipe_max_us=%d http_max_us=%d delivery95_us=%d", peak, groups*packets, len(delays), late, drops, drops*packets, delayed, window.QueueWait.P95US, window.BatchWrite.P99US, s.maxWrite[udpLink].Load(), writer.max.Microseconds(), testRank(delays, 95))
}
