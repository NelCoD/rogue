package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"rogue.local/journal"
)

type failingSink struct{ write, fin error }

func (s failingSink) Write(p []byte) (int, error) {
	if s.write != nil {
		return 0, s.write
	}
	return len(p), nil
}
func (s failingSink) CloseWrite() error { return s.fin }

func TestReceiveFlowOutcomes(t *testing.T) {
	var m Metrics
	bad := errors.New("private.example")
	data := []byte{0, 1, 7, 0, 0}
	for _, tc := range []struct {
		data     []byte
		read     error
		sink     failingSink
		cause    error
		shutdown bool
		want     journal.ClientFlowEnd
	}{
		{data, nil, failingSink{}, nil, false, journal.ClientFlowEnd{Completed: 1}},
		{nil, context.Canceled, failingSink{}, ErrApplicationReset, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{LocalCancel: 1}}},
		{nil, context.Canceled, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{Canceled: 1}}},
		{nil, net.ErrClosed, failingSink{}, nil, true, journal.ClientFlowEnd{SessionCanceled: 1}},
		{nil, bad, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{TunnelRead: 1}}},
		{[]byte{0, 0}, bad, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{TunnelRead: 1}}},
		{data, nil, failingSink{write: bad}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{LocalWrite: 1}}},
		{data, nil, failingSink{fin: bad}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{LocalCloseWrite: 1}}},
		{[]byte{0, 0, 1}, nil, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{InvalidEnd: 1}}},
		{[]byte{0, 2, 7}, nil, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{InvalidEnd: 1}}},
		{nil, nil, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{InvalidEnd: 1}}},
		{[]byte{0x40, 1}, nil, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{Oversized: 1}}},
		{nil, context.DeadlineExceeded, failingSink{}, nil, false, journal.ClientFlowEnd{Aborted: journal.ClientAbortReasons{Timeout: 1}}},
	} {
		before, _ := m.Snapshot()
		m.FinishedOpen(true, new(FlowOpenTrace), nil, nil, false)
		var body io.Reader = bytes.NewReader(tc.data)
		if tc.read != nil {
			body = io.MultiReader(body, iotest.ErrReader(tc.read))
		}
		stage, err := receiveFlow(tc.sink, body, &m.parallel)
		m.finishedFlow(true, time.Second, stage, err, tc.cause, tc.shutdown)
		after, w := m.WindowSnapshot(false)
		delta := ClientDelta(after, before, 0)
		if delta.FlowEnd.Parallel != tc.want || delta.Aborted != tc.want.Aborted.Total() ||
			w.Channels.Parallel.Lifetime.Count != 1 || w.Channels.Main != (journal.ChannelStats{}) ||
			w.Channels.Parallel.OpenActive != 0 || w.Channels.Parallel.OpenPeak != 1 {
			t.Fatalf("got %+v (%d), want %+v", delta.FlowEnd.Parallel, delta.Aborted, tc.want)
		}
	}
	m.FinishedOpen(false, new(FlowOpenTrace), nil, nil, false)
	m.finishedFlow(false, time.Second, flowComplete, bad, nil, false)
	total, w := m.WindowSnapshot(true)
	if total.FlowEnd.Main.Aborted.Other != 1 || total.Aborted != 12 || w.Channels.Parallel.Lifetime.Count != 13 ||
		w.Channels.Parallel.LocalWrite.Count != 3 || w.Channels.Parallel.RecordWait.Count != 3 {
		t.Fatal(total.FlowEnd, w.Channels.Parallel)
	}
}

func TestChannelActivityAndOrderedHeaders(t *testing.T) {
	var m Metrics
	m.stream(false, 1)
	m.stream(true, 1)
	m.stream(true, 1)
	m.stream(true, -1)
	now := time.Now()
	for _, start := range []time.Time{now.Add(time.Second), {}, now.Add(-time.Millisecond)} {
		var failure error
		if start.IsZero() || start.After(now) {
			failure = flowHTTPStatus(502)
		}
		m.FinishedOpen(true, &FlowOpenTrace{headers: start, firstByte: now}, failure, nil, false)
	}
	total, w := m.WindowSnapshot(true)
	if w.TCPActive != 2 || w.TCPPeak != 3 || w.Channels.Main.Peak != 1 || w.Channels.Parallel.Active != 1 ||
		w.Channels.Parallel.Peak != 2 || w.Channels.Parallel.FirstByte.Count != 1 || total.FlowOpen.Parallel.FirstByte.Count != 3 {
		t.Fatal(w)
	}
	m.finishedFlow(true, time.Millisecond, flowComplete, nil, nil, false)
	m.stream(false, -1)
	m.stream(true, -1)
	_, next := m.WindowSnapshot(true)
	_, full := m.WindowSnapshot(false)
	if next.TCPActive != 0 || next.TCPPeak != 2 || next.Channels.Parallel.Peak != 1 || full.TCPPeak != 3 ||
		w.Channels.Parallel.OpenActive != 1 || next.Channels.Parallel.OpenPeak != 1 || next.Channels.Parallel.OpenActive != 0 ||
		full.Channels.Parallel.Peak != 2 || full.Channels.Parallel.FirstByte.Count != 1 {
		t.Fatal(next, full)
	}
}

func TestConcurrentFlowLifecycle(t *testing.T) {
	var m Metrics
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for range 500 {
				m.stream(i%2 == 0, 1)
				m.FinishedOpen(i%2 == 0, new(FlowOpenTrace), nil, nil, false)
				m.finishedFlow(i%2 == 0, time.Millisecond, tunnelRead, io.ErrClosedPipe, nil, false)
				m.stream(i%2 == 0, -1)
			}
		})
	}
	for i := range 100 {
		total, w := m.WindowSnapshot(i%2 == 0)
		if total.Aborted != total.FlowEnd.Main.Aborted.Total()+total.FlowEnd.Parallel.Aborted.Total() ||
			total.FlowOpen.Main.Opened != total.FlowEnd.Main.Aborted.Total()+uint64(w.Channels.Main.OpenActive) ||
			w.TCPActive != w.Channels.Main.Active+w.Channels.Parallel.Active {
			t.Fatal("torn snapshot")
		}
	}
	wg.Wait()
	total, w := m.WindowSnapshot(false)
	if total.Aborted != 8000 || total.FlowEnd.Main.Aborted.TunnelRead != 4000 || w.TCPActive != 0 {
		t.Fatal(total, w)
	}
}
