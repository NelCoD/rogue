package journal

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	timestamp      = "2006-01-02T15:04:05.000Z"
	repeatInterval = 5 * time.Minute
)

type record struct {
	Version   int    `json:"v"`
	Timestamp string `json:"ts"`
	Component string `json:"component"`
	fields
	GatewayData
	ClientData
	// Keep minute windows out of the legacy summable stats fields.
	ClientMinute  *ClientWindow `json:"client_minute_stats,omitempty"`
	GatewayMinute *Window       `json:"minute_stats,omitempty"`
	// Count includes only occurrences not reported in a previous record.
	Count uint64 `json:"count,omitempty"`
	Lost  uint64 `json:"lost,omitempty"`
}

type repeat struct {
	timer *time.Timer
	count uint64
}

// Native error codes and filter mismatches distinguish incidents even
// when the safe reason is the same. Changing traffic counters do not.
type repeatKey struct {
	fields
	code   uint32
	blocks BlockCounts
}

func (k repeatKey) summary(count uint64) record {
	return record{fields: k.fields, Count: count, ClientData: ClientData{WindowsCode: k.code, Blocks: k.blocks}}
}

// One logger owns a component's files for the lifetime of the gateway or
// the Windows connect worker (which holds run.lock). Log never waits for I/O.
type Logger struct {
	mu       sync.Mutex
	minLevel int
	minutes  bool
	pending  map[repeatKey]*repeat
	queue    chan record
	done     chan struct{}
	lost     atomic.Uint64
}

func NewClient(dir string) *Logger  { return newLogger(dir, "client") }
func NewGateway(dir string) *Logger { return newLogger(dir, "gateway") }

func (l *Logger) Minutes() bool {
	return l != nil && l.minutes && l.minLevel <= severity["INFO"]
}

// Zero is the default for an unset or unrecognized ROGUE_LOG_LEVEL.
var severity = map[string]int{"DEBUG": -1, "INFO": 0, "WARN": 1, "ERROR": 2}

func newLogger(dir, component string) *Logger {
	l := &Logger{
		minLevel: severity[os.Getenv("ROGUE_LOG_LEVEL")],
		minutes:  os.Getenv("ROGUE_DIAGNOSTICS") == "1",
		pending:  make(map[repeatKey]*repeat),
		queue:    make(chan record, 64),
		done:     make(chan struct{}),
	}
	go l.write(files{dir: dir, component: component})
	return l
}

func (l *Logger) Log(e Event) {
	if l == nil {
		return
	}
	f, ok := e.safe()
	if !ok {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending == nil {
		return
	}
	if f.Name == "session_ended" && f.SessionID != "" {
		l.flush(f.SessionID)
	}
	if severity[f.Level] < l.minLevel {
		return
	}
	if f.Level == "WARN" || f.Level == "ERROR" {
		key := repeatKey{fields: f, code: e.Client.WindowsCode, blocks: e.Client.Blocks}
		if r := l.pending[key]; r != nil {
			r.count++
			return
		}
		r := new(repeat)
		l.pending[key] = r
		r.timer = time.AfterFunc(repeatInterval, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.pending[key] != r {
				return // Already flushed on recovery or shutdown.
			}
			if r.count == 0 {
				delete(l.pending, key)
				return
			}
			l.enqueue(key.summary(r.count))
			r.count = 0
			r.timer.Reset(repeatInterval)
		})
	}
	rec := record{fields: f, GatewayData: e.Data, ClientData: e.Client}
	switch f.Name {
	case "client_minute":
		window := e.Client.Stats
		rec.ClientMinute, rec.ClientData = &window, ClientData{}
	case "session_minute":
		window := e.Data.Stats
		rec.GatewayMinute, rec.GatewayData = &window, GatewayData{}
	}
	l.enqueue(rec)
}

// FlushRepeats ends an incident. A new outage gets its own first record
// even when the previous failure happened less than five minutes ago.
func (l *Logger) FlushRepeats() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flush("")
}

func (l *Logger) flush(sessionID string) {
	for key, r := range l.pending {
		if sessionID != "" && key.SessionID != sessionID {
			continue
		}
		r.timer.Stop()
		if r.count > 0 {
			l.enqueue(key.summary(r.count))
		}
		delete(l.pending, key)
	}
}

func (l *Logger) enqueue(rec record) {
	rec.Version, rec.Timestamp = 1, time.Now().UTC().Format(timestamp)
	select {
	case l.queue <- rec:
	default:
		l.lost.Add(1)
	}
}

func (l *Logger) Close() {
	l.mu.Lock()
	if l.pending != nil {
		l.flush("")
		l.pending = nil
		close(l.queue)
	}
	l.mu.Unlock()
	<-l.done
}

func (l *Logger) write(store files) {
	defer close(l.done)
	unavailable := false
	store.clean(time.Now())
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case now := <-tick.C:
			store.clean(now)
		case rec, ok := <-l.queue:
			if !ok {
				return
			}
			rec.Component = store.component
			rec.Lost = l.lost.Swap(0)
			line, err := json.Marshal(rec)
			if err == nil {
				err = store.append(append(line, '\n'))
			}
			if err != nil {
				l.lost.Add(rec.Lost + 1)
				if !unavailable {
					fmt.Fprintln(os.Stderr, "journal_unavailable", Code(err))
				}
			}
			unavailable = err != nil
		}
	}
}
