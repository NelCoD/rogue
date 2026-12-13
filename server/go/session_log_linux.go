package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"

	"rogue.local/journal"
)

func (s *session) begin(g *gateway, requested time.Time, request, response http.Header) {
	var id [16]byte
	rand.Read(id[:])
	s.id = hex.EncodeToString(id[:])
	s.diag = g.diag
	// Only the gateway assigns the ID, after mTLS, pin and TUN admission.
	response.Set(journal.SessionHeader, s.id)
	if g.buildSHA256 != "" {
		response.Set(journal.BuildHeader, g.buildSHA256)
	}
	now := time.Now()
	s.metrics.start, s.metrics.regular.since = now, now
	if s.diag.Minutes() {
		s.metrics.minute = &metricPeriod{since: now}
	}
	s.metrics.cpuStart = cpuTimeUS()
	s.metrics.sockets = make(map[*tls.Conn]*socketSample)
	s.metrics.track(s.main, mainLink)
	s.diag.Log(journal.Event{Name: "session_started", SessionID: s.id,
		BuildSHA256: g.buildSHA256, PeerBuildSHA256: journal.BuildFromHeader(request.Values(journal.BuildHeader)),
		Data: journal.GatewayData{SetupMS: now.Sub(requested).Milliseconds()}})
}

var errServerStop = errors.New("server stopping")

// Publish the first cause before cancellation wakes sibling readers/writers.
// No other exit path can replace it with a secondary close error.
func (s *session) stop(channel, stage string, err error) {
	s.first.Do(func() {
		e := journal.Event{Name: "session_ended", SessionID: s.id, Channel: channel, Stage: stage, Err: err}
		switch {
		case errors.Is(err, errServerStop):
			e.Reason = "server_stop"
		case errors.Is(err, invalid):
			e.Reason = "invalid_frame"
		case errors.Is(err, io.EOF):
			e.Reason = "peer_closed"
		}
		s.endedAt = time.Now()
		e.Data.DurationMS = s.endedAt.Sub(s.metrics.start).Milliseconds()
		s.end = e
		s.cancel()
	})
}

func (s *session) reportMinute(now time.Time) {
	stats, _ := s.window(now, s.metrics.minute)
	s.diag.Log(journal.Event{Name: "session_minute", SessionID: s.id, Data: journal.GatewayData{Stats: stats}})
}

func (s *session) report(now time.Time, final bool) {
	if final {
		now = s.endedAt
		if s.metrics.minute != nil {
			s.reportMinute(now)
		}
	} else if s.ctx.Err() != nil {
		return
	}
	e := journal.Event{Name: "session_stats", SessionID: s.id}
	stats, totals := s.window(now, &s.metrics.regular)
	if final {
		e = s.end
		// All relay workers have joined. A concurrently completed UDP
		// greeting can no longer appear after the failure that stopped it.
		if e.Reason != "server_stop" && e.Reason != "peer_closed" && !errors.Is(e.Err, context.Canceled) {
			failure := e
			failure.Name = "channel_failed"
			if e.Channel == "tun" || e.Stage == "feedback" {
				failure.Name = "gateway_error"
			}
			s.diag.Log(failure)
		}
		e.Data.Totals = totals
	}
	e.Data.Stats = stats
	s.diag.Log(e)
}
