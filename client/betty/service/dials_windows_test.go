package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDialHistory(t *testing.T) {
	d := new(dialHistory)
	first := d.attempt()
	for _, role := range []string{"main", "udp", "parallel", "parallel"} {
		first(role, time.UnixMilli(12345), 41*time.Millisecond, 45678)
	}
	d.attempt()("main", time.Now(), time.Millisecond, 45679)
	view := d.snapshot()
	for i, reason := range []string{"session", "udp_demand", "primary_busy", "redial", "recovery"} {
		if view.Events[i].Reason != reason {
			t.Fatal("wrong dial reason", i)
		}
	}
	if view.Events[0].TCP != 41000 || view.Events[0].Start != 12345 || view.Events[4].Attempt != 2 {
		t.Fatal("wrong units or attempt")
	}
	view.Events[0].Port = 0
	for range 130 {
		first("udp", time.Now(), time.Millisecond, 45678)
	}
	view = d.snapshot()
	if view.Events[0].Port != 45678 || len(view.Events) != 128 || view.Omitted != 7 {
		t.Fatal("history is unbounded or snapshot aliases memory")
	}
	raw, err := json.Marshal(response{})
	if err != nil || strings.Contains(string(raw), "observerV1") {
		t.Fatal("ordinary status must omit diagnostics")
	}
}
