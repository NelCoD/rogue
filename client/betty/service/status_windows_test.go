package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnectJournalBeforeAdapterSetup(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	s := installation{data: t.TempDir()}
	// A missing profile stops connect before it can touch WFP or Wintun.
	if err := s.connect(context.Background(), "ru-direct"); err == nil {
		t.Fatal("connected without a profile")
	}
	f, err := os.Open(filepath.Join(s.data, "logs", "client.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	for _, name := range []string{"connect_requested", "connect_failed"} {
		var row struct{ Event, Mode, Stage string }
		if err := dec.Decode(&row); err != nil || row.Event != name || row.Mode != "ru-direct" ||
			name == "connect_failed" && row.Stage != "profile" {
			t.Fatal(row, err)
		}
	}
}

func TestConnectedRequiresCompletePolicy(t *testing.T) {
	for n := uint32(0); n <= allBlocks+1; n++ {
		var out response
		out.setTunnelStatus(tunnelStatus{connected: true}, n)
		if (out.State == "on") != (n == allBlocks) || (out.Error == "") != (n == allBlocks) {
			t.Fatalf("unexpected state with %d blocks: %+v", n, out)
		}
	}
}

func TestTunnelStatusReset(t *testing.T) {
	var s installation
	s.setStatus(tunnelStatus{retrying: true, reason: "network_changed"})
	var out response
	out.setTunnelStatus(s.readStatus(), allBlocks)
	if out.State == "on" || !strings.Contains(out.Error, "network_changed") {
		t.Fatal(out)
	}
	s.setStatus(tunnelStatus{})
	out = response{}
	out.setTunnelStatus(s.readStatus(), allBlocks)
	if out.State != "loading" || out.Error != "" {
		t.Fatal(out)
	}
}
