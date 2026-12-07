package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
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
	for _, mode := range []string{"full", "ru-direct", "split"} {
		for n := uint32(0); n <= allBlocks; n++ {
			state := mode + " connected pid=42"
			want := mode + " incomplete pid=42"
			if mode == "split" && n == 0 || mode != "split" && n == 4 {
				want = state
			}
			if got := checkedStatus(state, n); got != want {
				t.Fatalf("%s with %d blocks: %s", mode, n, got)
			}
		}
	}
}

func TestConcurrentWorkerStatus(t *testing.T) {
	s := installation{data: t.TempDir()}
	if err := s.stage("full", "retrying"); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("full retrying pid=%d", os.Getpid())
	done := make(chan struct{})
	errors := make(chan error, 2)
	var readers sync.WaitGroup
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				got, err := s.readStatus()
				if err != nil || got != want {
					errors <- fmt.Errorf("read %q, want %q (error %v)", got, want, err)
					return
				}
			}
		}()
	}
	for range 200 {
		if err := s.stage("full", "retrying"); err != nil {
			t.Error(err)
			break
		}
	}
	close(done)
	readers.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}
