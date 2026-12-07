package journal

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func readLog(t *testing.T, path string) []record {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var records []record
	for line := range bytes.Lines(data) {
		var rec record
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil || line[len(line)-1] != '\n' || !json.Valid(line) {
			t.Fatalf("invalid JSONL: %s (%v)", line, err)
		}
		if _, err := time.Parse(timestamp, rec.Timestamp); err != nil || rec.Version != 1 {
			t.Fatalf("invalid envelope: %s", line)
		}
		records = append(records, rec)
	}
	return records
}

func TestFieldsAndPrivacy(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	dir := t.TempDir()
	log := NewClient(dir)
	secret := "192.0.2.1:4433 private.example\nAuthorization: Bearer secret"
	log.Log(Event{Name: "connect_requested", Mode: "ru-direct"})
	log.Log(Event{Name: "connect_attempt"})
	log.Log(Event{Name: secret})
	log.Log(Event{Name: "connected", Mode: secret})
	log.Log(Event{Name: "startup_failed", Stage: secret})
	log.Log(Event{Name: "session_ended", Channel: secret})
	log.Log(Event{Name: "session_started", SessionID: secret})
	log.Log(Event{Name: "session_started", SessionID: "1234567890abcdef1234567890abcdeZ"})
	log.Log(Event{Name: "channel_failed", Reason: secret})
	log.Log(Event{Name: "server_started", BuildSHA256: secret})
	log.Log(Event{Name: "connected", PeerBuildSHA256: secret})
	log.Log(Event{Name: "reconnected", PreviousSessionID: secret})
	log.Log(Event{Name: "server_started", QueueMode: secret})
	log.Log(Event{Name: "server_started", Transport: secret})
	log.Log(Event{Name: "retrying", Err: &net.OpError{Op: secret, Err: syscall.ECONNRESET}})
	log.Log(Event{Name: "connect_failed", Err: errors.New(secret)})
	log.Close()
	path := filepath.Join(dir, "client.jsonl")
	got := readLog(t, path)
	if len(got) != 3 || got[0].Component != "client" || got[0].Level != "INFO" || got[0].Mode != "ru-direct" ||
		got[1].Level != "WARN" || got[1].Reason != "connection_reset" ||
		got[2].Level != "ERROR" || got[2].Reason != "unknown" {
		t.Fatal(got)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("192.0.2.1")) || bytes.Contains(data, []byte("secret")) ||
		bytes.Contains(data, []byte("private.example")) {
		t.Fatal("unsafe diagnostic", err)
	}
}

func TestOptionalHeaders(t *testing.T) {
	const id = "abcdef0123456789abcdef0123456789"
	const digest = id + id
	for _, bad := range [][]string{nil, {""}, {id, id}, {id, digest}, {"Bearer secret"}, {id + ", " + id}, {" " + id}, {id[:31] + "z"}} {
		if SessionFromHeader(bad) != "" || BuildFromHeader(bad) != "" {
			t.Fatal("invalid diagnostic header accepted")
		}
	}
	if SessionFromHeader([]string{digest}) != "" || BuildFromHeader([]string{id}) != "" ||
		SessionFromHeader([]string{"ABCDEF0123456789abcdef0123456789"}) != id || BuildFromHeader([]string{digest}) != digest {
		t.Fatal("unexpected session or build digest")
	}
}

func TestSessionBoundaryWithInfoDisabled(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "WARN")
	dir := t.TempDir()
	log := NewGateway(dir)
	const id = "aabbccdd00112233aabbccdd00112233"
	for range 3 {
		log.Log(Event{Name: "capacity_reached", Stage: "requests"})
		log.Log(Event{Name: "queue_overflow", SessionID: id, Channel: "udp"})
	}
	log.Log(Event{Name: "session_ended", SessionID: id})
	log.Log(Event{Name: "capacity_reached", Stage: "requests"})
	log.Close()
	rows := readLog(t, filepath.Join(dir, "gateway.jsonl"))
	if len(rows) != 4 || rows[2].SessionID != id || rows[2].Count != 2 || rows[3].SessionID != "" || rows[3].Count != 3 {
		t.Fatal(rows)
	}
}

func TestLevels(t *testing.T) {
	for level, want := range map[string]int{"DEBUG": 4, "INFO": 3, "WARN": 2, "ERROR": 1, "invalid": 3} {
		t.Run(level, func(t *testing.T) {
			t.Setenv("ROGUE_LOG_LEVEL", level)
			dir := t.TempDir()
			log := NewClient(dir)
			for _, name := range []string{"connect_attempt", "connect_requested", "retrying", "connect_failed"} {
				log.Log(Event{Name: name})
			}
			log.Close()
			if got := readLog(t, filepath.Join(dir, "client.jsonl")); len(got) != want || got[want-1].Level != "ERROR" {
				t.Fatal(got)
			}
		})
	}
}

func TestWrappedErrors(t *testing.T) {
	cases := map[error]string{
		context.Canceled: "canceled", context.DeadlineExceeded: "timeout",
		io.EOF: "closed", io.ErrUnexpectedEOF: "truncated", os.ErrPermission: "permission_denied",
		syscall.ECONNREFUSED: "connection_refused", syscall.ENETUNREACH: "unreachable",
		&tls.CertificateVerificationError{Err: errors.New("private.example")}: "certificate_invalid",
	}
	if runtime.GOOS == "windows" {
		cases[syscall.Errno(10054)] = "connection_reset"
		cases[syscall.Errno(10060)] = "timeout"
		cases[syscall.Errno(10061)] = "connection_refused"
		cases[syscall.Errno(10065)] = "unreachable"
	}
	for err, want := range cases {
		if got := Code(fmt.Errorf("sensitive data: %w", err)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestHourOfRetriesAndRecovery(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		log := NewClient(dir)
		defer log.Close()
		retry := Event{Name: "retrying", Mode: "full", Err: context.DeadlineExceeded}
		for range 1800 {
			log.Log(retry)
			time.Sleep(2 * time.Second)
		}
		synctest.Wait()
		log.FlushRepeats()
		log.Log(Event{Name: "connected", Mode: "full"})
		log.Log(retry)
		log.Log(retry)
		log.Close()
		got := readLog(t, filepath.Join(dir, "client.jsonl"))
		if len(got) != 16 || got[0].Count != 0 || got[13].Name != "connected" ||
			got[14].Count != 0 || got[15].Count != 1 {
			t.Fatal(got)
		}
		total := uint64(1)
		for _, rec := range got[1:13] {
			if rec.Name != "retrying" || rec.Count == 0 || rec.Reason != "timeout" {
				t.Fatal(rec)
			}
			total += rec.Count
		}
		if total != 1800 {
			t.Fatal(total)
		}
	})
}

func TestConcurrentFailures(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "WARN")
	dir := t.TempDir()
	log := NewGateway(dir)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 100 {
				log.Log(Event{Name: "auth_rejected", Err: context.DeadlineExceeded})
				log.Log(Event{Name: "auth_rejected", Err: net.ErrClosed})
			}
		})
	}
	wg.Wait()
	log.Close()
	log.Log(Event{Name: "gateway_error"})
	got := readLog(t, filepath.Join(dir, "gateway.jsonl"))
	if len(got) != 4 || got[0].Component != "gateway" || got[0].Reason == got[1].Reason ||
		got[2].Count != 1999 || got[3].Count != 1999 {
		t.Fatal(got)
	}
}

func TestRepeatWindowsErrorDetails(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := t.TempDir()
	log := NewClient(dir)
	// Different native failures can all map to the same safe reason. Each
	// group must retain its own code or filter counts, including summaries.
	for _, n := range []uint32{1, 2} {
		for range n + 1 {
			log.Log(Event{Name: "adapter_error", Stage: "dns", Err: errors.New("private.example"),
				Client: ClientData{WindowsCode: 1000 + n}})
			log.Log(Event{Name: "wfp_error", Stage: "verify", Reason: "policy_mismatch",
				Client: ClientData{Blocks: BlockCounts{Expected: 4, Installed: n}}})
		}
	}
	log.Close()
	rows := readLog(t, filepath.Join(dir, "client.jsonl"))
	var codes, blocks [3]uint64
	for _, r := range rows {
		num := max(1, r.Count)
		switch {
		case r.Name == "adapter_error" && (r.WindowsCode == 1001 || r.WindowsCode == 1002):
			codes[r.WindowsCode-1000] += num
		case r.Name == "wfp_error" && r.Blocks.Expected == 4 && (r.Blocks.Installed == 1 || r.Blocks.Installed == 2):
			blocks[r.Blocks.Installed] += num
		default:
			t.Fatal("missing diagnostic detail", r.Name, r.WindowsCode, r.Blocks, r.Count)
		}
	}
	if len(rows) != 8 || codes != [3]uint64{0, 2, 3} || blocks != codes {
		t.Fatal(len(rows), codes, blocks)
	}
}

func TestFullQueueReportsLossAndRecovers(t *testing.T) {
	dir := t.TempDir()
	// Pause the writer by starting it only after the queue has filled.
	l := &Logger{queue: make(chan record, 2), done: make(chan struct{})}
	row := record{fields: fields{Name: "connected", Level: "INFO"}}
	for range 10002 {
		l.enqueue(row)
	}
	if len(l.queue) != 2 || l.lost.Load() != 10000 {
		t.Fatal("incorrect queue accounting")
	}
	close(l.queue)
	go l.write(files{dir: dir, component: "client"})
	<-l.done
	got := readLog(t, filepath.Join(dir, "client.jsonl"))
	if len(got) != 2 || got[0].Lost != 10000 || got[1].Lost != 0 {
		t.Fatal("lost records must be counted exactly once")
	}
}

func TestWriterRecovers(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.WriteFile(dir, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		log := NewGateway(dir)
		defer log.Close()
		log.Log(Event{Name: "server_started"})
		synctest.Wait()
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		log.Log(Event{Name: "gateway_error", Stage: "serve", Err: io.EOF})
		log.Close()
		got := readLog(t, filepath.Join(dir, "gateway.jsonl"))
		if len(got) != 1 || got[0].Lost != 1 || got[0].Stage != "serve" {
			t.Fatal(got)
		}
	})
}
