package journal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

func TestRotation(t *testing.T) {
	s := files{dir: t.TempDir(), component: "client"}
	// Fill four generations to the exact byte limit, then cross it by one.
	for i := 1; i <= 4; i++ {
		line := bytes.Repeat([]byte{byte('0' + i)}, maxBytes-1)
		if err := s.append(line); err != nil {
			t.Fatal(err)
		}
		if err := s.append([]byte{'\n'}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.append([]byte("5")); err != nil {
		t.Fatal(err)
	}
	names, err := os.ReadDir(s.dir)
	if err != nil || len(names) != 4 {
		t.Fatal(names, err)
	}
	for i, name := range []string{"client.jsonl", "client.1.jsonl", "client.2.jsonl", "client.3.jsonl"} {
		path := filepath.Join(s.dir, name)
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 || data[0] != byte('5'-i) || (i == 0 && len(data) != 1) ||
			(i != 0 && len(data) != maxBytes) {
			t.Fatal(name, len(data), err)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatal("journal is not private", err)
			}
		}
	}
}

func TestRetentionAndInterruptedLine(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	s := files{dir: t.TempDir(), component: "gateway"}
	now := time.Now().UTC()
	row := func(age time.Duration) string {
		return fmt.Sprintf("{\"v\":1,\"ts\":%q,\"event\":\"server_started\"}\n", now.Add(-age).Format(timestamp))
	}
	old, fresh := row(31*24*time.Hour), row(29*24*time.Hour)
	for name, content := range map[string]string{
		"gateway.jsonl": old + fresh + "{\"event\":", "gateway.1.jsonl": old + fresh,
		"gateway.2.jsonl": old, "unrelated.jsonl": old,
	} {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	log := NewGateway(s.dir)
	log.Log(Event{Name: "server_started"})
	log.Close()
	if got := readLog(t, s.path(0)); len(got) != 2 || got[0].Timestamp != now.Add(-29*24*time.Hour).Format(timestamp) {
		t.Fatal(got)
	}
	if got, err := os.ReadFile(s.path(1)); err != nil || string(got) != fresh {
		t.Fatal(string(got), err)
	}
	if _, err := os.Stat(s.path(2)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired archive", err)
	}
	if data, err := os.ReadFile(filepath.Join(s.dir, "unrelated.jsonl")); err != nil || string(data) != old {
		t.Fatal("unrelated file modified", err)
	}
}

func TestHourlyRetentionWithoutTraffic(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	s := files{dir: t.TempDir(), component: "client"}
	synctest.Test(t, func(t *testing.T) {
		old := time.Now().Add(-clientRetention + time.Minute).UTC().Format(timestamp)
		line := fmt.Sprintf("{\"v\":1,\"ts\":%q,\"event\":\"connected\"}\n", old)
		for _, i := range []int{0, archives} {
			if err := os.WriteFile(s.path(i), []byte(line), 0600); err != nil {
				t.Fatal(err)
			}
		}
		l := NewClient(s.dir)
		defer l.Close()
		l.Log(Event{Name: "disconnected"})
		synctest.Wait()
		if got := readLog(t, s.path(0)); len(got) != 2 {
			t.Fatal("early expiry")
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := readLog(t, s.path(0)); len(got) != 1 || got[0].Name != "disconnected" {
			t.Fatal("idle retention failed")
		}
		if _, err := os.Stat(s.path(archives)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("old archive retained")
		}
	})
}
