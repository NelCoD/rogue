package journal

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClientExportIsLimitedToOneWeek(t *testing.T) {
	dir := t.TempDir()
	stamp := func(days int) string {
		return fmt.Sprintf("{\"ts\":%q}\n", time.Now().UTC().AddDate(0, 0, -days).Format(timestamp))
	}
	recent := stamp(6)
	for name, body := range map[string]string{
		"client.jsonl":   stamp(8) + recent + "partial",
		"client.1.jsonl": stamp(10),
		"profile.dpapi":  "private",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := ExportClient(dir, &buf); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil || len(z.File) != 1 || z.File[0].Name != "client.jsonl" {
		t.Fatal("unexpected archive", err)
	}
	f, err := z.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil || string(data) != recent {
		t.Fatal("unexpected records", err)
	}
	PruneClient(dir)
	kept, err := os.ReadFile(filepath.Join(dir, "client.jsonl"))
	if err != nil || string(kept) != recent {
		t.Fatal("old records retained", err)
	}
}
