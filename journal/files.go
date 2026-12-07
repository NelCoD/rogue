package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	maxBytes  = 5 << 20
	archives  = 3
	retention = 30 * 24 * time.Hour
)

type files struct {
	dir, component string
}

func (s files) path(index int) string {
	name := s.component
	if index > 0 {
		name += "." + strconv.Itoa(index)
	}
	return filepath.Join(s.dir, name+".jsonl")
}

func (s files) rotate() error {
	// Rename over the oldest archive. No open file handles during rotation
	// on Windows, and a failed rename leaves the active file in place.
	for i := archives; i > 0; i-- {
		err := os.Rename(s.path(i-1), s.path(i))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s files) append(line []byte) error {
	if len(line) > maxBytes {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	path := s.path(0)
	var size int64
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		size = info.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if size+int64(len(line)) > maxBytes {
		if err := s.rotate(); err != nil {
			return err
		}
		size = 0
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		// Avoid joining a short write (for example, disk full) to the next line.
		f.Truncate(size)
		f.Close()
		return err
	}
	return f.Close()
}

// A quiet VPN may take months to fill one file. Expire by record timestamp,
// not by the last modification time of the active file. Repair a torn final
// line left by a killed process before appending again.
func (s files) clean(now time.Time) {
	cutoff := now.Add(-retention)
	for i := 0; i <= archives; i++ {
		path := s.path(i)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		kept := data[:0]
		for line := range bytes.Lines(data) {
			var header struct {
				Time time.Time `json:"ts"`
			}
			if line[len(line)-1] == '\n' && json.Unmarshal(line, &header) == nil && header.Time.After(cutoff) {
				kept = append(kept, line...)
			}
		}
		if len(kept) == len(data) {
			continue
		}
		if len(kept) == 0 {
			os.Remove(path)
			continue
		}
		// A failed cleanup must not truncate the original.
		replace(path, kept)
	}
}

func replace(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".journal-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
