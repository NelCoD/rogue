package main

import (
	"os"
	"strings"
	"time"
)

func (s *installation) prunePending() {
	entries, _ := os.ReadDir(s.data)
	for _, f := range entries {
		if strings.HasPrefix(f.Name(), "pending-") && strings.HasSuffix(f.Name(), ".dpapi") {
			if info, err := f.Info(); err == nil && time.Since(info.ModTime()) > 8*24*time.Hour {
				os.Remove(s.path(f.Name()))
			}
		}
	}
}
