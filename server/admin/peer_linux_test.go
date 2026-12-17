package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPanelPeerCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uid := uint32(os.Getuid())
	if !panelUID(c, uid) || panelUID(c, uid+1) {
		t.Fatal("unexpected peer uid")
	}
}
