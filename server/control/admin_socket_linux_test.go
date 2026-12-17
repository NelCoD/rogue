package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateAdminSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manage.sock")
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if ln, err := listenAdminSocket(path); err == nil {
		ln.Close()
		t.Fatal("allowed a writable socket directory")
	}
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	ln, err := listenAdminSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 {
		t.Fatalf("bad socket mode: %v, %v", info, err)
	}
	if other, err := listenAdminSocket(path); err == nil {
		other.Close()
		t.Fatal("replaced existing listener")
	}
}
