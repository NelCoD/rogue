package macnet

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerIdentityInBothDirections(t *testing.T) {
	// Limit the pathname length on Darwin, which has a 104-byte sun_path.
	dir, err := os.MkdirTemp("/private/tmp", "betty-peer-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := &net.UnixAddr{Name: filepath.Join(dir, "control"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	uid := uint32(os.Getuid())
	for _, conn := range []*net.UnixConn{client, server} {
		if err := VerifyPeer(conn, uid, os.Getpid()); err != nil {
			t.Fatal(err)
		}
		if VerifyPeer(conn, uid, os.Getpid()+1) == nil || VerifyPeer(conn, uid+1, 0) == nil {
			t.Fatal("accepted wrong peer")
		}
	}
}
