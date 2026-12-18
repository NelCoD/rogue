package main

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"rogue.local/betty/service/internal/macnet"
)

func testListener(t *testing.T) *net.UnixListener {
	t.Helper()
	dir, err := os.MkdirTemp("/private/tmp", "betty-listener-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "control"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func dial(t *testing.T, l *net.UnixListener) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

// Validate a real process via the kernel audit token on the accepted socket.
func TestSignedPeer(t *testing.T) {
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	admin := false
	for _, g := range groups {
		admin = admin || g == 80
	}
	if !admin || os.Geteuid() == 0 {
		t.Skip("requires a non-root macOS administrator")
	}
	file, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/codesign", "-d", "-vvv", file).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	m := regexp.MustCompile("(?m)^CDHash=([0-9a-f]{40})$").FindSubmatch(out)
	if m == nil {
		t.Fatalf("missing cdhash: %s", out)
	}
	l := testListener(t)
	dial(t, l)
	server, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if !trustedClient(server, string(m[1])) {
		t.Fatal("valid signed peer was rejected")
	}
	if trustedClient(server, strings.Repeat("0", 40)) || trustedClient(server, "") {
		t.Fatal("untrusted peer was accepted")
	}
}

func TestExclusiveDaemon(t *testing.T) {
	l := testListener(t)
	joined := make(chan error, 1)
	reject := true
	go func() {
		joined <- serve(l, func(*net.UnixConn) bool {
			if reject {
				reject = false
				return false
			}
			return true
		}, func(c *net.UnixConn) error {
			_, err := io.Copy(io.Discard, c)
			return err
		})
	}()
	check := func(expected byte) *net.UnixConn {
		t.Helper()
		conn := dial(t, l)
		var got [1]byte
		if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != expected {
			t.Fatalf("got %v, want %d: %v", got, expected, err)
		}
		return conn
	}
	check(macnet.Denied)
	client := check(macnet.Authorized)
	check(macnet.Busy)
	client.CloseWrite()
	if _, err := io.Copy(io.Discard, client); err != nil {
		t.Fatal(err)
	}
	next := check(macnet.Authorized)
	next.CloseWrite()
	if _, err := io.Copy(io.Discard, next); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := <-joined; !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestRejectInvalidSettingsBeforeSetup(t *testing.T) {
	l := testListener(t)
	for _, data := range []string{
		"{}",
		`{"Endpoint":"192.0.2.1","DNS":"192.0.2.1"}`,
		`{"Endpoint":"192.0.2.1","DNS":"192.0.2.2","Resume":"lo0"}`,
	} {
		client := dial(t, l)
		server, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(client, data); err != nil {
			t.Fatal(err)
		}
		if err := run(server); err == nil {
			t.Fatal("accepted invalid request")
		}
		server.Close()
	}
}
