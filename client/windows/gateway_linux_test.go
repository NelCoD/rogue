// Test-only Linux adapter for the same HTTP/2 flows as the Windows CLI.
// Isolated Docker supplies an existing TUN file descriptor and disposable PKI.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type linuxTun int

func (fd linuxTun) ReadPacket(ctx context.Context, b []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := unix.Read(int(fd), b)
		if !errors.Is(err, unix.EAGAIN) {
			return n, err
		}
		if !wait {
			return 0, nil
		}
		_, err = unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 100)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return 0, err
		}
	}
	return 0, ctx.Err()
}
func (fd linuxTun) WritePacket(b []byte) error {
	n, err := unix.Write(int(fd), b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func TestGatewayLinux(t *testing.T) {
	testCase := os.Getenv("ROGUE_TEST_CASE")
	if testCase == "" {
		t.Skip("requires disposable VPS fixture")
	}
	id, err := loadImport("/peer/" + testCase + ".json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := clientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	server := id.Endpoint.String()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	start := time.Now()
	address := net.JoinHostPort(server, strconv.Itoa(int(id.Port)))
	if testCase != "traffic" && testCase != "shutdown" && testCase != "ip-san" {
		h := newWebTunnel(address, config)
		defer h.transport.CloseIdleConnections()
		c, err := h.packets(ctx, "/packets", nil, nil)
		if err == nil {
			c.Close()
			t.Fatal("unexpected admission")
		}
		var hostname x509.HostnameError
		var authority x509.UnknownAuthorityError
		if testCase == "wrong-name" && !errors.As(err, &hostname) ||
			testCase == "untrusted" && !errors.As(err, &authority) ||
			(testCase == "unenrolled" || testCase == "revoked") && !errors.Is(err, errNotAdmitted) {
			t.Fatal(err)
		}
		return
	}
	if err := unix.SetNonblock(3, true); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- webRelay(ctx, linuxTun(3), address, config, func() error {
			close(ready)
			return nil
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if os.Getenv("ROGUE_TIMED_ECHO") == "1" {
		fmt.Println("admission_ns", time.Since(start).Nanoseconds())
	}
	cmd := exec.CommandContext(ctx, "/echo-check", os.Getenv("ECHO"), server)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err = cmd.Run()
	if testCase == "shutdown" && err == nil {
		fmt.Println("ready for gateway stop")
		if ended := <-done; ended == nil || ctx.Err() != nil {
			t.Fatalf("transport did not observe remote closure: %v", ended)
		}
		fmt.Println("transport observed gateway stop")
		return
	}
	cancel()
	relayErr := <-done
	if err != nil {
		t.Fatalf("echo application: %v; relay: %v", err, relayErr)
	}
}
