// Test-only Linux adapter for the same dialGateway/relay as the Windows CLI.
// Isolated Docker supplies an existing TUN file descriptor and disposable PKI.
package main

import (
	"context"
	"crypto/tls"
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
	c, err := dialGateway(ctx, net.JoinHostPort(server, strconv.Itoa(int(id.Port))), config)
	if testCase != "traffic" && testCase != "shutdown" && testCase != "ip-san" {
		if err == nil {
			c.Close()
			t.Fatal("unexpected admission")
		}
		var hostname x509.HostnameError
		var authority x509.UnknownAuthorityError
		if testCase == "wrong-name" && !errors.As(err, &hostname) {
			t.Fatal(err)
		}
		if testCase == "untrusted" && !errors.As(err, &authority) {
			t.Fatal(err)
		}
		if testCase == "unenrolled" || testCase == "revoked" {
			if !errors.Is(err, errNotAdmitted) || !errors.Is(err, io.EOF) {
				t.Fatal("expected post-handshake EOF:", err)
			}
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if c.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("TLS version")
	}
	if os.Getenv("ROGUE_TIMED_ECHO") == "1" {
		fmt.Println("admission_ns", time.Since(start).Nanoseconds())
	}
	if err := unix.SetNonblock(3, true); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		if id.SeparateUDP {
			done <- relaySeparate(ctx, linuxTun(3), c, net.JoinHostPort(server, strconv.Itoa(int(id.Port))), config,
				func() { fmt.Println("UDP channel admitted") })
			return
		}
		done <- relay(ctx, linuxTun(3), c)
	}()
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
