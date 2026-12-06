package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The benchmark uses the shipping TLS and frame code with a lab-only Linux
// TUN descriptor. The socket workload runs in a separate unprivileged process.
func TestLabRelay(t *testing.T) {
	if os.Getenv("ROGUE_BENCH") != "1" {
		t.Skip("requires the isolated TUN lab")
	}
	id, err := loadImport("/peer/traffic.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(3, true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if os.Getenv("ROGUE_HTTP2_BENCH") != "" {
		log.SetOutput(os.Stdout)
		limit := 0
		if raw := os.Getenv("ROGUE_FLOW_READ"); raw != "" {
			limit, err = strconv.Atoi(raw)
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Fatal(webRelay(ctx, linuxTun(3), net.JoinHostPort(id.Endpoint.String(), "4433"), cfg, os.Getenv("ROGUE_HTTP2_BENCH"), os.Getenv("ROGUE_SPLIT_BENCH") == "1", limit))
	}
	conn, err := dialGateway(ctx, net.JoinHostPort(id.Endpoint.String(), "4433"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("relay ready")
	if os.Getenv("ROGUE_SPLIT_BENCH") == "1" {
		log.SetOutput(os.Stdout)
		t.Fatal(relaySeparate(ctx, linuxTun(3), conn, net.JoinHostPort(id.Endpoint.String(), "4433"), cfg,
			func() { fmt.Println("dual relay ready") }))
	}
	t.Fatal(relay(ctx, linuxTun(3), conn))
}

// Also works as a static counter reader inside the minimal Xray image.
func TestLabCPU(t *testing.T) {
	if os.Getenv("ROGUE_BENCH") != "1" {
		t.Skip("requires the isolated TUN lab")
	}
	data, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Print(string(data))
}
