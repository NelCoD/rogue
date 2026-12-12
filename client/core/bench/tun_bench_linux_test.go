package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rogue.local/core"
)

// The benchmark uses the shipping TLS and frame code with a lab-only Linux
// TUN descriptor. The socket workload runs in a separate unprivileged process.
func TestLabRelay(t *testing.T) {
	if os.Getenv("ROGUE_BENCH") != "1" {
		t.Skip("requires the isolated TUN lab")
	}
	id, err := core.LoadImport("/peer/traffic.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(3, true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	log.SetOutput(os.Stdout)
	if os.Getenv("ROGUE_HTTP2_BENCH") != "flows" || os.Getenv("ROGUE_FLOW_READ") != "16384" || os.Getenv("ROGUE_SPLIT_BENCH") != "1" {
		t.Fatal("expected flows, separate UDP and 16 KiB reads")
	}
	t.Fatal(core.Relay(ctx, linuxTun(3), net.JoinHostPort(id.Endpoint.String(), "4433"), cfg, nil))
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
