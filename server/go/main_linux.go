// Rogue's Linux gateway. Run in a dedicated network namespace with NET_ADMIN.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
	"rogue.local/gateway/access"
	"rogue.local/journal"
)

type gateway struct {
	diag            *journal.Logger
	buildSHA256     string
	shutdown        <-chan struct{}
	stopping        bool
	config          *tls.Config
	pin             []byte
	policy          *addressPolicy
	dial            func(context.Context, string, string) (net.Conn, error)
	mode            string
	mu              sync.Mutex
	active          *session
	slot            uint8
	feed            *access.Feed
	limiter         *rate.Limiter
	download        *rate.Limiter
	sshGateway      bool
	limits, streams chan struct{}
}

func loadPin(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil
	}
	pin, err := hex.DecodeString(string(raw))
	if err != nil || len(pin) != sha256.Size {
		return nil, errors.New("invalid peer fingerprint")
	}
	return pin, nil
}

func load(dir string) (*gateway, error) {
	files := func(name string) string { return filepath.Join(dir, name) }
	pair, err := tls.LoadX509KeyPair(files("server.crt"), files("server.key"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(files("ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid CA")
	}
	feed, err := access.Load(files("betty-gateway.json"), pool)
	if err != nil {
		return nil, err
	}
	pin, err := loadPin(files("peer.sha256"))
	if err != nil {
		return nil, err
	}
	mode := os.Getenv("ROGUE_QUEUE_MODE")
	if mode == "" {
		mode = "adaptive"
	}
	if mode != "adaptive" && mode != "stock" && mode != "bounded" {
		return nil, errors.New("invalid queue mode")
	}
	var download *rate.Limiter
	if os.Getenv("BETTY_PILOT_TCP_50") == "1" {
		if feed != nil || len(pin) != sha256.Size {
			return nil, errors.New("pilot requires a single pinned owner")
		}
		download = rate.NewLimiter(50*125000, 64<<10)
	}
	sshFlag := os.Getenv("BETTY_SSH_GATEWAY")
	if err := feed.CheckMode(sshFlag, len(pin) != 0); err != nil {
		return nil, err
	}
	sshGateway := sshFlag == "1"
	return &gateway{download: download, sshGateway: sshGateway, config: &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true}, pin: pin, mode: mode, feed: feed,
		dial: (&net.Dialer{Timeout: 8 * time.Second}).DialContext}, nil
}

// Lab-only snapshot after measurement. No per-packet logging or payloads.
func (g *gateway) snapshot() {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.active
	if s == nil {
		return
	}
	info := tcpInfo(s.main)
	if info == nil {
		return
	}
	b, _ := json.Marshal(map[string]any{"bounded": g.mode == "bounded", "mode": g.mode, "paired": s.ready.Load(),
		"expired_batches": s.expired.Load(), "lowat_bytes": s.lowat.Load(), "max_lowat_bytes": s.peak.Load(),
		"feedback_samples": s.samples.Load(),
		"tcp_streams":      s.streams.Load(),
		"parallel_streams": s.parallelStreams.Load(),
		"dropped_batches":  []uint64{s.drops[0].Load(), s.drops[1].Load()},
		"max_write_us":     []int64{s.maxWrite[0].Load(), s.maxWrite[1].Load()},
		"main_retrans":     info.Total_retrans, "main_segments": info.Data_segs_out, "main_notsent_bytes": info.Notsent_bytes})
	fmt.Println("relay_stats", string(b))
}

func binaryHash() string {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func serve(log *journal.Logger) (err error) {
	stage := "configuration"
	defer func() {
		if err != nil {
			event := "startup_failed"
			if stage == "serve" {
				event = "gateway_error"
			}
			log.Log(journal.Event{Name: event, Stage: stage, Err: err})
			fmt.Fprintln(os.Stderr, event, stage, journal.Code(err))
		}
	}()
	g, err := load("/etc/rogue")
	if err != nil {
		return err
	}
	stage = "firewall"
	if err = g.firewall(); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	stage = "conntrack"
	if err = clearFlows(0); err != nil {
		return err
	}
	stage = "tun"
	fd, err := openTun(g.mode == "bounded", 0)
	if err != nil {
		return err
	}
	unix.Close(fd)
	stage = "listen"
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{Port: 4433})
	if err != nil {
		return err
	}
	defer listener.Close()
	if os.Getenv("ROGUE_BENCH") == "1" {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, unix.SIGUSR1)
		defer signal.Stop(signals)
		go func() {
			for range signals {
				g.snapshot()
			}
		}()
	}
	stage = "protocol"
	if mode := os.Getenv("ROGUE_HTTP2_BENCH"); mode != "" && mode != "flows" {
		return errors.New("only HTTP/2 flows is supported")
	}
	stage = "serve"
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	g.diag, g.shutdown = log, ctx.Done()
	started := time.Now()
	g.buildSHA256 = binaryHash()
	log.Log(journal.Event{Name: "server_started", QueueMode: g.mode, Transport: "http2_flows", BuildSHA256: g.buildSHA256,
		Data: journal.GatewayData{FlowLimit: maxFlows, RequestLimit: maxRequests}})
	if err = g.serveHTTP(listener); err != nil {
		return err
	}
	log.FlushRepeats()
	log.Log(journal.Event{Name: "server_stopped", Reason: "server_stop",
		Data: journal.GatewayData{DurationMS: time.Since(started).Milliseconds()}})
	return nil
}

func main() {
	log := journal.NewGateway("/var/log/rogue")
	err := serve(log)
	log.Close()
	if err != nil {
		os.Exit(1)
	}
}
