// Rogue's Linux gateway. Run in a dedicated network namespace with NET_ADMIN.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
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
)

type gateway struct {
	config *tls.Config
	pin    []byte
	allow  bool
	mode   string
	mu     sync.Mutex
	active *session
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
	return &gateway{config: &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true}, pin: pin, allow: os.Getenv("ROGUE_ALLOW_SEPARATE_UDP") == "1", mode: mode}, nil
}

func (g *gateway) handle(raw *net.TCPConn) {
	handedOff := false
	defer func() {
		if !handedOff {
			raw.Close()
		}
	}()
	if configure(raw, g.mode != "stock") != nil {
		return
	}
	c := tls.Server(raw, g.config)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if c.Handshake() != nil {
		return
	}
	c.SetDeadline(time.Time{})
	fingerprint := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	if subtle.ConstantTimeCompare(g.pin, fingerprint[:]) != 1 {
		return
	}

	// Serialize admission, TUN lifetime and conntrack cleanup. An auxiliary
	// request may only attach to the particular session seen after mTLS.
	g.mu.Lock()
	if existing := g.active; existing != nil {
		g.mu.Unlock()
		handedOff = existing.join(c)
		return
	}
	if clearFlows() != nil {
		g.mu.Unlock()
		fmt.Println("gateway_setup_failed")
		return
	}
	fd, err := openTun(g.mode == "bounded")
	if err != nil {
		g.mu.Unlock()
		fmt.Println("gateway_setup_failed")
		return
	}
	s := newSession(fd, c, g.allow, g.mode)
	g.active = s
	g.mu.Unlock()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err = io.WriteString(c, "ROGUE-TUN-1\n"); err == nil {
		fmt.Println("authenticated")
		s.run(c)
	}
	s.cancel()
	g.mu.Lock()
	unix.Close(fd)
	if clearFlows() != nil {
		fmt.Println("gateway_cleanup_failed")
	}
	g.active = nil
	g.mu.Unlock()
	fmt.Println("disconnected")
}

// Lab-only snapshot after measurement. No per-packet logging or payloads.
func (g *gateway) snapshot() {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.active
	if s == nil {
		return
	}
	sc, err := s.main.NetConn().(*net.TCPConn).SyscallConn()
	if err != nil {
		return
	}
	var info *unix.TCPInfo
	if sc.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }) != nil || info == nil {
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

func serve() error {
	g, err := load("/etc/rogue")
	if err != nil {
		return err
	}
	if err = firewall(); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	if err = clearFlows(); err != nil {
		return err
	}
	fd, err := openTun(g.mode == "bounded")
	if err != nil {
		return err
	}
	unix.Close(fd)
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
	if mode := os.Getenv("ROGUE_HTTP2_BENCH"); mode != "" {
		return g.serveHTTP(listener, mode)
	}
	fmt.Println("listening")
	slots := make(chan struct{}, 8)
	for {
		slots <- struct{}{}
		raw, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		go func() { defer func() { <-slots }(); g.handle(raw) }()
	}
}

func main() {
	if err := serve(); err != nil {
		fmt.Fprintln(os.Stderr, "gateway startup failed:", err)
		os.Exit(1)
	}
}
