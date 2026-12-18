// Package sshtransport is Betty's standalone, experimental SSH carrier.
// Each Relay or CheckAdmission owns one attempt, including its SSH sockets.
package sshtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"rogue.local/core"
)

var (
	ErrConfig  = errors.New("invalid SSH transport configuration")
	ErrHostKey = errors.New("SSH server key does not match the pinned key")
	ErrTarget  = errors.New("unexpected Rogue channel or destination")
	account    = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")
)

// Config is in memory only. TLS comes from core.ClientTLS with the original
// gateway name, CA and device identity. DeviceKey is a separate SSH key.
type Config struct {
	Gateway     netip.AddrPort // logical HTTP authority, never dialled locally
	TLS         *tls.Config
	Server      netip.AddrPort // sole outer TCP destination
	Target      netip.AddrPort // exact direct-tcpip destination on the server
	User        string
	HostKey     ssh.PublicKey
	DeviceKey   ssh.Signer
	SeparateUDP bool
	// Dialer applies platform socket policy to the outer SSH connection.
	Dialer *net.Dialer
}

func validEndpoint(a netip.AddrPort) bool {
	ip := a.Addr()
	return a.Port() != 0 && ip.Is4() && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

func (c Config) validate() error {
	if !validEndpoint(c.Server) || !validEndpoint(c.Target) || !validEndpoint(c.Gateway) ||
		c.Server == c.Gateway || c.User == "root" || !account.MatchString(c.User) ||
		c.HostKey == nil || c.DeviceKey == nil || c.TLS == nil || c.TLS.InsecureSkipVerify ||
		c.TLS.ServerName == "" || c.TLS.RootCAs == nil || len(c.TLS.Certificates) == 0 ||
		c.TLS.MinVersion < tls.VersionTLS13 {
		return ErrConfig
	}
	return nil
}

func (c Config) CheckAdmission(ctx context.Context) error {
	return c.run(ctx, core.Observer{}, func(g core.Gateway) error {
		return g.CheckAdmission(ctx)
	})
}

func (c Config) Relay(ctx context.Context, dev core.PacketDevice, ready func() error, obs core.Observer) error {
	return c.run(ctx, obs, func(g core.Gateway) error {
		return g.Relay(ctx, dev, ready, obs)
	})
}

type session struct {
	once   sync.Once
	client *ssh.Client
	err    error
}

func (s *session) close() {
	// Join an in-flight handshake, or prevent a late net/http dial from
	// starting one after the attempt was cancelled.
	s.once.Do(func() { s.err = context.Canceled })
	if s.client != nil {
		s.client.Close()
	}
}

func (c Config) run(parent context.Context, obs core.Observer, use func(core.Gateway) error) error {
	if err := c.validate(); err != nil {
		return err
	}
	lifetime, cancel := context.WithCancel(parent)
	var shared, udp session
	defer shared.close()
	defer udp.close()
	defer cancel()
	g := core.Gateway{Address: c.Gateway.String(), TLS: c.TLS, SharedCarrier: true}
	g.DialContext = func(ctx context.Context, role, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != c.Gateway.String() || (role != "main" && role != "parallel" && role != "udp") {
			return nil, ErrTarget
		}
		// net/http dials may survive the request that initiated them.
		dial, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		detach := context.AfterFunc(lifetime, stop)
		defer detach()
		if err := lifetime.Err(); err != nil {
			return nil, err
		}
		s, outer := &shared, "ssh"
		if role == "udp" && c.SeparateUDP {
			s, outer = &udp, "ssh-udp"
		}
		s.once.Do(func() {
			s.client, s.err = c.connect(dial, lifetime, outer, obs)
		})
		if s.err != nil {
			return nil, s.err
		}
		stream, err := s.client.DialContext(dial, "tcp", c.Target.String())
		if err != nil {
			// SSH has no cancellation message for a pending channel open.
			// Bound the lifetime of the background OpenChannel operation.
			if dial.Err() != nil {
				s.client.Close()
			}
			return nil, fmt.Errorf("SSH gateway channel: %w", err)
		}
		return withDeadlines(lifetime, stream), nil
	}
	err := use(g)
	// Closing the outer socket on cancellation can wake a blocked HTTP/2
	// reader before runChannels observes Done. Keep the caller's reason
	// distinct from an unsolicited SSH disconnect.
	if err != nil && parent.Err() != nil {
		return parent.Err()
	}
	return err
}

func (c Config) connect(ctx, lifetime context.Context, outer string, obs core.Observer) (*ssh.Client, error) {
	started := time.Now()
	dialer := c.Dialer
	if dialer == nil {
		dialer = new(net.Dialer)
	}
	raw, err := dialer.DialContext(ctx, "tcp4", c.Server.String())
	if err != nil {
		return nil, fmt.Errorf("SSH TCP: %w", err)
	}
	// NewClientConn itself has no context. Closing the underlying socket
	// interrupts both the version exchange and authentication.
	abort := context.AfterFunc(ctx, func() { raw.Close() })
	if obs.TCPConnected != nil {
		obs.TCPConnected(outer, started, time.Since(started), raw.LocalAddr().(*net.TCPAddr).Port)
	}
	check := ssh.FixedHostKey(c.HostKey)
	// With multiple server keys, the library's default preference may
	// select a different key type before the pinned one (e.g. Ed25519).
	algorithms := []string{c.HostKey.Type()}
	switch c.HostKey.Type() {
	case ssh.KeyAlgoRSA:
		algorithms = []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	case ssh.CertAlgoRSAv01:
		algorithms = []string{ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01}
	}
	cfg := &ssh.ClientConfig{
		User:              c.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(c.DeviceKey)},
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
			if check(host, remote, key) != nil {
				return ErrHostKey
			}
			return nil
		},
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, c.Server.String(), cfg)
	if !abort() || ctx.Err() != nil {
		raw.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("SSH handshake: %w", err)
	}
	context.AfterFunc(lifetime, func() { raw.Close() })
	return ssh.NewClient(conn, chans, reqs), nil
}

// x/crypto/ssh channels do not implement deadlines. Keep TLS and HTTP/2
// timeouts local to each channel, never set them on the shared TCP socket.
func withDeadlines(ctx context.Context, stream net.Conn) net.Conn {
	local, peer := net.Pipe()
	closeBoth := sync.OnceFunc(func() { peer.Close(); stream.Close() })
	stop := context.AfterFunc(ctx, closeBoth)
	pump := func(dst, src net.Conn) {
		defer stop()
		defer closeBoth()
		io.Copy(dst, src)
	}
	go pump(peer, stream)
	go pump(stream, peer)
	return local
}
