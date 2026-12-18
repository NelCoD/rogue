package sshtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"rogue.local/core"
)

func admit(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "ROGUE-FLOWS-1\n")
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

func TestOuterDialerCannotBeBypassed(t *testing.T) {
	l := newLab(t, admit)
	refused := errors.New("platform refused the outer socket")
	l.cfg.Dialer = &net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
		if addr != l.cfg.Server.String() {
			return ErrTarget
		}
		return refused
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := l.cfg.CheckAdmission(ctx); !errors.Is(err, refused) {
		t.Fatal("lost socket protection error", err)
	}
	l.check(t, 0, 0, 0)
}

func TestAdmission(t *testing.T) {
	for _, name := range []string{"success", "wrong-host-key", "wrong-device", "wrong-tls-name", "gateway-unavailable", "rogue-refused"} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, func(w http.ResponseWriter, r *http.Request) {
				if name == "rogue-refused" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if name != "success" || r.URL.Path != "/packets" {
					t.Error("unexpected admission")
				}
				admit(w, r)
			})
			cfg := l.cfg
			switch name {
			case "wrong-host-key":
				cfg.HostKey = signer(t).PublicKey()
			case "wrong-device":
				cfg.DeviceKey = signer(t)
			case "wrong-tls-name":
				cfg.TLS = cfg.TLS.Clone()
				cfg.TLS.ServerName = "wrong.test"
			case "gateway-unavailable":
				l.denyChannel.Store(true)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := cfg.CheckAdmission(ctx)
			if ctx.Err() != nil {
				t.Fatal("admission stalled", err)
			}
			switch name {
			case "success":
				if err != nil {
					t.Fatal(err)
				}
			case "wrong-host-key":
				if !errors.Is(err, ErrHostKey) {
					t.Fatal(err)
				}
				l.check(t, 1, 0, 0)
				return
			case "wrong-device":
				if err == nil {
					t.Fatal("unregistered SSH device accepted")
				}
				l.check(t, 1, 0, 0)
				return
			case "wrong-tls-name":
				var verify *tls.CertificateVerificationError
				if !errors.As(err, &verify) {
					t.Fatal(err)
				}
			case "gateway-unavailable":
				var open *ssh.OpenChannelError
				if !errors.As(err, &open) || open.Reason != ssh.ConnectionFailed {
					t.Fatal(err)
				}
			case "rogue-refused":
				if !errors.Is(err, core.ErrNotAdmitted) {
					t.Fatal(err)
				}
			}
			l.check(t, 1, 1, 1)
		})
	}
}

func TestSSHKeyRevocation(t *testing.T) {
	l := newLab(t, admit)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := l.cfg.CheckAdmission(ctx); err != nil {
		t.Fatal(err)
	}
	l.denyKey.Store(true)
	if err := l.cfg.CheckAdmission(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("revocation not enforced", err)
	}
	l.check(t, 2, 1, 1)
}

func TestRefuseInvalidConfigOrDestination(t *testing.T) {
	l := newLab(t, admit)
	for _, change := range []func(*Config){
		func(c *Config) { c.User = "root" },
		func(c *Config) { c.HostKey = nil },
		func(c *Config) { c.DeviceKey = nil },
		func(c *Config) { c.Server = c.Gateway },
		func(c *Config) { c.Target = netip.MustParseAddrPort("0.0.0.0:4433") },
		func(c *Config) { c.TLS = c.TLS.Clone(); c.TLS.InsecureSkipVerify = true },
	} {
		c := l.cfg
		change(&c)
		if !errors.Is(c.CheckAdmission(t.Context()), ErrConfig) {
			t.Fatal("invalid configuration accepted")
		}
	}
	err := l.cfg.run(t.Context(), core.Observer{}, func(g core.Gateway) error {
		for _, args := range [][3]string{{"main", "tcp", "127.0.0.1:1234"}, {"udp", "udp", g.Address}, {"shell", "tcp", g.Address}} {
			if _, err := g.DialContext(t.Context(), args[0], args[1], args[2]); !errors.Is(err, ErrTarget) {
				t.Fatal(err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	l.check(t, 0, 0, 0)
}

func TestHandshakeTimeout(t *testing.T) {
	l := newLab(t, admit)
	cfg := l.cfg
	ln := loopback(t)
	cfg.Server = netip.MustParseAddrPort(ln.Addr().String())
	eof := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err = io.Copy(io.Discard, c)
		}
		eof <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if err := cfg.CheckAdmission(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	select {
	case err := <-eof:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("SSH socket retained")
	}
}

func TestCancelStalledSSH(t *testing.T) {
	for _, stage := range []string{"channel", "headers", "greeting"} {
		t.Run(stage, func(t *testing.T) {
			start := make(chan struct{})
			l := newLab(t, func(w http.ResponseWriter, r *http.Request) {
				if stage == "greeting" {
					w.(http.Flusher).Flush()
				}
				close(start)
				<-r.Context().Done()
			})
			l.stallChannel.Store(stage == "channel")
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- l.cfg.CheckAdmission(ctx) }()
			if stage == "channel" {
				await(t, func() bool { return l.channels.Load() == 1 })
			} else {
				select {
				case <-start:
				case <-ctx.Done():
					t.Fatal("no request")
				}
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("cancel did not release admission")
			}
			l.check(t, 1, 1, 1)
		})
	}
}

func TestChannelReadDeadline(t *testing.T) {
	l := newLab(t, admit)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := l.cfg.run(ctx, core.Observer{}, func(g core.Gateway) error {
		c, err := g.DialContext(ctx, "main", "tcp", g.Address)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := c.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			return err
		}
		_, err = c.Read(make([]byte, 1))
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			return errors.New("no read timeout")
		}
		// Expiring one stream must not set a deadline on the SSH socket.
		return g.CheckAdmission(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	l.check(t, 1, 1, 2)
}
