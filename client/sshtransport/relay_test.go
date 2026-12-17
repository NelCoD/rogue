package sshtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"rogue.local/core"
)

// The application runs on a private gVisor stack wired to the production
// PacketDevice API in memory. No Wintun, host routes, DNS or service calls.
type application struct {
	*core.LocalStack
	sent, received atomic.Int32
}

func newApplication(t *testing.T) *application {
	t.Helper()
	// Allow both 2 MiB writes to burst into the fake adapter. A 512-packet
	// app queue can silently drop UDP before Betty ever reads the packet.
	app := &core.LocalStack{
		Link: channel.New(8192, core.MTU, ""),
		Stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}),
	}
	t.Cleanup(func() { app.Stack.Close(); app.Stack.Wait(); app.Link.Close() })
	if e := app.Stack.CreateNIC(1, app.Link); e != nil {
		t.Fatal(e)
	}
	app.Stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	local := tcpip.AddrFrom4(core.Device.Addr().As4())
	if e := app.Stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	return &application{LocalStack: app}
}

func (a *application) ReadPacket(ctx context.Context, b []byte, wait bool) (int, error) {
	pkt := a.Link.Read()
	if pkt == nil && wait {
		pkt = a.Link.ReadContext(ctx)
	}
	if pkt == nil {
		return 0, ctx.Err()
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	if view.AsSlice()[9] == 17 {
		a.sent.Add(1)
	}
	return copy(b, view.AsSlice()), nil
}

func (a *application) WritePacket(b []byte) error {
	if b[9] == 17 {
		a.received.Add(1)
	}
	a.Inject(b)
	return nil
}

func virtual(port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: port}
}

// Model only the three Rogue endpoints, including the TLS exporter and
// one-use UDP token. Reflect traffic without opening Internet connections.
func echoGateway(t *testing.T) http.HandlerFunc {
	var primary, proof string
	ready := make(chan struct{})
	token := make(chan [32]byte, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		flush := w.(http.Flusher).Flush
		switch r.URL.Path {
		case "/packets":
			key, err := r.TLS.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
			if err != nil {
				t.Error(err)
				return
			}
			primary, proof = r.RemoteAddr, "Bearer "+base64.RawURLEncoding.EncodeToString(key)
			close(ready)
			io.WriteString(w, "ROGUE-FLOWS-1\n")
			flush()
			var offer [34]byte
			if _, err := io.ReadFull(r.Body, offer[:]); err != nil {
				return
			}
			if offer[0] != 0 || offer[1] != 0 {
				t.Error("invalid UDP offer")
				return
			}
			token <- [32]byte(offer[2:])
			<-r.Context().Done()
		case "/streams":
			<-ready
			auth := r.Header.Get("Authorization")
			if (r.RemoteAddr == primary && auth != "") || (r.RemoteAddr != primary && auth != proof) {
				t.Error("incorrect stream binding")
				return
			}
			w.Header().Set("X-Rogue-Flow", "tcp-fin-v1")
			flush()
			var buf [16384]byte
			for {
				n, err := r.Body.Read(buf[2:])
				if n > 0 {
					binary.BigEndian.PutUint16(buf[:], uint16(n))
					if _, e := w.Write(buf[:n+2]); e != nil {
						return
					}
					flush()
				}
				if err != nil {
					if err == io.EOF {
						w.Write([]byte{0, 0})
					}
					return
				}
			}
		case "/datagrams":
			var got [32]byte
			if _, err := io.ReadFull(r.Body, got[:]); err != nil {
				return
			}
			select {
			case want := <-token:
				if got != want || r.RemoteAddr == primary {
					t.Error("wrong UDP channel or token")
					return
				}
			case <-r.Context().Done():
				return
			}
			io.WriteString(w, "ROGUE-UDP-1\n")
			flush()
			var frame [core.MTU + 2]byte
			for {
				if _, err := io.ReadFull(r.Body, frame[:2]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(frame[:]))
				if n < 28 || n > core.MTU {
					t.Error("invalid UDP frame")
					return
				}
				p := frame[2 : 2+n]
				if _, err := io.ReadFull(r.Body, p); err != nil {
					return
				}
				if p[9] != 17 {
					t.Error("not UDP")
					return
				}
				// Swapping both endpoints preserves IP and UDP checksums.
				for i := range 4 {
					p[12+i], p[16+i] = p[16+i], p[12+i]
				}
				p[20], p[21], p[22], p[23] = p[22], p[23], p[20], p[21]
				w.Write(frame[:n+2])
				flush()
			}
		default:
			t.Error("unexpected Rogue endpoint")
		}
	}
}

func startRelay(t *testing.T, ctx context.Context, c Config, app *application, obs core.Observer) <-chan error {
	t.Helper()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.Relay(ctx, app, func() error { close(ready); return nil }, obs)
		close(done)
	}()
	select {
	case <-ready:
		return done
	case err := <-done:
		t.Fatal("no admission", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return nil
}

func TestRelay(t *testing.T) {
	for _, split := range []bool{false, true} {
		for _, observed := range []bool{false, true} {
			t.Run(fmt.Sprintf("separateUDP=%t/diagnostics=%t", split, observed), func(t *testing.T) {
				l := newLab(t, echoGateway(t))
				c := l.cfg
				c.SeparateUDP = split
				app := newApplication(t)
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				var physical, logical []string
				var mu sync.Mutex
				var obs core.Observer
				if observed {
					obs.TCPConnected = func(role string, started time.Time, d time.Duration, port int) {
						if port <= 0 || started.IsZero() || d < 0 {
							t.Error("invalid physical dial")
						}
						mu.Lock()
						defer mu.Unlock()
						physical = append(physical, role)
					}
					obs.ChannelOpened = func(role string, _ time.Time, _ time.Duration) {
						mu.Lock()
						defer mu.Unlock()
						logical = append(logical, role)
					}
				}
				done := startRelay(t, ctx, c, app, obs)
				defer func() { cancel(); <-done }()
				if l.channels.Load() != 1 || l.authenticated.Load() != 1 {
					t.Fatal("eager auxiliary dial")
				}
				deadline, _ := ctx.Deadline()
				var flows []*gonet.TCPConn
				var transfers sync.WaitGroup
				defer func() {
					for _, conn := range flows {
						conn.Close()
					}
					transfers.Wait()
				}()
				for _, port := range []uint16{8001, 8002} {
					conn, err := gonet.DialContextTCP(ctx, app.Stack, virtual(port), ipv4.ProtocolNumber)
					if err != nil {
						t.Fatal(err)
					}
					conn.SetDeadline(deadline)
					flows = append(flows, conn)
				}
				await(t, func() bool { return l.channels.Load() == 2 })
				if l.authenticated.Load() != 1 {
					t.Fatal("parallel created another SSH session")
				}
				for _, conn := range flows {
					transfers.Go(func() {
						data := make([]byte, 2<<20)
						rand.Read(data)
						sent := make(chan error, 1)
						go func() {
							_, err := conn.Write(data)
							if err == nil {
								err = conn.CloseWrite()
							}
							sent <- err
						}()
						got := make([]byte, len(data))
						n, err := io.ReadFull(conn, got)
						if err == nil {
							var extra [1]byte
							if more, e := conn.Read(extra[:]); more != 0 || e != io.EOF {
								t.Error("expected TCP FIN", more, e)
							}
						}
						if e := <-sent; err != nil || e != nil || !bytes.Equal(data, got) {
							t.Errorf("TCP echo: %d bytes, %v, %v", n, err, e)
						}
					})
				}
				dst := virtual(7001)
				udp, err := gonet.DialUDP(app.Stack, nil, &dst, ipv4.ProtocolNumber)
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				udp.SetDeadline(deadline)
				for i := range 8 {
					want := []byte{byte(i), 0, 1, 2, 3, 4}
					pending := app.Link.NumQueued()
					if _, err := udp.Write(want); err != nil {
						t.Fatal(err)
					}
					after := app.Link.NumQueued()
					var buf [32]byte
					n, err := udp.Read(buf[:])
					if err != nil || !bytes.Equal(buf[:n], want) {
						t.Fatalf("UDP echo %d: %v, sent to Betty=%d received=%d app queue %d -> %d", i, err, app.sent.Load(), app.received.Load(), pending, after)
					}
				}
				transfers.Wait()
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatal("relay shutdown", err)
				}
				want := []string{"ssh"}
				if split {
					want = append(want, "ssh-udp")
				}
				l.check(t, int32(len(want)), int32(len(want)), 3)
				mu.Lock()
				defer mu.Unlock()
				if observed && (!slices.Equal(physical, want) || !slices.Equal(logical, []string{"main", "parallel", "udp"})) {
					t.Fatal("wrong diagnostics", physical, logical)
				}
			})
		}
	}
}

func TestSSHDisconnect(t *testing.T) {
	l := newLab(t, admit)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := startRelay(t, ctx, l.cfg, newApplication(t), core.Observer{})
	l.drop()
	select {
	case err := <-done:
		if err == nil || ctx.Err() != nil {
			t.Fatal("SSH loss did not fail relay", err)
		}
	case <-ctx.Done():
		t.Fatal("relay stuck after SSH loss")
	}
	l.check(t, 1, 1, 1)
}

// A replacement attempt must open a new SSH session. Cancelling an
// admitted but idle relay must interrupt its blocked HTTP/2 reads.
func TestCancelAndReconnect(t *testing.T) {
	l := newLab(t, admit)
	app := newApplication(t)
	for i := int32(1); i <= 3; i++ {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := startRelay(t, ctx, l.cfg, app, core.Observer{})
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancellation did not release relay")
		}
		l.check(t, i, i, i)
	}
}
