//go:build linux

// Probe is a persistent client for the isolated revocation lab. Its only
// external sockets are Betty's own enrollment and transport connections.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"rogue.local/core"
	"rogue.local/sshtransport"
)

type result map[string]any

func success() result         { return result{"ok": true} }
func fail(code string) result { return result{"ok": false, "error": code} }
func denied() result          { return result{"ok": false, "denied": true} }

type probe struct {
	key []byte
	id  *core.Identity
	run *session
}

func (p *probe) enroll(ctx context.Context, link string) result {
	inv, err := core.ParseInvitation(link)
	if err != nil || inv.Address != "192.0.2.2:8443" {
		return fail("invitation")
	}
	// Refuse accidental execution on the Linux host. The orchestrator also
	// places the probe on internal-only networks, without host networking.
	if _, err := os.Stat("/.dockerenv"); err != nil {
		return fail("container")
	}
	if p.key == nil {
		p.key, err = core.NewDeviceKey()
		if err != nil {
			return fail("key")
		}
	}
	ids, err := inv.Redeem(ctx, p.key)
	if errors.Is(err, core.ErrInvitation) {
		return denied()
	}
	if errors.Is(err, core.ErrController) {
		return fail("controller")
	}
	if errors.Is(err, core.ErrBundle) {
		return fail("bundle")
	}
	if err != nil {
		return fail("enroll")
	}
	if len(ids) != 1 {
		for i := range ids {
			ids[i].ClearKeys()
		}
		return fail("route_count")
	}
	id := &ids[0]
	leaf, _ := pem.Decode(id.Certificate)
	if id.Validate() != nil || leaf == nil || leaf.Type != "CERTIFICATE" {
		id.ClearKeys()
		return fail("identity")
	}
	if id.DNS != netip.AddrFrom4(echoIP) || id.Subnet != netip.PrefixFrom(id.DNS, 32) {
		id.ClearKeys()
		return fail("dns_route")
	}
	outside := netip.AddrPortFrom(id.Endpoint, id.Port).String()
	if (id.SSH == nil && outside != "10.245.9.3:4433") ||
		(id.SSH != nil && (outside != "10.245.9.4:22" || id.SSH.GatewayPort != 14433)) {
		id.ClearKeys()
		return fail("endpoint")
	}
	if p.id != nil {
		p.id.ClearKeys()
	}
	p.id = id
	pin := sha256.Sum256(leaf.Bytes)
	return result{"ok": true, "slot": id.Registration.Slot, "pin": hex.EncodeToString(pin[:]),
		"address": id.Tunnel().Addr().String()}
}

type transport interface {
	CheckAdmission(context.Context) error
	Relay(context.Context, core.PacketDevice, func() error, core.Observer) error
}

// Match the Windows profile relay, including the pinned host key and the
// separate inner TLS authority. Never retry SSH as a direct connection.
func gateway(id *core.Identity) (transport, func(), error) {
	cfg, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	addr := netip.AddrPortFrom(id.Endpoint, id.Port)
	s := id.SSH
	if s == nil {
		return core.Gateway{Address: addr.String(), TLS: cfg}, func() {}, nil
	}
	host, err := ssh.NewPublicKey(ed25519.PublicKey(s.HostKey))
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(s.Seed)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return sshtransport.Config{
		Server: addr, Gateway: netip.AddrPortFrom(id.Endpoint, s.GatewayPort),
		Target: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.GatewayPort),
		TLS:    cfg, HostKey: host, User: s.User, DeviceKey: signer,
	}, func() { clear(key) }, nil
}

func admission(err error) result {
	if err == nil {
		return success()
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return fail("not_listening")
	}
	if errors.Is(err, core.ErrNotAdmitted) {
		return result{"ok": false, "refused_by": "gateway"}
	}
	// x/crypto/ssh has no exported client error for rejected authentication.
	// Do not accept a disconnected socket, timeout or host key mismatch.
	for e := err; e != nil; e = errors.Unwrap(e) {
		if strings.HasPrefix(e.Error(), "ssh: unable to authenticate, attempted methods ") {
			return result{"ok": false, "refused_by": "openssh"}
		}
	}
	return fail("admission")
}

// The application runs entirely on a private IPv4 stack, including DNS.
type application struct {
	core.LocalStack
	addr [4]byte
}

func (a *application) PacketAddress() [4]byte { return a.addr }
func (a *application) close() {
	a.Stack.Close()
	a.Stack.Wait()
	a.Link.Close()
}

func newApplication(id *core.Identity) *application {
	a := &application{addr: id.Tunnel().Addr().As4()}
	a.Link = channel.New(512, core.MTU, "")
	a.Stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	address := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(a.addr).WithPrefix()}
	if a.Stack.CreateNIC(1, a.Link) != nil || a.Stack.AddProtocolAddress(1, address, stack.AddressProperties{}) != nil {
		a.close()
		return nil
	}
	a.Stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return a
}

func (a *application) ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error) {
	packet := a.Link.Read()
	if packet == nil && wait {
		packet = a.Link.ReadContext(ctx)
	}
	if packet == nil {
		return 0, ctx.Err()
	}
	defer packet.DecRef()
	view := packet.ToView()
	defer view.Release()
	if view.Size() > len(dst) {
		return 0, io.ErrShortBuffer
	}
	return copy(dst, view.AsSlice()), nil
}

func (a *application) WritePacket(packet []byte) error {
	a.Inject(packet)
	return nil
}

var echoIP = [4]byte{10, 245, 9, 10}

const (
	dnsName  = "\x02p0\x04test\x00"
	typeA    = "\x00\x01\x00\x01" // A, IN
	question = dnsName + typeA
)

func dnsAnswer(query, reply []byte) bool {
	if len(reply) < len(query) || !bytes.Equal(reply[:2], query[:2]) ||
		string(reply[2:12]) != "\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" ||
		string(reply[12:len(query)]) != question {
		return false
	}
	answer := reply[len(query):]
	// Accept a literal owner or a compression pointer to the question.
	if bytes.HasPrefix(answer, []byte{0xc0, 0x0c}) {
		answer = answer[2:]
	} else if bytes.HasPrefix(answer, []byte(dnsName)) {
		answer = answer[len(dnsName):]
	} else {
		return false
	}
	return len(answer) == 14 && string(answer[:4]) == typeA &&
		string(answer[8:10]) == "\x00\x04" && bytes.Equal(answer[10:], echoIP[:])
}

type session struct {
	cancel                  context.CancelFunc
	done                    chan struct{}
	stopped                 atomic.Bool
	tcp, udp, dns, failures atomic.Uint64
}

func (s *session) stats() result {
	return result{"ok": true, "stopped": s.stopped.Load(), "tcp": s.tcp.Load(),
		"udp": s.udp.Load(), "dns": s.dns.Load(), "errors": s.failures.Load()}
}

func exchange(conn net.Conn, port uint16, request, reply []byte) bool {
	if port == 53 {
		rand.Read(request[:2]) // DNS transaction ID
	} else {
		rand.Read(request)
	}
	if conn.SetDeadline(time.Now().Add(3*time.Second)) != nil {
		return false
	}
	if n, err := conn.Write(request); err != nil || n != len(request) {
		return false
	}
	if port == 8080 {
		_, err := io.ReadFull(conn, reply)
		return err == nil && bytes.Equal(request, reply)
	}
	n, err := conn.Read(reply)
	if port == 53 {
		return err == nil && dnsAnswer(request, reply[:n])
	}
	return err == nil && bytes.Equal(request, reply[:n])
}

func (s *session) traffic(ctx context.Context, app *application, port uint16, count *atomic.Uint64, first chan<- result) {
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(echoIP), Port: port}
	var conn net.Conn
	var err error
	name, request, interval := "udp", make([]byte, 128), 100*time.Millisecond
	if port == 8080 {
		conn, err = gonet.DialContextTCP(ctx, app.Stack, dst, ipv4.ProtocolNumber)
		name, request, interval = "tcp", make([]byte, 16<<10), 25*time.Millisecond
	} else {
		conn, err = gonet.DialUDP(app.Stack, nil, &dst, ipv4.ProtocolNumber)
		if port == 53 {
			name = "dns"
			request = append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
		}
	}
	if err != nil {
		s.failures.Add(1)
		first <- fail(name + "_dial")
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	reply := make([]byte, max(512, len(request)))
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for ctx.Err() == nil {
		ok := exchange(conn, port, request, reply)
		if ctx.Err() != nil {
			return
		}
		if ok {
			if count.Add(1) == 1 {
				first <- success()
			}
		} else {
			s.failures.Add(1)
			if count.Load() == 0 {
				first <- fail(name + "_reply")
				return
			}
			if port == 8080 {
				return // Never reconnect a broken stream in a revocation test.
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (p *probe) start(g transport, cleanup func()) result {
	app := newApplication(p.id)
	if app == nil {
		cleanup()
		return fail("stack")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{cancel: cancel, done: make(chan struct{})}
	p.run = s
	first := make(chan result, 4)
	go func() {
		defer close(s.done)
		defer cleanup()
		defer app.close()
		var workers sync.WaitGroup
		err := g.Relay(ctx, app, func() error {
			workers.Go(func() { s.traffic(ctx, app, 8080, &s.tcp, first) })
			workers.Go(func() { s.traffic(ctx, app, 8081, &s.udp, first) })
			workers.Go(func() { s.traffic(ctx, app, 53, &s.dns, first) })
			return nil
		}, core.Observer{})
		s.stopped.Store(true)
		cancel()
		if err != nil {
			first <- admission(err)
		} else {
			first <- fail("stopped")
		}
		workers.Wait()
	}()
	timeout := time.NewTimer(15 * time.Second)
	defer timeout.Stop()
	for range 3 {
		select {
		case out := <-first:
			if out["ok"] != true {
				p.stop()
				return out
			}
		case <-timeout.C:
			p.stop()
			return fail("timeout")
		}
	}
	return success()
}

func (p *probe) stop() {
	if p.run != nil {
		p.run.cancel()
		<-p.run.done
	}
}

func (p *probe) command(op, link string) result {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch op {
	case "stop":
		p.stop()
		return success()
	case "stats":
		if p.run == nil {
			return fail("not_started")
		}
		return p.run.stats()
	case "start", "enroll":
		if p.run != nil && !p.run.stopped.Load() {
			return fail("active")
		}
		p.stop()
		if op == "enroll" {
			return p.enroll(ctx, link)
		}
	}
	if p.id == nil {
		return fail("not_enrolled")
	}
	switch op {
	case "refresh":
		ids, err := p.id.Refresh(ctx)
		for i := range ids {
			ids[i].ClearKeys()
		}
		// The production client currently has no sentinel for refresh 403.
		if err != nil && err.Error() == "Доступ устройства отозван или истёк" {
			return denied()
		}
		if err != nil {
			return fail("refresh")
		}
		return success()
	case "start", "admit":
		g, cleanup, err := gateway(p.id)
		if err != nil {
			return fail("gateway")
		}
		if op == "start" {
			return p.start(g, cleanup)
		}
		defer cleanup()
		return admission(g.CheckAdmission(ctx))
	}
	return fail("command")
}

func main() {
	var p probe
	defer func() {
		p.stop()
		clear(p.key)
		if p.id != nil {
			p.id.ClearKeys()
		}
	}()
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		var cmd struct{ Op, Link string }
		out := fail("json")
		if json.Unmarshal(input.Bytes(), &cmd) == nil {
			out = p.command(cmd.Op, cmd.Link)
		}
		data, _ := json.Marshal(out)
		fmt.Printf("QA %s\n", data)
	}
}
