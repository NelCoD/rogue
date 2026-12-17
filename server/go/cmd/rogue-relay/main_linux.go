// Command rogue-relay forwards an inherited TCP listener to a single numeric
// upstream. TLS and authentication stay end-to-end between Betty and the gateway.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxConnections = 256
	lowWater       = 32 << 10
	largeWindow    = 384 << 10
	initialWindow  = 512 << 10
	halfCloseIdle  = 30 * time.Second
)

func destination(s string) (string, error) {
	// Also accept the unbracketed IPv6 convention of systemd-socket-proxyd.
	i := strings.LastIndexByte(s, ':')
	if i > 0 && s[0] != '[' && strings.Contains(s[:i], ":") {
		s = "[" + s[:i] + "]" + s[i:]
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() || ap.Addr().Zone() != "" {
		return "", errors.New("expected one numeric ROGUE_UPSTREAM address and port")
	}
	return ap.String(), nil
}

func control(c *net.TCPConn, fn func(int) error) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	if err = raw.Control(func(fd uintptr) { inner = fn(int(fd)) }); err != nil {
		return err
	}
	return inner
}

func profile(c *net.TCPConn) error {
	return configureTCP(c, "bbr")
}

func configureTCP(c *net.TCPConn, congestion string) error {
	return control(c, func(fd int) error {
		// A kernel without BBR can still use the latency and queue settings.
		var failures []error
		if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, congestion); err != nil {
			failures = append(failures, fmt.Errorf("TCP_CONGESTION %s: %w", congestion, err))
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1); err != nil {
			failures = append(failures, fmt.Errorf("NODELAY: %w", err))
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, lowWater); err != nil {
			failures = append(failures, fmt.Errorf("NOTSENT_LOWAT: %w", err))
		}
		return errors.Join(failures...)
	})
}

// Small client streams keep their own window. Once a stream reaches the
// trial threshold, set the clamp once, then allow the kernel to grow it.
func primeWindow(c *net.TCPConn) (bool, error) {
	ready := false
	err := control(c, func(fd int) error {
		n, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
		if err != nil || n < largeWindow {
			return err
		}
		ready = true
		return unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, initialWindow)
	})
	return ready, err
}

func watchWindow(c *net.TCPConn, done <-chan struct{}) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		ready, err := primeWindow(c)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("client window: %v", err)
		}
		if ready || err != nil {
			return
		}
		select {
		case <-done:
			return
		case <-tick.C:
		}
	}
}

func forward(client *net.TCPConn, upstream string, idle time.Duration) {
	defer client.Close()
	if err := profile(client); err != nil {
		log.Print("client TCP profile: ", err)
	}
	dialer := net.Dialer{Timeout: 15 * time.Second, KeepAlive: -1}
	conn, err := dialer.Dial("tcp", upstream)
	if err != nil {
		return
	}
	gateway := conn.(*net.TCPConn)
	defer gateway.Close()
	if err := profile(gateway); err != nil {
		log.Print("gateway TCP profile: ", err)
	}
	done := make(chan struct{})
	defer close(done)
	go watchWindow(client, done)
	relay(client, gateway, idle)
}

// Keep io.Copy's TCP splice path. After FIN, check for progress on the
// remaining direction without forcing every connection through a Go buffer.
func progress(c *net.TCPConn) (uint64, error) {
	var bytes uint64
	err := control(c, func(fd int) error {
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			bytes = info.Bytes_received + info.Bytes_acked
		}
		return err
	})
	return bytes, err
}

func relay(client, gateway *net.TCPConn, idle time.Duration) {
	finished := make(chan error, 2)
	copyHalf := func(dst, src *net.TCPConn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			err = dst.CloseWrite()
		}
		finished <- err
	}
	go copyHalf(gateway, client)
	go copyHalf(client, gateway)
	if <-finished == nil {
		// ACKs can still drain a buffered response. A peer sending only
		// keepalives must not retain the slot. On TCP_INFO failure fall
		// back to one bounded interval for the delayed response.
		a, errA := progress(client)
		b, errB := progress(gateway)
		timer := time.NewTimer(idle)
		defer timer.Stop()
		for {
			select {
			case <-finished:
				return
			case <-timer.C:
			}
			nextA, e1 := progress(client)
			nextB, e2 := progress(gateway)
			if errA != nil || errB != nil || e1 != nil || e2 != nil || (nextA == a && nextB == b) {
				break
			}
			a, b = nextA, nextB
			timer.Reset(idle)
		}
	}
	// A hard error or a silent half-closed peer must unblock both a
	// pending read and a blocked write. Join the worker before slot release.
	client.Close()
	gateway.Close()
	<-finished
}

func admit(c *net.TCPConn, upstream string, slots chan struct{}, idle time.Duration) {
	select {
	case slots <- struct{}{}:
		go func() { defer func() { <-slots }(); forward(c, upstream, idle) }()
	default:
		c.Close()
	}
}

func serve(listener *net.TCPListener, upstream string) error {
	slots := make(chan struct{}, maxConnections)
	for {
		c, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		admit(c, upstream, slots, halfCloseIdle)
	}
}

func activated(port string) (*net.TCPListener, error) {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, errors.New("expected a single systemd listener and its port")
	}
	file := os.NewFile(3, "systemd")
	if file == nil {
		return nil, errors.New("missing listener")
	}
	defer file.Close()
	raw, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	ln, ok := raw.(*net.TCPListener)
	if !ok || ln.Addr().(*net.TCPAddr).Port != int(n) {
		raw.Close()
		return nil, errors.New("wrong listener")
	}
	return ln, nil
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected listener port")
	}
	upstream, err := destination(os.Getenv("ROGUE_UPSTREAM"))
	if err != nil {
		log.Fatal(err)
	}
	ln, err := activated(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if err := serve(ln, upstream); err != nil {
		log.Fatal(err)
	}
}
