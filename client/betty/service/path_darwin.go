package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// An on-link route can omit the gateway or use a link-layer identifier.
type uplink struct {
	Index int
	Hop   string
}

// Look up the actual endpoint. Betty's own routes cover the rest of IPv4,
// so the default route alone need not describe the transport socket.
func currentMacPath(ctx context.Context, endpoint netip.Addr) (networkPath, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "-inet", endpoint.String())
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	out, err := cmd.Output()
	if err != nil {
		return networkPath{}, err
	}
	var name, hop string
	for line := range strings.SplitSeq(string(out), "\n") {
		key, value, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(key) {
		case "interface":
			name = strings.TrimSpace(value)
		case "gateway":
			hop = strings.TrimSpace(value)
		}
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return networkPath{}, errNoUplink
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return networkPath{}, err
	}
	for _, addr := range addrs {
		if ip, ok := addr.(*net.IPNet); ok && ip.IP.To4() != nil {
			source, _ := netip.AddrFromSlice(ip.IP.To4())
			return networkPath{gateway: uplink{iface.Index, hop}, source: source}, nil
		}
	}
	return networkPath{}, errNoUplink
}

// The route socket is read-only here. Ignore lookup messages, including
// our own RTM_GET, and coalesce bursts before asking for a fresh route.
func macNotifications() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "route"), nil
}

func readMacChanges(file *os.File, changes chan<- string) {
	defer close(changes)
	var buf [4096]byte
	for {
		n, err := file.Read(buf[:])
		if err != nil {
			if errors.Is(err, unix.ENOBUFS) {
				select {
				case changes <- "route_changed":
				default:
				}
				continue
			}
			return
		}
		if n < 4 || buf[2] != unix.RTM_VERSION {
			continue
		}
		var reason string
		switch buf[3] {
		case unix.RTM_ADD, unix.RTM_CHANGE, unix.RTM_DELETE, unix.RTM_REDIRECT:
			reason = "route_changed"
		case unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
			reason = "interface_changed"
		default:
			continue
		}
		select {
		case changes <- reason:
		default:
		}
	}
}

func watchMacPath(ctx context.Context, cancel context.CancelCauseFunc, endpoint netip.Addr) func() {
	watch, stop := context.WithCancel(ctx)
	var changes chan string
	file, err := macNotifications()
	if err == nil {
		changes = make(chan string, 1)
		go readMacChanges(file, changes)
	}
	read := func() (networkPath, error) { return currentMacPath(watch, endpoint) }
	base, _ := read()
	done := make(chan struct{})
	go func() {
		defer close(done)
		monitorPath(watch, cancel, base, changes, read, file == nil)
	}()
	return func() {
		stop()
		if file != nil {
			file.Close()
			for range changes {
			}
		}
		<-done
	}
}
