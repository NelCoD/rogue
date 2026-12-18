// betty-utun runs only for the lifetime of one authorized connection.
// It receives public network settings. Credentials and TLS stay in betty-host.
package main

/*
#cgo LDFLAGS: -framework Foundation -framework SystemConfiguration
#include <stdlib.h>
#include <SystemConfiguration/SystemConfiguration.h>
SCDynamicStoreRef installResolver(const char *, const char *);
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"rogue.local/betty/service/internal/macnet"
	"rogue.local/core"
)

func main() {
	if len(os.Args) != 4 || os.Geteuid() != 0 {
		os.Exit(1)
	}
	uid, err := strconv.ParseUint(os.Args[2], 10, 32)
	pid, e := strconv.Atoi(os.Args[3])
	if err != nil || e != nil || uid == 0 || pid <= 1 {
		os.Exit(1)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Args[1], Net: "unix"})
	if err != nil {
		os.Exit(1)
	}
	defer conn.Close()
	if macnet.VerifyPeer(conn, uint32(uid), pid) != nil {
		return
	}
	if run(conn) != nil {
		conn.Write([]byte{0})
	}
}

func command(parent context.Context, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

// Darwin route(8) can exit successfully after a rejected routing-socket
// write. Its C-locale success line ends at the interface name. Fail closed
// on a collision rather than reporting a partially installed tunnel.
func addRoute(ctx context.Context, family, prefix, device string) error {
	out, err := command(ctx, "/sbin/route", "-n", "add", family, "-net", prefix, "-interface", device)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(strings.TrimSpace(string(out)), ": gateway "+device) {
		return errors.New("route was not installed")
	}
	return nil
}

func run(conn *net.UnixConn) error {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	var config macnet.Config
	if err := json.NewDecoder(io.LimitReader(conn, 512)).Decode(&config); err != nil {
		return err
	}
	conn.SetDeadline(time.Time{})
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		var end [1]byte
		conn.Read(end[:])
		cancel()
	}()
	tunnel := core.Tunnel(config.Slot)
	local := tunnel.Addr()
	if !config.Endpoint.Is4() || !config.Endpoint.IsGlobalUnicast() || !config.DNS.Is4() || !config.DNS.IsGlobalUnicast() ||
		config.Endpoint == config.DNS || tunnel.Masked().Contains(config.Endpoint) || tunnel.Masked().Contains(config.DNS) {
		return errors.New("invalid network settings")
	}
	const controlProtocol = 2 // SYSPROTO_CONTROL
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, controlProtocol)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	unix.CloseOnExec(fd)
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err = unix.IoctlCtlInfo(fd, &info); err != nil {
		return err
	}
	if err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id}); err != nil {
		return err
	}
	name, err := unix.GetsockoptString(fd, controlProtocol, 2) // UTUN_OPT_IFNAME
	if err != nil || !strings.HasPrefix(name, "utun") {
		return errors.New("utun unavailable")
	}
	if _, err = command(lifetime, "/sbin/ifconfig", name, "inet", local.String(), local.Prev().String(), "netmask", "255.255.255.252", "mtu", strconv.Itoa(core.MTU), "up"); err != nil {
		return err
	}

	// Routes belong only to this ephemeral interface. Its destruction removes
	// them on every exit path, even if the helper is killed halfway through.
	prefixes := core.FullRoutes(config.Endpoint)
	dnsRoute := netip.PrefixFrom(config.DNS, 32)
	if !slices.Contains(prefixes, dnsRoute) {
		prefixes = append(prefixes, dnsRoute)
	}
	for _, p := range prefixes {
		if err = addRoute(lifetime, "-inet", p.String(), name); err != nil {
			return err
		}
	}
	if _, err = command(lifetime, "/sbin/ifconfig", name, "inet6", "fd00:be77::2", "prefixlen", "128", "alias"); err != nil {
		return err
	}
	for _, p := range []string{"::/1", "8000::/1"} {
		if err = addRoute(lifetime, "-inet6", p, name); err != nil {
			return err
		}
	}
	device := C.CString(name)
	address := C.CString(config.DNS.String())
	store := C.installResolver(device, address)
	C.free(unsafe.Pointer(device))
	C.free(unsafe.Pointer(address))
	if store == 0 {
		return errors.New("resolver unavailable")
	}
	defer C.CFRelease(C.CFTypeRef(store))

	if _, _, err = conn.WriteMsgUnix([]byte{1}, unix.UnixRights(fd), nil); err != nil {
		return err
	}
	<-lifetime.Done()
	return nil
}
