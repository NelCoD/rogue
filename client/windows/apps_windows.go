package main

import (
	"context"
	"encoding/json"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const appsFile = "direct-apps.json"

func appPath(path string) (string, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".exe") ||
		strings.ContainsAny(path, "\x00\r\n\"") {
		return "", errors.New("expected an absolute EXE path")
	}
	return path, nil
}

func (s *installation) directApps() ([]string, error) {
	raw, err := os.ReadFile(s.path(appsFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var paths []string
	if err := json.Unmarshal(raw, &paths); err != nil {
		return nil, err
	}
	for i, path := range paths {
		if paths[i], err = appPath(path); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

// Mutations hold the same control and worker locks as profile selection.
func (s *installation) changeApp(path string, add bool) error {
	path, err := appPath(path)
	if err != nil {
		return err
	}
	paths, err := s.directApps()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(paths, func(other string) bool { return strings.EqualFold(path, other) })
	if add {
		if strings.EqualFold(path, s.exe) {
			return errors.New("rogue.exe manages the VPN connection")
		}
		if index >= 0 {
			return nil
		}
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("select an executable file")
		}
		paths = append(paths, path)
	} else {
		if index < 0 {
			return nil
		}
		paths = slices.Delete(paths, index, index+1)
	}
	raw, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	return atomicWrite(s.path(appsFile), raw)
}

// Reserve the local port before connect so even the packet/transport permits
// apply only to this relay destination and socket tuple. Winsock releases the
// reservation with the socket. BFE releases the permits with the worker.
func (d *directSession) appDial(ctx context.Context, network, target string) (net.Conn, func(), error) {
	dialer := d.bridge.dialer
	bindInterface := dialer.Control
	dst := netip.MustParseAddrPort(target)
	proto := windows.IPPROTO_TCP
	if network == "udp4" {
		proto = windows.IPPROTO_UDP
	}
	var guard windows.Handle
	dialer.Control = func(network, address string, raw syscall.RawConn) error {
		if err := bindInterface(network, address, raw); err != nil {
			return err
		}
		var setupErr error
		err := raw.Control(func(fd uintptr) {
			// INET_PORT_RANGE, INET_PORT_RESERVATION_INSTANCE (Windows x64).
			request := [2]uint16{0, 1}
			var reservation struct {
				first, count uint16
				_            uint32
				token        uint64
			}
			const acquire, associate = 0x98000064, 0x98000066
			var n uint32
			sock := windows.Handle(fd)
			setupErr = windows.WSAIoctl(sock, acquire, (*byte)(unsafe.Pointer(&request)), 4,
				(*byte)(unsafe.Pointer(&reservation)), 16, &n, nil, 0)
			if setupErr != nil {
				return
			}
			setupErr = windows.WSAIoctl(sock, associate, (*byte)(unsafe.Pointer(&reservation.token)), 8,
				nil, 0, &n, nil, 0)
			if setupErr == nil {
				exe, err := windows.UTF16PtrFromString(d.owner.exe)
				if err != nil {
					setupErr = err
					return
				}
				setupErr = d.owner.guardCall("GuardAppSocket", uintptr(d.path.LUID), uintptr(ipv4Number(dst.Addr())),
					uintptr(proto), uintptr(bits.ReverseBytes16(reservation.first)), uintptr(dst.Port()),
					uintptr(unsafe.Pointer(exe)), uintptr(unsafe.Pointer(&guard)))
			}
		})
		return errors.Join(err, setupErr)
	}
	release := func() {
		if guard != 0 {
			d.owner.guardCall("GuardClose", uintptr(guard))
		}
	}
	conn, err := dialer.DialContext(ctx, network, target)
	if err != nil {
		release()
		return nil, nil, err
	}
	return conn, release, nil
}

// The other usable address on our reserved /30 marks app traffic on Wintun.
// Windows must never select it as an ordinary socket's default source.
var appSource = device.Masked().Addr().Next()

func (s *installation) startAppPolicy(tun winipcfg.LUID, paths []string) (windows.Handle, error) {
	var names []*uint16
	for _, path := range paths {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			continue // An uninstalled program cannot open a connection.
		} else if err != nil {
			return 0, err
		}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return 0, err
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return 0, nil
	}
	var row winipcfg.MibUnicastIPAddressRow
	row.Init()
	row.InterfaceLUID = tun
	row.OnLinkPrefixLength = 32
	row.SkipAsSource = true
	row.DadState = winipcfg.DadStatePreferred
	if err := row.Address.SetAddr(appSource); err != nil {
		return 0, err
	}
	var h windows.Handle
	if err := s.guardCall("GuardApps", uintptr(tun), uintptr(ipv4Number(appSource)),
		uintptr(unsafe.Pointer(&names[0])), uintptr(len(names)), uintptr(unsafe.Pointer(&h))); err != nil {
		return 0, err
	}
	if err := row.Create(); err != nil {
		return 0, errors.Join(err, s.guardCall("GuardClose", uintptr(h)))
	}
	return h, nil
}
