package main

import (
	"context"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"rogue.local/journal"
)

var getBestRoute2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute2")

func currentPath(endpoint netip.Addr, tun winipcfg.LUID, direct bool) (networkPath, error) {
	var index uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: endpoint.As4()}, &index); err != nil {
		return networkPath{}, err
	}
	var dst, src winipcfg.RawSockaddrInet
	if err := dst.SetAddr(endpoint); err != nil {
		return networkPath{}, err
	}
	var route winipcfg.MibIPforwardRow2
	status, _, _ := getBestRoute2.Call(0, uintptr(index), 0, uintptr(unsafe.Pointer(&dst)), 0,
		uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&src)))
	if status != 0 {
		return networkPath{}, windows.Errno(status)
	}
	if route.InterfaceLUID == tun || !src.Addr().Is4() || src.Addr().IsUnspecified() {
		return networkPath{}, errNoUplink
	}
	path := networkPath{
		gateway: uplink{route.InterfaceLUID, route.InterfaceIndex, route.NextHop.Addr()},
		source:  src.Addr(),
	}
	if direct {
		var err error
		path.direct, err = currentUplink(tun)
		if err != nil {
			return networkPath{}, err
		}
	}
	return path, nil
}

func watchPath(ctx context.Context, cancel context.CancelCauseFunc, endpoint netip.Addr, tun winipcfg.LUID, bound uplink, log *journal.Logger) func() {
	changes := make(chan string, 1)
	notify := func(reason string) {
		select {
		case changes <- reason:
		default:
		}
	}
	// Subscribe before reading the baseline, so changes during setup are
	// rechecked. The callbacks never touch the bridge or query Windows.
	routes, routeErr := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, r *winipcfg.MibIPforwardRow2) {
		if r.DestinationPrefix.Prefix().Contains(endpoint) {
			notify("route_changed")
		}
	})
	ifaces, ifaceErr := winipcfg.RegisterInterfaceChangeCallback(func(_ winipcfg.MibNotificationType, r *winipcfg.MibIPInterfaceRow) {
		if r.Family == windows.AF_INET && r.InterfaceLUID != tun {
			notify("interface_changed")
		}
	})
	addrs, addrErr := winipcfg.RegisterUnicastAddressChangeCallback(func(_ winipcfg.MibNotificationType, r *winipcfg.MibUnicastIPAddressRow) {
		if r.Address.Family == windows.AF_INET && r.InterfaceLUID != tun {
			notify("interface_changed")
		}
	})
	poll := false
	for _, err := range []error{routeErr, ifaceErr, addrErr} {
		if err != nil {
			logWindowsError(log, "adapter_error", "", "watch", err)
			poll = true
		}
	}
	read := func() (networkPath, error) { return currentPath(endpoint, tun, bound.LUID != 0) }
	base, err := read()
	if err != nil {
		logWindowsError(log, "adapter_error", "", "watch", err)
	}
	// A change between direct.sync and registration must not leave the
	// bridge pinned to an old uplink.
	if base.direct != bound {
		base.direct = bound
		notify("interface_changed")
	}
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		monitorPath(watchCtx, cancel, base, changes, read, poll)
	}()
	return func() {
		stop()
		if addrs != nil {
			addrs.Unregister()
		}
		if ifaces != nil {
			ifaces.Unregister()
		}
		if routes != nil {
			routes.Unregister()
		}
		<-done
	}
}
