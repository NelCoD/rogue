package main

import (
	"context"
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"rogue.local/core"
)

type uplink struct {
	LUID  winipcfg.LUID
	Index uint32
	Hop   netip.Addr
}

func currentUplink(tun winipcfg.LUID) (uplink, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return uplink{}, err
	}
	return pickUplink(rows, tun)
}

func pickUplink(rows []winipcfg.MibIPforwardRow2, tun winipcfg.LUID) (uplink, error) {
	var best uplink
	var cost uint64
	for i := range rows {
		r := &rows[i]
		if r.InterfaceLUID == tun || r.DestinationPrefix.Prefix().Bits() != 0 || r.Loopback || r.ValidLifetime == 0 {
			continue
		}
		iface, err := r.InterfaceLUID.Interface()
		if err != nil || iface.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		switch iface.Type {
		case winipcfg.IfTypeEthernetCSMACD, winipcfg.IfTypeIEEE80211, winipcfg.IfTypeWwanpp, winipcfg.IfTypeWwanpp2:
		default:
			continue
		}
		ip, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil || !ip.Connected || ip.DisableDefaultRoutes {
			continue
		}
		metric := uint64(ip.Metric) + uint64(r.Metric)
		if best.LUID == 0 || metric < cost || (metric == cost && r.InterfaceLUID < best.LUID) {
			best = uplink{r.InterfaceLUID, iface.InterfaceIndex, r.NextHop.Addr()}
			cost = metric
		}
	}
	if best.LUID == 0 {
		return best, errNoUplink
	}
	return best, nil
}

var errNoUplink = errors.New("no active IPv4 uplink for RU routes")

type directSession struct {
	owner    *installation
	plan     *directPlan
	tun      winipcfg.LUID
	path     uplink
	guard    windows.Handle
	sshGuard windows.Handle
	dev      core.PacketDevice
	bridge   *directBridge
	metrics  *core.Metrics
}

func (d *directSession) close() error {
	if d.bridge != nil {
		d.bridge.close()
		d.bridge = nil
	}
	var result error
	for _, h := range []*windows.Handle{&d.sshGuard, &d.guard} {
		if *h != 0 {
			if err := d.owner.guardCall("GuardClose", uintptr(*h)); err != nil {
				result = errors.Join(result, err)
			} else {
				*h = 0
			}
		}
	}
	d.path = uplink{}
	return result
}

func (d *directSession) sync(ctx context.Context) error {
	path, pathErr := currentUplink(d.tun)
	if pathErr == nil && path == d.path && d.bridge != nil {
		return nil
	}
	if err := d.close(); err != nil {
		return err
	}
	if pathErr != nil {
		return pathErr
	}
	var h windows.Handle
	if len(d.plan.ranges) > 0 {
		if err := d.owner.guardCall("GuardDirect", uintptr(path.LUID), uintptr(unsafe.Pointer(&d.plan.ranges[0])),
			uintptr(len(d.plan.ranges)), uintptr(unsafe.Pointer(&h))); err != nil {
			return err
		}
	}
	d.path, d.guard = path, h
	if d.plan.ssh[0] != 0 {
		var sshGuard windows.Handle
		if err := d.owner.guardCall("GuardSSH", uintptr(path.LUID), uintptr(d.plan.ssh[0]),
			uintptr(d.plan.ssh[1]), uintptr(unsafe.Pointer(&sshGuard))); err != nil {
			return errors.Join(err, d.close())
		}
		d.sshGuard = sshGuard
	}
	var err error
	d.bridge, err = newDirectBridge(ctx, d.dev, d.plan, path.Index, d.metrics)
	if err != nil {
		return errors.Join(err, d.close())
	}
	d.bridge.idle()
	return nil
}
