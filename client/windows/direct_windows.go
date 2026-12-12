package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type uplink struct {
	LUID winipcfg.LUID
	Hop  netip.Addr
}

type routeJournal struct {
	uplink
	Metric   uint32
	Prefixes []netip.Prefix
}

const routeFile = "ru-routes.json"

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
			best = uplink{r.InterfaceLUID, r.NextHop.Addr()}
			cost = metric
		}
	}
	if best.LUID == 0 {
		return best, errNoUplink
	}
	return best, nil
}

var errNoUplink = errors.New("no active IPv4 uplink for RU routes")

func matchingRows(rows []winipcfg.MibIPforwardRow2, path uplink) map[netip.Prefix]*winipcfg.MibIPforwardRow2 {
	out := make(map[netip.Prefix]*winipcfg.MibIPforwardRow2)
	for i := range rows {
		r := &rows[i]
		if r.InterfaceLUID == path.LUID && r.NextHop.Addr() == path.Hop {
			out[r.DestinationPrefix.Prefix()] = r
		}
	}
	return out
}

// Older installations may leave a journal if the worker crashed during
// an upgrade. Only delete routes owned by that version of Rogue.
func (j routeJournal) owned(rows []winipcfg.MibIPforwardRow2) []*winipcfg.MibIPforwardRow2 {
	existing := matchingRows(rows, j.uplink)
	var owned []*winipcfg.MibIPforwardRow2
	for _, prefix := range j.Prefixes {
		r := existing[prefix]
		if r != nil && r.Metric == j.Metric && r.Protocol == winipcfg.RouteProtocolNetMgmt {
			owned = append(owned, r)
		}
	}
	return owned
}

// Caller holds run.lock. In particular, disconnect must finish this before
// removing the persistent WFP blocks, even after a forced worker exit.
func (s *installation) cleanupDirect() error {
	file := s.path(routeFile)
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var j routeJournal
	if json.Unmarshal(raw, &j) != nil || j.LUID == 0 || !j.Hop.Is4() || j.Metric < 4096 || j.Metric >= 8192 {
		return errors.New("invalid RU route journal")
	}
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	var first error
	for _, row := range j.owned(rows) {
		if err := row.Delete(); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) && first == nil {
			first = fmt.Errorf("remove RU route %s: %w", row.DestinationPrefix.Prefix(), err)
		}
	}
	if first != nil {
		return first
	}
	return os.Remove(file)
}

type directSession struct {
	owner   *installation
	plan    *directPlan
	tun     winipcfg.LUID
	path    uplink
	guard   windows.Handle
	dev     packetDevice
	bridge  *directBridge
	metrics *clientMetrics
}

func (d *directSession) close() error {
	if d.bridge != nil {
		d.bridge.close()
		d.bridge = nil
	}
	if d.guard != 0 {
		if err := d.owner.guardCall("GuardClose", uintptr(d.guard)); err != nil {
			return err
		}
		d.guard = 0
	}
	d.path = uplink{}
	return nil
}

func (d *directSession) sync(ctx context.Context) error {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	path, pathErr := pickUplink(rows, d.tun)
	if pathErr == nil && path == d.path && d.bridge != nil {
		return nil
	}
	if err := d.close(); err != nil {
		return err
	}
	if pathErr != nil {
		return pathErr
	}
	iface, err := path.LUID.Interface()
	if err != nil {
		return err
	}
	var h windows.Handle
	if len(d.plan.ranges) > 0 {
		if err := d.owner.guardCall("GuardDirect", uintptr(path.LUID), uintptr(unsafe.Pointer(&d.plan.ranges[0])),
			uintptr(len(d.plan.ranges)), uintptr(unsafe.Pointer(&h))); err != nil {
			return err
		}
	}
	d.path, d.guard = path, h
	startupMark("direct_wfp")
	d.bridge, err = newDirectBridge(ctx, d.dev, d.plan, iface.InterfaceIndex, d.metrics)
	if err != nil {
		return err
	}
	if d.plan.apps {
		d.bridge.appDial = d.appDial
	}
	d.bridge.idle()
	startupMark("direct_stack")
	return nil
}
