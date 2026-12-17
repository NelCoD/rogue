package main

import (
	"context"
	"errors"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"rogue.local/core"
)

func configure(a *wintun.Adapter, tunnel netip.Prefix, dns netip.Addr, routes []netip.Prefix) error {
	luid := winipcfg.LUID(a.LUID())
	iface, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	iface.NLMTU, iface.Metric, iface.SitePrefixLength = core.MTU, 1, 0
	iface.UseAutomaticMetric = false
	iface.DadTransmits = 0
	if err := iface.Set(); err != nil {
		return err
	}
	if err := luid.AddIPAddress(tunnel); err != nil {
		return err
	}
	if dns.IsValid() {
		if err := luid.SetDNS(windows.AF_INET, []netip.Addr{dns}, nil); err != nil {
			return core.RelayFailure("tun", "dns", err)
		}
	}
	for _, prefix := range routes {
		if prefix == tunnel.Masked() {
			continue
		} // Installed with the adapter address.
		if err := luid.AddRoute(prefix, netip.IPv4Unspecified(), 0); err != nil {
			return core.RelayFailure("tun", "routes", err)
		}
	}
	return nil
}

type deviceRing struct {
	ring
	addr [4]byte
}

func (d deviceRing) PacketAddress() [4]byte { return d.addr }

type ring struct {
	wintun.Session
	metrics *core.Metrics
}

func (r ring) ReadPacket(ctx context.Context, dst []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		p, err := r.ReceivePacket()
		switch {
		case err == nil:
			n := len(p)
			if n <= len(dst) {
				copy(dst, p)
			}
			r.ReleaseReceivePacket(p)
			if n > len(dst) {
				r.metrics.WintunDrops.Add(1)
				continue
			}
			return n, nil
		case errors.Is(err, windows.ERROR_NO_MORE_ITEMS):
			if !wait {
				return 0, nil
			}
			if _, err := windows.WaitForSingleObject(r.ReadWaitEvent(), 200); err != nil {
				return 0, err
			}
		default:
			return 0, err
		}
	}
	return 0, ctx.Err()
}

func (r ring) WritePacket(packet []byte) error {
	dst, err := r.AllocateSendPacket(len(packet))
	if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		r.metrics.WintunDrops.Add(1)
		return nil // Drop on ring congestion.
	}
	if err != nil {
		return err
	}
	copy(dst, packet)
	r.SendPacket(dst)
	return nil
}
