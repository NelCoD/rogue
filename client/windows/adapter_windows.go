package main

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func configure(a *wintun.Adapter, p settings, full bool) error {
	luid := winipcfg.LUID(a.LUID())
	iface, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	iface.NLMTU, iface.Metric, iface.SitePrefixLength = mtu, 1, 0
	iface.UseAutomaticMetric = false
	iface.DadTransmits = 0
	if err := iface.Set(); err != nil {
		return err
	}
	if err := luid.AddIPAddress(device); err != nil {
		return err
	}
	routes := []netip.Prefix{p.Subnet}
	if full {
		if err := luid.SetDNS(windows.AF_INET, []netip.Addr{p.DNS}, nil); err != nil {
			return err
		}
		routes = fullRoutes(p.Endpoint)
		dnsHost := netip.PrefixFrom(p.DNS, 32)
		if routes[len(routes)-1] != dnsHost {
			routes = append(routes, dnsHost)
		}
	}
	for _, prefix := range routes {
		if prefix == device.Masked() {
			continue
		} // Installed with the adapter address.
		if err := luid.AddRoute(prefix, netip.IPv4Unspecified(), 0); err != nil {
			return err
		}
	}
	return nil
}

type ring struct{ wintun.Session }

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
		return nil // Drop on ring congestion.
	}
	if err != nil {
		return err
	}
	copy(dst, packet)
	r.SendPacket(dst)
	return nil
}

// The TCP keepalive also detects a black hole without a route notification.
// Wall time (without monotonic component) detects suspend across clock sources.
func watchPath(ctx context.Context, cancel context.CancelFunc) func() {
	last := time.Now().Unix()
	ticker := time.NewTicker(2 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now().Unix()
				if now-last > 8 {
					cancel()
					return
				}
				last = now
			}
		}
	}()
	cb, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, r *winipcfg.MibIPforwardRow2) {
		if r.DestinationPrefix.Prefix().Bits() == 0 {
			cancel()
		}
	})
	return func() {
		if err == nil {
			cb.Unregister()
		}
	}
}
