package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"rogue.local/journal"

	"rogue.local/core"
)

const allBlocks = 4

func (s *installation) connect(ctx context.Context, mode string) (result error) {
	diag := startClientLog(s.path("logs"), mode)
	stage := "profile"
	var fatal, closeErr error
	defer func() {
		if fatal == nil {
			fatal = result
		}
		if fatal != nil {
			switch stage {
			case "adapter", "routes":
				logWindowsError(diag, "adapter_error", mode, clientFailure(mode, stage, fatal).Stage, fatal)
			case "wfp":
				logWindowsError(diag, "wfp_error", mode, stage, fatal)
			}
		}
		diag.finish(ctx, stage, fatal)
		if closeErr != nil {
			result = errors.Join(result, closeErr)
		}
	}()
	phase := time.Now()
	id, err := s.load()
	if err != nil {
		return err
	}
	tlsConfig, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		return err
	}
	var plan *directPlan
	if mode == "ru-direct" {
		plan, err = s.directPlan(id.Settings)
		if err != nil {
			diag.fallback(err)
			mode = "full"
		}
	}
	plan, err = withSSH(plan, sshIPv4Pair, id.DNS)
	if err != nil {
		return err
	}
	diag.startup.ProfileUS = time.Since(phase).Microseconds()
	phase = time.Now()
	stage = "policy"
	var blocks windows.Handle
	if err := s.guardCall("GuardArm", uintptr(unsafe.Pointer(&blocks))); err != nil {
		logPolicy(diag, mode, stage, allBlocks, 0, err)
		return err
	}
	// Release the dynamic blocks last, after Wintun and its routes are gone.
	defer func() {
		if err := s.guardCall("GuardClose", uintptr(blocks)); err != nil {
			logWindowsError(diag, "wfp_error", mode, "cleanup", err)
			closeErr = errors.Join(closeErr, err)
		}
	}()
	ctx, recovery := startBettyRecovery(ctx)
	defer recovery.stop()
	count, err := s.policy(0)
	logPolicy(diag, mode, stage, allBlocks, count, err)
	if err != nil {
		return err
	}
	if count != allBlocks {
		return errors.New("incomplete WFP block policy")
	}
	diag.startup.PolicyUS = time.Since(phase).Microseconds()
	stage = "adapter"
	phase = time.Now()
	a, err := wintun.CreateAdapter("betty", "Betty", nil)
	if err != nil {
		return fmt.Errorf("create Wintun: %w", err)
	}
	defer func() {
		if err := a.Close(); err != nil {
			logWindowsError(diag, "adapter_error", mode, "cleanup", err)
		}
	}()
	diag.startup.AdapterUS = time.Since(phase).Microseconds()
	phase = time.Now()
	exe, err := windows.UTF16PtrFromString(s.exe)
	if err != nil {
		return err
	}
	ip := id.Endpoint.As4()
	var handle windows.Handle
	iface, err := winipcfg.LUID(a.LUID()).Interface()
	if err != nil {
		return err
	}
	stage = "wfp"
	err = s.guardCall("GuardSession", uintptr(a.LUID()), uintptr(iface.InterfaceIndex), uintptr(binary.BigEndian.Uint32(ip[:])), uintptr(id.Port),
		uintptr(unsafe.Pointer(exe)), uintptr(unsafe.Pointer(&handle)))
	if err != nil {
		return err
	}
	defer func() {
		if err := s.guardCall("GuardClose", uintptr(handle)); err != nil {
			logWindowsError(diag, "wfp_error", mode, "cleanup", err)
		}
	}()
	diag.startup.PolicyUS += time.Since(phase).Microseconds()
	stage = "adapter"
	phase = time.Now()
	session, err := a.StartSession(4 << 20)
	if err != nil {
		return fmt.Errorf("start Wintun session: %w", err)
	}
	defer session.End()
	if err := configure(a, id.Tunnel(), id.DNS, protectedRoutes(id.Settings)); err != nil {
		return fmt.Errorf("configure tunnel adapter: %w", err)
	}
	diag.startup.AdapterUS += time.Since(phase).Microseconds()
	tun := deviceRing{ring{session, &diag.metrics}, id.Tunnel().Addr().As4()}
	var direct *directSession
	if plan != nil {
		direct = &directSession{owner: s, plan: plan, tun: winipcfg.LUID(a.LUID()), dev: tun, metrics: &diag.metrics}
		defer func() {
			closeErr = direct.close()
			if closeErr != nil {
				logWindowsError(diag, "wfp_error", mode, "cleanup", closeErr)
			}
		}()
	}
	address := net.JoinHostPort(id.Endpoint.String(), strconv.Itoa(int(id.Port)))
	stage = "connect"
	retrying := false
	for ctx.Err() == nil {
		diag.attempt()
		pathCtx, cancel := context.WithCancelCause(ctx)
		unwatch := watchPath(pathCtx, cancel, direct, diag.log)
		var err error
		var dev core.PacketDevice = tun
		if direct != nil {
			err = direct.sync(ctx)
			if err != nil && !errors.Is(err, errNoUplink) {
				cancel(nil)
				unwatch()
				stage = "routes"
				var wfp *guardError
				if errors.As(err, &wfp) {
					stage = "wfp"
				}
				return err
			}
			if err == nil {
				dev = direct.bridge
			}
		}
		if err == nil {
			started := time.Now()
			err = s.attempt(pathCtx, dev, address, tlsConfig, mode, diag, func() {
				recovery.connected()
				retrying = false
				diag.ready(time.Since(started))
			})
		}
		cancel(nil)
		unwatch()
		if ctx.Err() != nil {
			break
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) || errors.Is(err, core.ErrIncompatibleGateway) || errors.Is(err, errLocalSetup) {
			diag.failed(err, false)
			fatal = err
			if certErr != nil {
				return errors.New("gateway certificate verification failed (CA, validity or SAN)")
			}
			if errors.Is(err, core.ErrIncompatibleGateway) {
				return core.ErrIncompatibleGateway
			}
			return err
		}
		if change, ok := context.Cause(pathCtx).(*pathChange); ok {
			err = change
		}
		diag.failed(err, true)
		if !retrying {
			recovery.retry()
			var reason string
			if err != nil {
				reason = clientFailure(mode, stage, err).Reason
				if reason == "" {
					reason = journal.Code(err)
				}
			}
			s.setStatus(tunnelStatus{retrying: true, reason: reason})
			retrying = true
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return nil
}

var errLocalSetup = errors.New("cannot activate tunnel")

func (s *installation) attempt(ctx context.Context, dev core.PacketDevice, address string, config *tls.Config, mode string, diag *clientLog, connected func()) error {
	// Direct traffic keeps its reader during authentication, including
	// retries. Hand off the ring only once the flows stack can take over.
	var resumeDirect func()
	defer func() {
		if resumeDirect != nil {
			resumeDirect()
		}
	}()
	return core.RelayWithObserver(ctx, dev, address, config, func() error {
		if bridge, ok := dev.(*directBridge); ok {
			bridge.stopIdle()
			resumeDirect = bridge.idle
		}
		// Drop packets left from the previous session, bounded by the ring.
		var discard [core.MTU]byte
		for read := 0; read < 4<<20; {
			n, err := dev.ReadPacket(ctx, discard[:], false)
			if err != nil {
				return core.RelayFailure("tun", "read", err)
			}
			if n == 0 {
				break
			}
			read += n + 4
		}
		count, err := s.policy(0)
		logPolicy(diag, mode, "verify", allBlocks, count, err)
		if err != nil {
			return core.RelayFailure("", "verify", fmt.Errorf("%w: %w", errLocalSetup, err))
		}
		if count != allBlocks {
			return core.RelayFailure("", "verify", fmt.Errorf("%w: unexpected WFP block count %d/%d", errLocalSetup, count, allBlocks))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s.setStatus(tunnelStatus{connected: true})
		connected()
		return nil
	}, diag.observer())
}

// The controller waits for the tunnel to finish before cleanup. MSI also
// calls this after stopping the service, including on an upgrade.
func (s *installation) disconnect() error {
	log := journal.NewClient(s.path("logs"))
	defer log.Close()
	count, err := s.policy(2)
	logPolicy(log, "", "cleanup", 0, count, err)
	if err != nil {
		return err
	}
	if count != 0 {
		return errors.New("WFP block policy still installed")
	}
	log.Log(journal.Event{Name: "cleanup_completed"})
	return nil
}

func main() {
	log.SetOutput(io.Discard)
	if len(os.Args) == 3 && os.Args[1] == "service" {
		if runService(os.Args[2]) == nil {
			return
		}
	} else if len(os.Args) == 2 && os.Args[1] == "cleanup" {
		s, err := installed()
		if err == nil {
			defer s.guard.Release()
			if s.disconnect() == nil {
				return
			}
		}
	}
	os.Exit(1)
}
