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
	"os/signal"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"rogue.local/journal"
)

const usage = "rogue import PROFILE.json | profiles | select-profile ID | direct-apps | add-direct-app EXE | remove-direct-app EXE | connect split | connect full | connect ru-direct | status | disconnect"
const allBlocks = 4

// Opt-in monotonic timestamps, with no addresses, profile fields or payloads.
// A connect worker handles one session. Stop recording on its first admission.
var connectStarted = time.Now()
var traceStartup = os.Getenv("ROGUE_CONNECT_TIMING") == "1"

func startupMark(phase string) {
	if traceStartup {
		fmt.Fprintf(os.Stderr, "connect_us %s %d\n", phase, time.Since(connectStarted).Microseconds())
		if phase == "connected" {
			traceStartup = false
		}
	}
}

func (s *installation) stage(mode, state string) error {
	// Windows can reject replacement of the status file while a reader has it open.
	lock, err := s.lockFile("status", windows.LOCKFILE_EXCLUSIVE_LOCK)
	if err != nil {
		return err
	}
	defer lock.Close()
	line := fmt.Sprintf("%s %s pid=%d", mode, state, os.Getpid())
	fmt.Println(line)
	return atomicWrite(s.path("status"), []byte(line))
}

func (s *installation) readStatus() (string, error) {
	lock, err := s.lockFile("status", 0) // Shared, waiting for an in-progress update.
	if err != nil {
		return "", err
	}
	defer lock.Close()
	b, err := os.ReadFile(s.path("status"))
	return string(b), err
}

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
	startupMark("init")
	phase := time.Now()
	id, err := s.load()
	if err != nil {
		return err
	}
	tlsConfig, err := clientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		return err
	}
	var plan *directPlan
	startupMark("profile")
	if mode == "ru-direct" {
		plan, err = loadDirectPlan(countryData, id.settings)
		if err != nil {
			diag.fallback(err)
			fmt.Fprintln(os.Stderr, err, "using full tunnel")
			mode = "full"
		}
	}
	protected := mode != "split"
	var apps []string
	if protected {
		apps, err = s.directApps()
		if err != nil {
			return err
		}
	}
	startupMark("geo")
	diag.startup.ProfileUS = time.Since(phase).Microseconds()
	phase = time.Now()
	stage = "policy"
	op := 0
	if protected {
		op = 1
	}
	count, err := s.policy(op)
	logPolicy(diag, mode, stage, expectedBlocks(mode), count, err)
	if err != nil {
		return err
	}
	if count != expectedBlocks(mode) {
		if protected {
			return errors.New("incomplete WFP block policy")
		}
		return errors.New("retained full-tunnel policy; disconnect explicitly before split mode")
	}
	startupMark("blocks")
	diag.startup.PolicyUS = time.Since(phase).Microseconds()
	stage = "routes"
	if err := s.restoreRoutePolicies(); err != nil {
		return err
	}
	if err := s.cleanupDirect(); err != nil {
		return err
	}
	stage = "status"
	if err := s.stage(mode, "starting"); err != nil {
		return err
	}
	startupMark("cleanup")
	stage = "adapter"
	phase = time.Now()
	a, err := wintun.CreateAdapter("Rogue VPN", "Rogue", nil)
	if err != nil {
		return fmt.Errorf("create Wintun: %w", err)
	}
	defer func() {
		if err := a.Close(); err != nil {
			logWindowsError(diag, "adapter_error", mode, "cleanup", err)
		}
	}()
	startupMark("adapter")
	diag.startup.AdapterUS = time.Since(phase).Microseconds()
	if protected {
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
	}
	startupMark("base_wfp")
	stage = "adapter"
	phase = time.Now()
	session, err := a.StartSession(4 << 20)
	if err != nil {
		return fmt.Errorf("start Wintun session: %w", err)
	}
	defer session.End()
	if err := configure(a, id.settings, protected); err != nil {
		return fmt.Errorf("configure tunnel adapter: %w", err)
	}
	diag.startup.AdapterUS += time.Since(phase).Microseconds()
	startupMark("tunnel")
	tun := ring{session, &diag.metrics}
	if len(apps) > 0 {
		stage = "wfp"
		h, err := s.startAppPolicy(winipcfg.LUID(a.LUID()), apps)
		if err != nil {
			return fmt.Errorf("application exclusions: %w", err)
		}
		if h != 0 {
			defer func() { closeErr = errors.Join(closeErr, s.guardCall("GuardClose", uintptr(h))) }()
			if err := s.enableRoutePolicies(); err != nil {
				return err
			}
			defer func() { closeErr = errors.Join(closeErr, s.restoreRoutePolicies()) }()
			if plan == nil {
				plan = new(directPlan)
			}
			plan.apps = true
		}
	}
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
		var dev packetDevice = tun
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
			startupMark("dial")
			started := time.Now()
			err = s.attempt(pathCtx, dev, address, tlsConfig, mode, diag, func() {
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
		if errors.As(err, &certErr) || errors.Is(err, errIncompatibleGateway) || errors.Is(err, errLocalSetup) {
			diag.failed(err, false)
			fatal = err
			if certErr != nil {
				return errors.New("gateway certificate verification failed (CA, validity or SAN)")
			}
			if errors.Is(err, errIncompatibleGateway) {
				return errIncompatibleGateway
			}
			return err
		}
		if change, ok := context.Cause(pathCtx).(*pathChange); ok {
			err = change
		}
		diag.failed(err, true)
		if !retrying {
			if err != nil {
				fmt.Fprintln(os.Stderr, "retrying:", journal.Code(err))
			}
			if err := s.stage(mode, "retrying"); err != nil {
				stage = "status"
				return err
			}
			retrying = true
		}
		startupMark("retry")
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

var errLocalSetup = errors.New("cannot activate tunnel")

func expectedBlocks(mode string) uint32 {
	if mode == "split" {
		return 0
	}
	return allBlocks
}

func (s *installation) attempt(ctx context.Context, dev packetDevice, address string, config *tls.Config, mode string, diag *clientLog, connected func()) error {
	// Direct traffic keeps its reader during authentication, including
	// retries. Hand off the ring only once the flows stack can take over.
	var resumeDirect func()
	defer func() {
		if resumeDirect != nil {
			resumeDirect()
		}
	}()
	return observedRelay(ctx, dev, address, config, func() error {
		startupMark("admitted")
		if bridge, ok := dev.(*directBridge); ok {
			bridge.stopIdle()
			resumeDirect = bridge.idle
		}
		// Drop packets left from the previous session, bounded by the ring.
		var discard [mtu]byte
		for read := 0; read < 4<<20; {
			n, err := dev.ReadPacket(ctx, discard[:], false)
			if err != nil {
				return relayFailure("tun", "read", err)
			}
			if n == 0 {
				break
			}
			read += n + 4
		}
		count, err := s.policy(0)
		logPolicy(diag, mode, "verify", expectedBlocks(mode), count, err)
		if err != nil {
			return relayFailure("", "verify", fmt.Errorf("%w: %w", errLocalSetup, err))
		}
		if count != expectedBlocks(mode) {
			return relayFailure("", "verify", fmt.Errorf("%w: unexpected WFP block count %d/%d", errLocalSetup, count, expectedBlocks(mode)))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.stage(mode, "connected"); err != nil {
			return relayFailure("", "status", fmt.Errorf("%w: %w", errLocalSetup, err))
		}
		connected()
		startupMark("connected")
		return nil
	}, diag.observer())
}

func (s *installation) disconnect() error {
	// Caller holds control.lock. No new connect can start between this stop
	// request, the old worker releasing run.lock and the removal of the blocks.
	if err := atomicWrite(s.path("stop"), []byte{1}); err != nil {
		return err
	}
	deadline := time.Now().Add(25 * time.Second)
	for {
		run, err := s.lock("run")
		if err == nil {
			defer run.Close()
			// The worker has flushed its final row and released run.lock.
			log := journal.NewClient(s.path("logs"))
			defer log.Close()
			if err := s.cleanupDirect(); err != nil {
				logWindowsError(log, "adapter_error", "", "cleanup", err)
				return err
			}
			if err := s.restoreRoutePolicies(); err != nil {
				return err
			}
			count, err := s.policy(2)
			logPolicy(log, "", "cleanup", 0, count, err)
			if err != nil {
				return err
			}
			if count != 0 {
				return errors.New("WFP block policy still installed")
			}
			log.Log(journal.Event{Name: "cleanup_completed"})
			fmt.Println("disconnected")
			return nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("worker still stopping; retry disconnect")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func checkedStatus(state string, blocks uint32) string {
	mode, rest, ok := strings.Cut(state, " ")
	if ok && strings.HasPrefix(rest, "connected ") && blocks != expectedBlocks(mode) {
		return mode + " incomplete " + strings.TrimPrefix(rest, "connected ")
	}
	return state
}

func (s *installation) status() error {
	run, err := s.lock("run")
	state := "stopped"
	if err == nil {
		run.Close()
	} else if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		current, err := s.readStatus()
		if os.IsNotExist(err) {
			state = "starting"
		} else if err != nil {
			return err
		} else {
			state = current
		}
	} else {
		return err
	}
	n, err := s.policy(0)
	if err != nil {
		return err
	}
	fmt.Printf("%s; persistent WFP block filters installed=%d/%d\n", checkedStatus(state, n), n, allBlocks)
	return nil
}

func command(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	s, err := installed()
	if err != nil {
		return err
	}
	defer s.guard.Release()
	ctrl, err := s.lock("control")
	if err != nil {
		return fmt.Errorf("another control command or inaccessible state: %w", err)
	}
	defer func() {
		if ctrl != nil {
			ctrl.Close()
		}
	}()
	if len(args) == 1 {
		switch args[0] {
		case "disconnect":
			return s.disconnect()
		case "status":
			return s.status()
		case "profiles":
			return s.listProfiles(os.Stdout)
		case "direct-apps":
			paths, err := s.directApps()
			for _, path := range paths {
				fmt.Println(path)
			}
			return err
		}
	}
	if len(args) != 2 {
		return errors.New(usage)
	}
	run, err := s.lock("run")
	if err != nil {
		return fmt.Errorf("client already running or state inaccessible: %w", err)
	}
	defer run.Close()
	switch args[0] {
	case "import":
		return s.importFile(args[1])
	case "select-profile":
		return s.selectProfile(args[1])
	case "add-direct-app", "remove-direct-app":
		return s.changeApp(args[1], args[0] == "add-direct-app")
	case "connect":
		if args[1] != "split" && args[1] != "full" && args[1] != "ru-direct" {
			return errors.New(usage)
		}
	default:
		return errors.New(usage)
	}
	if err := os.Remove(s.path("stop")); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := s.stage(args[1], "initializing"); err != nil {
		return err
	}
	ctrl.Close()
	ctrl = nil
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	go func() {
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := os.Stat(s.path("stop")); !os.IsNotExist(err) {
					cancel(errStopRequested)
					return
				}
			}
		}
	}()
	return s.connect(ctx, args[1])
}

func main() {
	log.SetOutput(io.Discard) // Wintun's optional driver log is not part of CLI output.
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
