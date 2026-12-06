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
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const usage = "rogue import PROFILE.json | connect split | connect full | status | disconnect"
const allBlocks = 4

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

func (s *installation) connect(ctx context.Context, full bool) error {
	id, err := s.load()
	if err != nil {
		return err
	}
	tlsConfig, err := clientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	clear(id.PrivateKey)
	if err != nil {
		return err
	}
	mode := "split"
	if full {
		mode = "full"
		count, err := s.policy(1)
		if err != nil {
			return err
		}
		if count != allBlocks {
			return errors.New("incomplete WFP block policy")
		}
	} else {
		n, err := s.policy(0)
		if err != nil {
			return err
		}
		if n != 0 {
			return errors.New("retained full-tunnel policy; disconnect explicitly before split mode")
		}
	}
	if err := s.stage(mode, "starting"); err != nil {
		return err
	}
	a, err := wintun.CreateAdapter("Rogue VPN", "Rogue", nil)
	if err != nil {
		return fmt.Errorf("create Wintun: %w", err)
	}
	defer a.Close()
	if full {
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
		err = s.guardCall("GuardSession", uintptr(a.LUID()), uintptr(iface.InterfaceIndex), uintptr(binary.BigEndian.Uint32(ip[:])), uintptr(id.Port),
			uintptr(unsafe.Pointer(exe)), uintptr(unsafe.Pointer(&handle)))
		if err != nil {
			return err
		}
		defer s.guardCall("GuardClose", uintptr(handle))
	}
	session, err := a.StartSession(4 << 20)
	if err != nil {
		return fmt.Errorf("start Wintun session: %w", err)
	}
	defer session.End()
	if err := configure(a, id.settings, full); err != nil {
		return fmt.Errorf("configure tunnel adapter: %w", err)
	}
	address := net.JoinHostPort(id.Endpoint.String(), strconv.Itoa(int(id.Port)))
	for ctx.Err() == nil {
		pathCtx, cancel := context.WithCancel(ctx)
		unwatch := watchPath(pathCtx, cancel)
		err := s.attempt(pathCtx, ring{session}, address, tlsConfig, mode, id.SeparateUDP)
		cancel()
		unwatch()
		if ctx.Err() != nil {
			break
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return errors.New("gateway certificate verification failed (CA, validity or SAN)")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		if err := s.stage(mode, "retrying"); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

func (s *installation) attempt(ctx context.Context, dev ring, address string, config *tls.Config, mode string, separateUDP bool) error {
	c, err := dialGateway(ctx, address, config)
	if err != nil {
		return err
	}
	defer c.NetConn().Close()
	// Discard queued packets from the previous connection. Bound the work
	// under a continuous flood; Wintun cannot queue more than one ring.
	var discard [mtu]byte
	for read := 0; read < 4<<20; {
		n, err := dev.ReadPacket(ctx, discard[:], false)
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
		read += n + 4
	}
	if err := s.stage(mode, "connected"); err != nil {
		return err
	}
	if separateUDP {
		return relaySeparate(ctx, dev, c, address, config, nil)
	}
	return relay(ctx, dev, c)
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
			if _, err := s.policy(2); err != nil {
				return err
			}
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

func (s *installation) status() error {
	n, err := s.policy(0)
	if err != nil {
		return err
	}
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
	fmt.Printf("%s; persistent WFP block filters installed=%d/%d\n", state, n, allBlocks)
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
	case "connect":
		if args[1] != "split" && args[1] != "full" {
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
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	go func() {
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := os.Stat(s.path("stop")); !os.IsNotExist(err) {
					cancel()
					return
				}
			}
		}
	}()
	return s.connect(ctx, args[1] == "full")
}

func main() {
	log.SetOutput(io.Discard) // Wintun's optional driver log is not part of CLI output.
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
