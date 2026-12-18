package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/core"
	"rogue.local/journal"
	"rogue.local/sshtransport"
)

type macHost struct {
	installation
	logs      string
	cancel    context.CancelCauseFunc
	done      chan error
	online    atomic.Bool
	retrying  atomic.Bool
	repairing atomic.Bool
	dials     *dialHistory
	problem   string
}

type macReply struct {
	State               string        `json:"state"`
	Running             bool          `json:"running"`
	Error               string        `json:"error,omitempty"`
	CommandError        string        `json:"commandError,omitempty"`
	Profiles            []profileCard `json:"profiles,omitempty"`
	ProfilesUnavailable bool          `json:"profilesUnavailable,omitempty"`
	Dials               *dialSnapshot `json:"observerV1,omitempty"`
}

func main() {
	// All inherited stdin/stdout traffic is private to the Flutter process.
	// The core's human-readable progress messages must not enter the JSON stream.
	replies := json.NewEncoder(os.Stdout)
	os.Stdout = os.Stderr
	home, err := os.UserHomeDir()
	if err != nil || os.Geteuid() == 0 {
		os.Exit(1)
	}
	dir := filepath.Join(home, "Library", "Application Support", "Betty")
	if os.MkdirAll(dir, 0700) != nil {
		os.Exit(1)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "host.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		os.Exit(1)
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		os.Exit(1)
	}
	host := macHost{installation: installation{keychain{}}, logs: filepath.Join(dir, "logs")}
	journal.PruneClient(host.logs)
	defer host.stop()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), core.MaxProfileText+4096)
	for scanner.Scan() {
		var req struct{ Action, Value string }
		if json.Unmarshal(scanner.Bytes(), &req) != nil {
			return
		}
		if replies.Encode(host.handle(req.Action, req.Value)) != nil {
			return
		}
	}
}

func (h *macHost) collect() {
	if h.done == nil {
		return
	}
	select {
	case err := <-h.done:
		h.cancel(nil)
		h.done, h.cancel, h.dials = nil, nil, nil
		h.problem = ""
		if err != nil && !errors.Is(err, context.Canceled) {
			h.problem = err.Error()
		}
	default:
	}
}

func (h *macHost) stop() {
	if h.cancel != nil {
		h.cancel(errStopRequested)
		<-h.done
		h.done, h.cancel, h.dials = nil, nil, nil
	}
	h.problem = ""
}

func (h *macHost) act(action, value string) error {
	switch action {
	case "status", "profiles":
		return nil
	case "export":
		return h.export(value)
	case "disconnect":
		h.stop()
		return nil
	}
	if h.done != nil {
		return errors.New("Сначала отключите VPN")
	}
	switch action {
	case "connect":
		id, err := h.load()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		h.cancel = cancel
		done := make(chan error, 1)
		h.done = done
		h.dials = new(dialHistory)
		h.problem = ""
		go func() { done <- h.tunnel(ctx, id) }()
		return nil
	case "add":
		if strings.HasPrefix(strings.TrimSpace(value), core.InvitePrefix) {
			return h.enroll(value)
		}
		id, err := core.ParseProfile(value)
		if err != nil {
			return errors.New("Проверьте строку профиля Betty")
		}
		return h.storeIdentity(id)
	case "refresh":
		return h.refreshRoutes(value)
	case "select":
		return h.selectProfile(value)
	case "delete":
		return h.removeProfile(value)
	default:
		return errors.New("Неизвестная команда")
	}
}

func (h *macHost) handle(action, value string) macReply {
	h.collect()
	err := h.act(action, value)
	h.collect()
	reply := macReply{State: "off", Running: h.done != nil, Error: h.problem}
	if reply.Running {
		reply.State = "loading"
		if h.repairing.Load() {
			reply.Error = "Восстанавливаем сетевую службу Betty…"
		} else if h.online.Load() {
			reply.State = "on"
		} else if h.retrying.Load() {
			reply.Error = "Повторяем подключение. Если связи не будет, VPN отключится автоматически."
		}
		if action == "status" && value == "observer-v1" && h.dials != nil {
			reply.Dials = h.dials.snapshot()
		}
	}
	if action != "status" && action != "export" {
		var listErr error
		reply.Profiles, listErr = h.cards()
		reply.ProfilesUnavailable = listErr != nil
		if err == nil {
			err = listErr
		}
	}
	if err != nil {
		if action == "connect" || action == "profiles" {
			reply.Error = err.Error()
		} else {
			reply.CommandError = err.Error()
		}
	}
	if reply.Error != "" {
		reply.State = "error"
	}
	return reply
}

func (h *macHost) export(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("Не выбран файл для сохранения")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".betty-log-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	exportErr := journal.ExportClient(h.logs, f)
	if err = errors.Join(exportErr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (h *macHost) tunnel(parent context.Context, id *core.Identity) error {
	diag := startClientLog(h.logs, "full")
	stage := "profile"
	var failure error
	defer func() { diag.finish(parent, stage, failure) }()
	phase := time.Now()
	relay, release, err := profileRelay(id)
	id.ClearKeys()
	if err != nil {
		failure = err
		return errors.New("Проверьте профиль и сертификаты Betty")
	}
	defer release()
	diag.startup.ProfileUS = time.Since(phase).Microseconds()
	stage = "connect"
	failure = h.runSession(parent, func(ctx context.Context) (*macDevice, error) {
		return openDevice(ctx, id)
	}, id.Endpoint, relay, diag)
	switch {
	case failure == nil:
		return nil
	case errors.Is(failure, errLocalSetup), errors.Is(failure, errHelperDenied), errors.Is(failure, errHelperBusy),
		errors.Is(failure, errHelperMissing), errors.Is(failure, errHelperConfig):
		stage = "adapter"
		diag.Log(journal.Event{Name: "adapter_error", Mode: "full", Stage: stage, Reason: "setup_failed"})
		if errors.Is(failure, errLocalSetup) {
			return errors.New("Не удалось восстановить сетевую службу Betty. VPN отключён")
		}
		return failure
	case errors.Is(failure, context.DeadlineExceeded):
		return errors.New("Нет связи со шлюзом. VPN отключён, трафик идёт напрямую")
	case errors.Is(failure, sshtransport.ErrHostKey):
		return errors.New("Ключ SSH-сервера не совпадает с профилем. Подключение отклонено")
	case errors.Is(failure, sshtransport.ErrConfig):
		return errors.New("Проверьте параметры SSH-профиля")
	default:
		return errors.New("Шлюз отклонил подключение. Проверьте профиль и версию шлюза")
	}
}

// A fresh adapter and the replacement gateway handshake share the same
// recovery deadline. Reopening the daemon cannot reset an ongoing outage.
func (h *macHost) runSession(parent context.Context, open func(context.Context) (*macDevice, error), endpoint netip.Addr, relay relayAttempt, diag *clientLog) error {
	ctx, recovery := startBettyRecovery(parent)
	defer recovery.stop()
	defer h.retrying.Store(false)
	started := time.Now()
	var adapterErr error
	for ctx.Err() == nil {
		dev, err := open(ctx)
		if err == nil {
			if diag.startup.AdapterUS == 0 {
				diag.startup.AdapterUS = time.Since(started).Microseconds()
			}
			adapterErr = nil
			err = h.useDevice(ctx, dev, endpoint, relay, diag, recovery)
			if !errors.Is(err, errLocalSetup) {
				if parent.Err() != nil {
					return nil
				}
				return err
			}
		} else if errors.Is(err, errHelperDenied) || errors.Is(err, errHelperBusy) && adapterErr == nil {
			if parent.Err() != nil {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			break
		}
		h.retrying.Store(true)
		recovery.retry()
		if adapterErr == nil {
			diag.failed(core.RelayFailure("tun", "adapter", errLocalSetup), true)
		}
		adapterErr = err
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	if parent.Err() != nil {
		return nil
	}
	if adapterErr != nil {
		return adapterErr
	}
	return context.Cause(ctx)
}

func (h *macHost) useDevice(parent context.Context, dev *macDevice, endpoint netip.Addr, relay relayAttempt, diag *clientLog, recovery *bettyRecovery) error {
	ctx, cancel := context.WithCancelCause(parent)
	var watchers sync.WaitGroup
	// A handshake or a blocked write may not consume the closed packet queue.
	// Interrupt the entire attempt as soon as the utun reader exits.
	watchers.Go(func() {
		select {
		case <-dev.stopped:
			cancel(errLocalSetup)
		case <-ctx.Done():
		}
	})
	watchers.Go(func() {
		h.watchHelper(ctx, dev, diag)
		cancel(errLocalSetup)
	})
	defer func() {
		h.online.Store(false)
		cancel(nil)
		watchers.Wait()
		dev.close()
	}()
	for ctx.Err() == nil {
		diag.attempt()
		err := h.attempt(ctx, dev, endpoint, relay, diag, recovery)
		h.online.Store(false)
		if ctx.Err() != nil {
			break
		}
		// The write side can fail independently of the reader.
		var failure *core.RelayError
		if errors.As(err, &failure) && failure.Channel == "tun" {
			return errLocalSetup
		}
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) || errors.Is(err, core.ErrNotAdmitted) || errors.Is(err, core.ErrIncompatibleGateway) ||
			errors.Is(err, sshtransport.ErrHostKey) || errors.Is(err, sshtransport.ErrConfig) {
			diag.Log(journal.Event{Name: "auth_rejected", Mode: "full", Err: err})
			diag.failed(err, false)
			return err
		}
		h.retrying.Store(true)
		recovery.retry()
		diag.failed(err, true)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return context.Cause(ctx)
}

// Each replacement transport gets its own watcher. Closing the old path
// interrupts blocked writes without closing utun or its temporary resolver.
func (h *macHost) attempt(ctx context.Context, dev *macDevice, endpoint netip.Addr, relay relayAttempt, diag *clientLog, recovery *bettyRecovery) error {
	path, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := watchMacPath(path, cancel, endpoint)
	defer stop()
	interrupted := make(chan struct{})
	interruptWrite := context.AfterFunc(path, func() {
		dev.file.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	observer := diag.observer()
	observer.TCPConnected = h.dials.attempt()
	started := time.Now()
	err := relay(path, dev, func() error {
		if err := path.Err(); err != nil {
			return err
		}
		recovery.connected()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		diag.ready(time.Since(started))
		h.retrying.Store(false)
		h.online.Store(true)
		return nil
	}, observer)
	if !interruptWrite() {
		<-interrupted
		dev.file.SetWriteDeadline(time.Time{})
	}
	if change, ok := context.Cause(path).(*pathChange); ok {
		return change
	}
	return err
}
