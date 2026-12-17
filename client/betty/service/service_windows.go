package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"rogue.local/journal"

	"rogue.local/core"
)

const pipeName = `\\.\pipe\BettyVPN.v1`
const serviceName = "BettyVPN"

type request struct {
	Action string
	Value  string
}

type response struct {
	State        string        `json:"state"`
	Running      bool          `json:"running"`
	Direct       bool          `json:"direct"`
	Warning      string        `json:"warning,omitempty"`
	Error        string        `json:"error,omitempty"`
	CommandError string        `json:"commandError,omitempty"`
	Profiles     []profileCard `json:"profiles,omitempty"`
	WiFi         wifiStatus    `json:"wifi"`
	Dials        *dialSnapshot `json:"observerV1,omitempty"`
}

type controller struct {
	*installation
	mu         sync.Mutex
	preference routePreference
	cancel     context.CancelCauseFunc
	done       chan error
	lastError  string
}

func (c *controller) collect() {
	if c.done == nil {
		return
	}
	select {
	case err := <-c.done:
		c.done, c.cancel = nil, nil
		if c.installation != nil {
			c.dials = nil
		}
		if err == context.DeadlineExceeded {
			c.lastError = "Нет связи со шлюзом. VPN отключён, трафик идёт напрямую."
		} else if err != nil {
			c.lastError = err.Error()
		}
	default:
	}
}

func (c *controller) stop(disconnect func() error) error {
	var err error
	if c.cancel != nil {
		c.cancel(errStopRequested)
		select {
		case err = <-c.done:
			c.done, c.cancel = nil, nil
			c.dials = nil
		case <-time.After(25 * time.Second):
			return errors.New("Туннель ещё завершается")
		}
	}
	// Always verify filter cleanup, preserving any earlier shutdown failure.
	if err = errors.Join(err, disconnect()); err != nil {
		c.lastError = err.Error()
		return err
	}
	c.lastError = ""
	return nil
}

func (c *controller) act(req request) error {
	if req.Action == "disconnect" {
		return c.stop(c.disconnect)
	}
	c.collect()
	switch req.Action {
	case "status", "profiles":
		return nil
	case "wifi-stop":
		return c.wifi.change(req.Action, "")
	case "wifi-start", "wifi-password":
		if c.done == nil || !c.readStatus().connected {
			return errors.New("Сначала подключите Betty")
		}
		if blocks, err := c.policy(0); err != nil || blocks != allBlocks {
			return errors.New("Не удалось проверить защиту Betty")
		}
		return c.wifi.change(req.Action, req.Value)
	}
	if c.done != nil {
		return errors.New("Сначала отключите VPN")
	}
	switch req.Action {
	case "connect":
		preference := c.preference
		c.setStatus(tunnelStatus{})
		c.dials = &dialHistory{}
		ctx, cancel := context.WithCancelCause(context.Background())
		c.cancel = cancel
		c.done = make(chan error, 1)
		c.lastError = ""
		go func(done chan<- error) {
			defer cancel(nil)
			done <- c.connect(ctx, preference)
		}(c.done)
	case "direct":
		preference := routePreference(req.Value)
		if !preference.valid() {
			return errors.New("Неизвестный режим")
		}
		if err := atomicWrite(c.path("mode"), []byte(req.Value)); err != nil {
			return err
		}
		c.preference = preference
	case "refresh":
		return c.refreshRoutes(req.Value)
	case "add":
		if strings.HasPrefix(strings.TrimSpace(req.Value), core.InvitePrefix) {
			return c.enroll(req.Value)
		}
		id, err := core.ParseProfile(req.Value)
		if err != nil {
			return errors.New("Проверьте строку профиля Betty")
		}
		return c.storeIdentity(id)
	case "select":
		return c.selectProfile(req.Value)
	case "delete":
		return c.removeProfile(req.Value)
	default:
		return errors.New("Неизвестная команда")
	}
	return nil
}

func (out *response) setTunnelStatus(status tunnelStatus, blocks uint32) {
	if status.geoFallback {
		out.Direct, out.Warning = false, geoWarning
	}
	out.State = "loading"
	switch {
	case status.connected:
		if blocks == allBlocks {
			out.State = "on"
		} else {
			out.Error = "Неполная защита Windows"
		}
	case status.retrying:
		out.Error = "Повторяем подключение. Если связи не будет, VPN отключится автоматически."
		if status.reason != "" {
			out.Error += " (" + status.reason + ")"
		}
	}
}

func (c *controller) handle(req request) response {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.act(req)
	c.collect()
	out := response{WiFi: c.wifi.snapshot(), Direct: c.preference == ruDirectMode, State: "off", Running: c.done != nil, Error: c.lastError}
	if !c.preference.valid() {
		out.Warning = modeWarning
	}
	if req.Action == "status" && req.Value == "observer-v1" && out.Running && c.dials != nil {
		out.Dials = c.dials.snapshot()
	}
	blocks, checkErr := c.policy(0)
	if out.Running {
		out.setTunnelStatus(c.readStatus(), blocks)
	}
	switch {
	case checkErr != nil:
		out.Error = checkErr.Error()
	case !out.Running && blocks != 0:
		out.Error = "Windows ещё не сняла сетевые фильтры Betty."
	}
	if req.Action != "status" {
		var listErr error
		out.Profiles, listErr = c.cards()
		if err == nil {
			err = listErr
		}
	}
	if err != nil {
		if req.Action == "connect" || req.Action == "disconnect" || req.Action == "profiles" {
			out.Error = err.Error()
			c.lastError = out.Error
		} else {
			out.CommandError = err.Error()
		}
	}
	if out.Error != "" {
		out.State = "error"
	}
	return out
}

func (c *controller) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(45 * time.Second))
	var req request
	decoder := json.NewDecoder(io.LimitReader(conn, core.MaxProfileText+1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil {
		return
	}
	// The service never receives an output path. The unelevated GUI saves the ZIP.
	if req.Action == "export" {
		var buf bytes.Buffer
		if journal.ExportClient(c.path("logs"), &buf) == nil {
			io.Copy(conn, &buf)
		}
		return
	}
	json.NewEncoder(conn).Encode(c.handle(req))
}

type vpnService struct{ owner string }

func (v vpnService) Execute(_ []string, changes <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	s, err := installed()
	if err != nil {
		return true, 1
	}
	defer s.guard.Release()
	s.ownerSID = v.owner
	// Older Betty releases left persistent filters behind after a crash.
	// Migrate before reading preferences or starting any network activity.
	// BFE may be temporarily unavailable during boot.
	cleanupLegacy := func() <-chan time.Time {
		if _, err := s.policy(2); err != nil {
			return time.After(5 * time.Second)
		}
		return nil
	}
	retryCleanup := cleanupLegacy()
	c := &controller{installation: s, preference: loadMode(s.path("mode"))}
	acl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GRGW;;;%s)", v.owner)
	listener, err := winio.ListenPipe(pipeName, &winio.PipeConfig{SecurityDescriptor: acl})
	if err != nil {
		return true, 3
	}
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	workers.Go(func() { s.maintenance(ctx) })
	// Keep tracking an owned hotspot even when the Flutter window is closed.
	workers.Go(func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.wifi.poll()
			}
		}
	})
	failed := make(chan struct{})
	workers.Go(func() {
		slots := make(chan struct{}, 8)
		for {
			conn, err := listener.Accept()
			if err != nil {
				close(failed)
				return
			}
			select {
			case slots <- struct{}{}:
				workers.Go(func() { defer func() { <-slots }(); c.serve(conn) })
			default:
				conn.Close()
			}
		}
	})
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
loop:
	for {
		select {
		case <-failed:
			break loop
		case <-retryCleanup:
			c.mu.Lock()
			c.collect()
			if c.done == nil {
				retryCleanup = cleanupLegacy()
			} else {
				retryCleanup = time.After(5 * time.Second)
			}
			c.mu.Unlock()
		case change := <-changes:
			switch change.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.Stop, svc.Shutdown:
				break loop
			}
		}
	}
	status <- svc.Status{State: svc.StopPending, WaitHint: 60000}
	cancel()
	listener.Close()
	workers.Wait()
	if err := c.stop(c.disconnect); err != nil {
		return true, 4
	}
	return false, 0
}

func runService(owner string) error {
	sid, err := windows.StringToSid(owner)
	if err != nil {
		return err
	}
	return svc.Run(serviceName, vpnService{sid.String()})
}
