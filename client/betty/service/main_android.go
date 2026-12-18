package main

/*
#include "bridge_android.h"
*/
import "C"

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"rogue.local/core"
	"rogue.local/sshtransport"
)

func main() {}

type installation struct{ env *C.JNIEnv }

func (*installation) profilePath() string              { return "profiles.v1" }
func (*installation) pendingPath(digest string) string { return "pending." + digest }

var errStorage = errors.New("Не удалось открыть хранилище Betty")

func (s *installation) secret(op int, name string, data []byte) ([]byte, error) {
	key := C.CString(name)
	defer C.free(unsafe.Pointer(key))
	var size C.int
	p := C.secret(s.env, C.int(op), key, unsafe.Pointer(unsafe.SliceData(data)), C.int(len(data)), &size)
	if size < 0 {
		return nil, errStorage
	}
	if size == 0 {
		return nil, nil
	}
	defer C.free(unsafe.Pointer(p))
	defer clear(unsafe.Slice((*byte)(unsafe.Pointer(p)), int(size)))
	return C.GoBytes(unsafe.Pointer(p), size), nil
}

func (s *installation) readSecret(name string) ([]byte, error) {
	data, err := s.secret(0, name, nil)
	if err == nil && len(data) == 0 {
		err = os.ErrNotExist
	}
	return data, err
}
func (s *installation) writeSecret(name string, data []byte) error {
	_, err := s.secret(1, name, data)
	return err
}
func (s *installation) deleteSecret(name string) error {
	_, err := s.secret(2, name, nil)
	return err
}

type androidSetup struct {
	Token   int64  `json:"token"`
	Address string `json:"address"`
	Prefix  int    `json:"prefix"`
	DNS     string `json:"dns"`
	MTU     int    `json:"mtu"`
}

type androidReply struct {
	State               string        `json:"state"`
	Running             bool          `json:"running"`
	Profiles            []profileCard `json:"profiles,omitempty"`
	ProfilesUnavailable bool          `json:"profilesUnavailable,omitempty"`
	Error               string        `json:"error,omitempty"`
	CommandError        string        `json:"commandError,omitempty"`
	Setup               *androidSetup `json:"setup,omitempty"`
}

type androidSession struct {
	token           int64
	ctx             context.Context
	cancel          context.CancelFunc
	identity        *core.Identity
	started, online bool
}

// Commands on the storage executor are serial. Service cancellation must not
// block on Keystore, enrollment or a network dial.
var mobile struct {
	sync.Mutex
	next    int64
	current *androidSession
	problem string
}

func (s *installation) prepare() (*androidSetup, error) {
	id, err := s.load()
	if err != nil {
		return nil, err
	}
	mobile.Lock()
	defer mobile.Unlock()
	if mobile.current != nil {
		id.ClearKeys()
		return nil, errors.New("already running")
	}
	mobile.next++
	ctx, cancel := context.WithCancel(context.Background())
	mobile.current = &androidSession{token: mobile.next, ctx: ctx, cancel: cancel, identity: id}
	mobile.problem = ""
	prefix := id.Tunnel()
	return &androidSetup{mobile.next, prefix.Addr().String(), prefix.Bits(), id.DNS.String(), core.MTU}, nil
}

func (s *installation) command(action, value string) androidReply {
	var out androidReply
	mobile.Lock()
	current := mobile.current
	if current == nil && action != "status" && action != "profiles" {
		mobile.problem = ""
	}
	mobile.Unlock()
	var err error
	switch {
	case action == "status" || action == "profiles":
	case action == "disconnect":
		if current != nil {
			cancelSession(current.token, false)
		}
	case current != nil:
		out.CommandError = "Сначала отключите VPN"
	case action == "connect":
		out.Setup, err = s.prepare()
		if err != nil {
			out.CommandError = "Не удалось загрузить профиль Betty"
		}
	case action == "add":
		if strings.HasPrefix(strings.TrimSpace(value), core.InvitePrefix) {
			err = s.enroll(value)
			if err != nil {
				out.CommandError = "Проверьте приглашение и доступность панели Betty"
			}
		} else {
			var id *core.Identity
			id, err = core.ParseProfile(value)
			if err == nil {
				err = s.storeIdentity(id)
			}
			if err != nil {
				out.CommandError = "Не удалось импортировать профиль Betty"
			}
		}
	case action == "select":
		err = s.selectProfile(value)
	case action == "delete":
		err = s.removeProfile(value)
	case action == "refresh":
		err = s.refreshRoutes(value)
		if err != nil {
			out.CommandError = "Не удалось обновить маршруты"
		}
	default:
		out.CommandError = "Неизвестная команда"
	}
	if err != nil && out.CommandError == "" {
		out.CommandError = "Профиль недоступен"
	}
	if errors.Is(err, errStorage) {
		out.CommandError = errStorage.Error()
	}
	if action != "status" {
		var listErr error
		out.Profiles, listErr = s.cards()
		if listErr != nil {
			out.ProfilesUnavailable = true
			out.Error = errStorage.Error()
		}
	}
	mobile.Lock()
	defer mobile.Unlock()
	out.State = "off"
	if a := mobile.current; a != nil {
		out.Running = true
		out.State = "loading"
		if a.online && a.ctx.Err() == nil {
			out.State = "on"
		}
	} else {
		if mobile.problem != "" {
			out.Error = mobile.problem
		}
		if out.Error != "" {
			out.State = "error"
		}
	}
	return out
}

//export BettyCommand
func BettyCommand(env *C.JNIEnv, data unsafe.Pointer, length C.int, size *C.int) unsafe.Pointer {
	// All Keystore calls must use the originating JVM thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	input := unsafe.Slice((*byte)(data), int(length))
	defer clear(input)
	var req struct{ Action, Value string }
	var reply androidReply
	if json.Unmarshal(input, &req) != nil || len(req.Value) > core.MaxProfileText {
		reply = androidReply{State: "off", ProfilesUnavailable: true, CommandError: "Проверьте строку профиля Betty"}
	} else {
		reply = (&installation{env}).command(req.Action, req.Value)
	}
	raw, _ := json.Marshal(reply)
	*size = C.int(len(raw))
	return C.CBytes(raw)
}

func cancelSession(token int64, failed bool) {
	mobile.Lock()
	defer mobile.Unlock()
	a := mobile.current
	if a == nil || a.token != token {
		return
	}
	a.online = false
	a.cancel()
	if failed {
		mobile.problem = "Android остановил VPN или не разрешил создать туннель"
	}
	if !a.started {
		a.identity.ClearKeys()
		mobile.current = nil
	}
}

//export BettyCancel
func BettyCancel(token C.longlong, failed C.int) {
	cancelSession(int64(token), failed != 0)
}

//export BettyRun
func BettyRun(token C.longlong, fd C.int) {
	// Kotlin transfers ownership exactly once, including a cancelled launch.
	mobile.Lock()
	a := mobile.current
	if a == nil || a.token != int64(token) || a.started {
		mobile.Unlock()
		unix.Close(int(fd))
		return
	}
	a.started = true
	mobile.Unlock()
	err := a.relay(int(fd))
	unix.Close(int(fd))
	a.identity.ClearKeys()
	mobile.Lock()
	defer mobile.Unlock()
	if a.ctx.Err() == nil && err != nil {
		mobile.problem = terminalAndroidProblem(err)
		if mobile.problem == "" {
			mobile.problem = "Связь со шлюзом потеряна. VPN отключён"
		}
	}
	a.cancel()
	mobile.current = nil
}

var errProtect = errors.New("could not protect VPN socket")

// Only transient network errors should consume the recovery budget. Do not
// repeatedly connect to an unverified peer or expose raw errors to Flutter.
func terminalAndroidProblem(err error) string {
	var verify *tls.CertificateVerificationError
	var failure *core.RelayError
	switch {
	case errors.As(err, &verify), errors.Is(err, sshtransport.ErrHostKey):
		return "Не удалось подтвердить подлинность шлюза. Проверьте профиль"
	case errors.Is(err, core.ErrNotAdmitted):
		return "Шлюз отклонил подключение. Проверьте профиль"
	case errors.Is(err, sshtransport.ErrConfig):
		return "Проверьте параметры SSH в профиле Betty"
	case errors.Is(err, core.ErrIncompatibleGateway):
		return "Версия шлюза несовместима с Betty"
	case errors.Is(err, errProtect), errors.Is(err, errTun), errors.As(err, &failure) && failure.Channel == "tun":
		return "Не удалось настроить VPN-туннель Android"
	}
	return ""
}

func (a *androidSession) protect(_, _ string, conn syscall.RawConn) error {
	ok := false
	err := conn.Control(func(fd uintptr) {
		ok = C.protectSocket(C.longlong(a.token), C.int(fd)) != 0
	})
	if err != nil {
		return err
	}
	if !ok {
		return errProtect
	}
	return nil
}

func (a *androidSession) relay(fd int) error {
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	relay, release, err := profileRelayWithDialer(a.identity, &net.Dialer{Timeout: 10 * time.Second, Control: a.protect})
	a.identity.ClearKeys()
	if err != nil {
		return err
	}
	defer release()
	ctx, recovery := startBettyRecovery(a.ctx)
	defer recovery.stop()
	for {
		dev, err := newAndroidTun(fd, a.identity.Tunnel().Addr().As4())
		if err != nil {
			return err
		}
		err = relay(ctx, dev, func() error {
			recovery.connected()
			mobile.Lock()
			defer mobile.Unlock()
			a.online = ctx.Err() == nil
			return ctx.Err()
		}, core.Observer{})
		dev.close()
		mobile.Lock()
		a.online = false
		mobile.Unlock()
		if err == nil || terminalAndroidProblem(err) != "" {
			return err
		}
		recovery.retry()
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(time.Second):
		}
	}
}
