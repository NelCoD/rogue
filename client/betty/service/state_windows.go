package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type installation struct {
	exe, data string
	guard     *windows.DLL
	wifi      wifiControl
	statusMu  sync.RWMutex
	status    tunnelStatus
	dials     *dialHistory
	ownerSID  string
}

func installed() (*installation, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("open an elevated terminal")
	}
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "Betty")
	if !strings.EqualFold(exe, filepath.Join(dir, "betty-service.exe")) {
		return nil, errors.New("install the client in Program Files first")
	}
	data := filepath.Join(dir, "state")
	name, err := windows.UTF16PtrFromString(data)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	if err = windows.CreateDirectory(name, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, err
	}
	dll, err := windows.LoadDLL(filepath.Join(dir, "betty-guard.dll"))
	if err != nil {
		return nil, err
	}
	return &installation{exe: exe, data: data, guard: dll}, nil
}

type guardError struct {
	name string
	code windows.Errno
}

func (e *guardError) Error() string {
	return fmt.Sprintf("%s: WFP error 0x%08x", e.name, uint32(e.code))
}
func (e *guardError) Unwrap() error { return e.code }

//go:uintptrescapes
func (s *installation) guardCall(name string, args ...uintptr) error {
	proc, err := s.guard.FindProc(name)
	if err != nil {
		return err
	}
	code, _, _ := proc.Call(args...)
	if code != 0 {
		return &guardError{name, windows.Errno(uint32(code))}
	}
	return nil
}

func (s *installation) policy(op int) (uint32, error) {
	var count uint32
	err := s.guardCall("GuardPolicy", uintptr(op), uintptr(unsafe.Pointer(&count)))
	return count, err
}

func (s *installation) path(name string) string { return filepath.Join(s.data, name) }

// Only the service and its tunnel goroutine share this state.
type tunnelStatus struct {
	geoFallback bool
	connected   bool
	retrying    bool
	reason      string
}

// Path retries keep the routing decision made before the adapter was armed.
func (s *installation) updateLink(connected bool, reason string) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status.connected, s.status.retrying, s.status.reason = connected, !connected, reason
}

func (s *installation) setStatus(status tunnelStatus) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status = status
}

func (s *installation) readStatus() tunnelStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

func atomicWrite(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func dpapi(data []byte, protect bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty identity")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, out.Size)
	defer clear(buf)
	return bytes.Clone(buf), nil
}
