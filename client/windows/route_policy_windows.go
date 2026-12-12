package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const routePolicyJournal = "restore-routepolicies"

func ipv4Netsh(args ...string) ([]byte, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "netsh.exe"), append([]string{"interface", "ipv4"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("netsh IPv4 %s: %w", args[0], err)
	}
	return out, nil
}

func parseRoutePolicies(output, label, on, off string) (bool, bool) {
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), label) {
			continue
		}
		switch v := strings.TrimSpace(value); {
		case strings.EqualFold(v, on), strings.EqualFold(v, "enabled"):
			return true, true
		case strings.EqualFold(v, off), strings.EqualFold(v, "disabled"):
			return false, true
		}
	}
	return false, false
}

func routePoliciesEnabled() (bool, error) {
	out, err := ipv4Netsh("show", "global", "store=active")
	if err != nil {
		return false, err
	}
	if enabled, ok := parseRoutePolicies(string(out), "Route Policies", "enabled", "disabled"); ok {
		return enabled, nil
	}
	// Netsh dump describes persistent configuration. For localized active
	// output, use the same Windows 11 strings as the IPv4 netsh helper.
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return false, err
	}
	h, err := windows.LoadLibraryEx(filepath.Join(dir, "netiohlp.dll"), 0, windows.LOAD_LIBRARY_AS_DATAFILE)
	if err != nil {
		return false, err
	}
	defer windows.FreeLibrary(h)
	load := windows.NewLazySystemDLL("user32.dll").NewProc("LoadStringW")
	resource := func(id uintptr) string {
		var buf [8192]uint16
		n, _, _ := load.Call(uintptr(h), id, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		return windows.UTF16ToString(buf[:n])
	}
	for _, line := range strings.Split(resource(5101), "\n") {
		label, format, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(format) == "%26!s!" && len(out) > 0 {
			on, off := resource(9001), resource(9002)
			consoleCP, _ := windows.GetConsoleOutputCP()
			buf := make([]uint16, len(out))
			for _, cp := range []uint32{consoleCP, 1, 0, 65001} {
				n, err := windows.MultiByteToWideChar(cp, 0, &out[0], int32(len(out)), &buf[0], int32(len(buf)))
				if err == nil {
					if enabled, ok := parseRoutePolicies(windows.UTF16ToString(buf[:n]), strings.TrimSpace(label), on, off); ok {
						return enabled, nil
					}
				}
			}
		}
	}
	return false, errors.New("cannot read the active Windows IPv4 route policy setting")
}

func bootID() (windows.GUID, error) {
	var info struct {
		id       windows.GUID
		firmware uint32
		_        uint32
		flags    uint64
	}
	err := windows.NtQuerySystemInformation(windows.SystemBootEnvironmentInformation,
		unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil)
	return info.id, err
}

func (s *installation) enableRoutePolicies() error {
	enabled, err := routePoliciesEnabled()
	if err != nil || enabled {
		return err
	}
	boot, err := bootID()
	if err != nil {
		return err
	}
	if err := atomicWrite(s.path(routePolicyJournal), []byte(boot.String())); err != nil {
		return err
	}
	_, err = ipv4Netsh("set", "global", "routepolicies=enabled", "store=active")
	if err == nil {
		if enabled, err = routePoliciesEnabled(); err == nil && !enabled {
			err = errors.New("could not verify active IPv4 route policies")
		}
	}
	if err != nil {
		return errors.Join(err, s.restoreRoutePolicies())
	}
	return nil
}

func (s *installation) restoreRoutePolicies() error {
	file := s.path(routePolicyJournal)
	data, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	previous, err := windows.GUIDFromString(string(data))
	if err != nil {
		return errors.New("invalid IPv4 route policy journal")
	}
	boot, err := bootID()
	if err != nil {
		return err
	}
	if boot == previous {
		if _, err := ipv4Netsh("set", "global", "routepolicies=disabled", "store=active"); err != nil {
			return err
		}
	}
	return os.Remove(file)
}
