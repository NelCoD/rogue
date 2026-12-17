package main

// Windows 11 WinRT ABI, used in-process so the hotspot key never appears
// in a command line, script, environment variable or child process.
import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var (
	combase        = windows.NewLazySystemDLL("combase.dll")
	roInitialize   = combase.NewProc("RoInitialize")
	roUninitialize = combase.NewProc("RoUninitialize")
	roGetFactory   = combase.NewProc("RoGetActivationFactory")
	createString   = combase.NewProc("WindowsCreateString")
	deleteString   = combase.NewProc("WindowsDeleteString")
	compareString  = combase.NewProc("WindowsCompareStringOrdinal")
)

type inspectable struct{ vtbl *[16]uintptr }

func checkHR(r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("WinRT 0x%08x", uint32(r))
	}
	return nil
}

// IUnknown and IInspectable occupy slots 0..5. Member indices below
// follow the default interfaces in Windows.Networking.winmd.
//
//go:uintptrescapes
func (o *inspectable) call(slot int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.vtbl[slot], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return checkHR(r)
}

func (o *inspectable) release() {
	if o != nil {
		o.call(2)
	}
}

//go:uintptrescapes
func (o *inspectable) child(slot int, args ...uintptr) (*inspectable, error) {
	var out *inspectable
	var err error
	if len(args) == 0 {
		err = o.call(slot, uintptr(unsafe.Pointer(&out)))
	} else {
		err = o.call(slot, args[0], uintptr(unsafe.Pointer(&out)))
	}
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("WinRT: no object")
	}
	return out, nil
}

func (o *inspectable) number(slot int) (uint32, error) {
	var n uint32
	err := o.call(slot, uintptr(unsafe.Pointer(&n)))
	return n, err
}

func hstring(value string) (uintptr, error) {
	buf, err := windows.UTF16FromString(value)
	if err != nil {
		return 0, err
	}
	defer clear(buf)
	var h uintptr
	r, _, _ := createString.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)-1), uintptr(unsafe.Pointer(&h)))
	return h, checkHR(r)
}

func rtFactory(name, iid string) (*inspectable, error) {
	class, err := hstring(name)
	if err != nil {
		return nil, err
	}
	defer deleteString.Call(class)
	id, err := windows.GUIDFromString(iid)
	if err != nil {
		return nil, err
	}
	var obj *inspectable
	r, _, _ := roGetFactory.Call(class, uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&obj)))
	if err = checkHR(r); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("WinRT: no factory")
	}
	return obj, nil
}

// Match NetworkAdapterId to the exact Wintun created for this tunnel.
// GetInternetConnectionProfile may return Ethernet instead.
func managerFor(tun winipcfg.LUID) (*inspectable, error) {
	id, err := tun.GUID()
	if err != nil {
		return nil, err
	}
	info, err := rtFactory("Windows.Networking.Connectivity.NetworkInformation", "{5074F851-950D-4165-9C15-365619481EEA}")
	if err != nil {
		return nil, err
	}
	defer info.release()
	profiles, err := info.child(6) // GetConnectionProfiles
	if err != nil {
		return nil, err
	}
	defer profiles.release()
	count, err := profiles.number(7)
	if err != nil {
		return nil, err
	}
	for i := uint32(0); i < count; i++ {
		profile, err := profiles.child(6, uintptr(i))
		if err != nil {
			continue
		}
		nic, err := profile.child(11) // IConnectionProfile.NetworkAdapter
		if err != nil {
			profile.release()
			continue
		}
		var guid windows.GUID
		err = nic.call(10, uintptr(unsafe.Pointer(&guid)))
		nic.release()
		if err != nil || guid != *id {
			profile.release()
			continue
		}
		defer profile.release()
		factory, err := rtFactory("Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager", "{5B235412-35F0-49E7-9B08-16D278FBAA42}")
		if err != nil {
			return nil, err
		}
		defer factory.release()
		return factory.child(7, uintptr(unsafe.Pointer(profile))) // INetworkOperatorTetheringManagerStatics2
	}
	return nil, errors.New("Windows ещё не видит сетевой профиль Betty")
}

type tetherManager struct{ *inspectable }

func withTetherManager(tun winipcfg.LUID, fn func(tethering) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := roInitialize.Call(1) // RO_INIT_MULTITHREADED
	if err := checkHR(hr); err != nil {
		return err
	}
	defer roUninitialize.Call()
	m, err := managerFor(tun)
	if err != nil {
		return err
	}
	defer m.release()
	return fn(tetherManager{m})
}

func (m tetherManager) inspect() (apInfo, error) {
	var info apInfo
	state, err := m.number(8) // TetheringOperationalState
	if err != nil {
		return info, err
	}
	info.state = state
	ap, err := m.child(9) // GetCurrentAccessPointConfiguration
	if err != nil {
		return info, err
	}
	defer ap.release()
	var name uintptr
	if err = ap.call(6, uintptr(unsafe.Pointer(&name))); err != nil {
		return info, err
	}
	defer deleteString.Call(name)
	expected, err := hstring(hotspotSSID)
	if err != nil {
		return info, err
	}
	defer deleteString.Call(expected)
	var cmp int32
	hr, _, _ := compareString.Call(name, expected, uintptr(unsafe.Pointer(&cmp)))
	if err = checkHR(hr); err != nil {
		return info, err
	}
	info.ours = cmp == 0
	if state == apOn {
		info.clients, _ = m.number(7)
	}
	return info, nil
}

// Wait on IAsyncInfo on the locked MTA thread. Configure returns IAsyncAction,
// Start and Stop return IAsyncOperation<NetworkOperatorTetheringOperationResult>.
func awaitTether(op *inspectable, action bool) error {
	defer op.release()
	iid, err := windows.GUIDFromString("{00000036-0000-0000-C000-000000000046}")
	if err != nil {
		return err
	}
	info, err := op.child(0, uintptr(unsafe.Pointer(&iid)))
	if err != nil {
		return err
	}
	defer info.release()
	deadline := time.Now().Add(9 * time.Second)
	for {
		status, err := info.number(7) // IAsyncInfo.Status
		if err != nil {
			return err
		}
		if status != 0 {
			break
		}
		if time.Now().After(deadline) {
			info.call(9) // Cancel
			return errors.New("Windows не ответила вовремя")
		}
		time.Sleep(75 * time.Millisecond)
	}
	if action {
		return op.call(8)
	}
	result, err := op.child(8) // GetResults
	if err != nil {
		return err
	}
	defer result.release()
	code, err := result.number(6)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("код хот-спота Windows %d", code)
	}
	return nil
}

func (m tetherManager) configure(password string) error {
	ap, err := m.child(9)
	if err != nil {
		return err
	}
	defer ap.release()
	for i, value := range []string{hotspotSSID, password} {
		h, err := hstring(value)
		if err != nil {
			return err
		}
		err = ap.call(7+2*i, h) // put_Ssid / put_Passphrase
		deleteString.Call(h)
		if err != nil {
			return err
		}
	}
	op, err := m.child(10, uintptr(unsafe.Pointer(ap)))
	if err != nil {
		return err
	}
	return awaitTether(op, true)
}

func (m tetherManager) toggle(on bool) error {
	slot := 12 // StopTetheringAsync
	if on {
		slot = 11
	} // StartTetheringAsync
	op, err := m.child(slot)
	if err != nil {
		return err
	}
	return awaitTether(op, false)
}
