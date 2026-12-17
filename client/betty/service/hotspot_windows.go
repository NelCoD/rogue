package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	hotspotSSID = "home-betty"
	apOn        = 1
	apOff       = 2
)

type apInfo struct {
	state   uint32
	ours    bool
	clients uint32
}

type tethering interface {
	inspect() (apInfo, error)
	configure(string) error
	toggle(bool) error
}

type wifiStatus struct {
	Enabled    bool   `json:"enabled"`
	Unknown    bool   `json:"unknown,omitempty"`
	Configured bool   `json:"configured"`
	Clients    uint32 `json:"clients"`
	Problem    string `json:"problem,omitempty"`
}

type privateAP struct {
	luid winipcfg.LUID
	addr netip.Addr
}

// A private ICS link must be a single forwarding, connected Wi-Fi interface,
// never the wired uplink. Infer the /24 from Windows, not from pipe input.
func privateLink(tun winipcfg.LUID) (privateAP, error) {
	var ap privateAP
	vpn, err := tun.IPInterface(windows.AF_INET)
	if err != nil || !vpn.Connected || !vpn.ForwardingEnabled {
		return ap, errors.New("Windows не выбрала Betty для раздачи")
	}
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return ap, err
	}
	for i := range rows {
		row := &rows[i]
		addr := row.Address.Addr()
		if row.InterfaceLUID == tun || !addr.Is4() || !addr.IsPrivate() || row.OnLinkPrefixLength != 24 || addr.As4()[3] != 1 {
			continue
		}
		nic, err := row.InterfaceLUID.Interface()
		if err != nil || nic.Type != winipcfg.IfTypeIEEE80211 || nic.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		ip, err := row.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil || !ip.Connected || !ip.ForwardingEnabled {
			continue
		}
		if ap.luid != 0 {
			return privateAP{}, errors.New("Найдено несколько точек Wi-Fi")
		}
		ap = privateAP{row.InterfaceLUID, addr}
	}
	if ap.luid == 0 {
		return ap, errors.New("Windows не назначила адрес точке Wi-Fi")
	}
	return ap, nil
}

func (s *installation) permitAP(link privateAP) (func() error, error) {
	var handle windows.Handle
	err := s.guardCall("GuardHotspot", uintptr(link.luid), uintptr(ipv4Number(link.addr)), uintptr(unsafe.Pointer(&handle)))
	if err != nil {
		return nil, err
	}
	return func() error { return s.guardCall("GuardClose", uintptr(handle)) }, nil
}

func validWifiKey(key string) bool {
	if len(key) < 8 || len(key) > 63 {
		return false
	}
	for _, r := range key {
		if r < 32 || r > 126 {
			return false
		}
	}
	return true
}

// Lock independently of the pipe controller. Teardown runs in the tunnel
// goroutine while the disconnect command is waiting for it.
type wifiControl struct {
	mu          sync.Mutex
	tun         winipcfg.LUID
	status      wifiStatus
	owned       bool
	link        privateAP
	closeRules  func() error
	withManager func(winipcfg.LUID, func(tethering) error) error
	detect      func(winipcfg.LUID) (privateAP, error)
	permit      func(privateAP) (func() error, error)
}

func (s *installation) bindWifi(tun winipcfg.LUID) {
	w := &s.wifi
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tun = tun
	w.withManager = withTetherManager
	w.detect = privateLink
	w.permit = s.permitAP
	w.status = wifiStatus{}
}

func (w *wifiControl) snapshot() wifiStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

func (w *wifiControl) release() error {
	if w.closeRules != nil {
		if err := w.closeRules(); err != nil {
			return err
		}
		w.closeRules = nil
	}
	w.link = privateAP{}
	return nil
}

const (
	wifiUnknown = "Состояние точки Wi-Fi неизвестно. Проверьте мобильный хот-спот в Windows."
	wifiStillOn = "Точка Wi-Fi осталась включена. Выключите мобильный хот-спот в Windows."
)

// Do not take over a hotspot activated by the Windows settings app.
func (w *wifiControl) stopManaged() error {
	if !w.owned {
		return w.release()
	}
	// The WinRT manager or its initial inspection may itself be unavailable.
	w.status = wifiStatus{Unknown: true, Problem: wifiUnknown}
	if err := w.withManager(w.tun, w.stop); err != nil {
		if w.status.Problem != "" {
			return fmt.Errorf("%s (%w)", w.status.Problem, err)
		}
		return err
	}
	return nil
}

func (w *wifiControl) stop(m tethering) error {
	if !w.owned {
		return w.release()
	}
	info, err := m.inspect()
	if err != nil {
		return err
	}
	var stopErr error
	if info.ours && info.state != apOff {
		stopErr = m.toggle(false)
		// Even a successful StopTetheringAsync is not proof of the final state.
		info, err = m.inspect()
		if err != nil || (info.state != apOn && info.state != apOff) {
			w.status = wifiStatus{Unknown: true, Problem: wifiUnknown}
			return errors.Join(stopErr, err, errors.New("Windows не подтвердила остановку Wi-Fi"))
		}
		if info.ours && info.state == apOn {
			w.status = wifiStatus{Enabled: true, Configured: true, Clients: info.clients, Problem: wifiStillOn}
			if stopErr == nil {
				stopErr = errors.New("Windows не остановила раздачу")
			}
			return stopErr
		}
	}
	w.owned = false
	w.status = wifiStatus{Configured: info.ours}
	return errors.Join(stopErr, w.release())
}

func (w *wifiControl) end() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := w.stopManaged()
	w.tun = 0
	if err == nil {
		w.status = wifiStatus{}
	}
	w.owned = false
	// Drop VPN permits even when Windows could not confirm the radio state.
	if err != nil && w.closeRules != nil {
		return errors.Join(err, w.release())
	}
	return err
}

func (w *wifiControl) change(action, key string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tun == 0 {
		return errors.New("Сначала подключите Betty")
	}
	if action == "wifi-stop" {
		return w.stopManaged()
	}
	if action != "wifi-start" && action != "wifi-password" {
		return errors.New("Неизвестная команда Wi-Fi")
	}
	if (key != "" || action == "wifi-password") && !validWifiKey(key) {
		return errors.New("Пароль Wi-Fi должен содержать от 8 до 63 печатных символов ASCII")
	}
	return w.withManager(w.tun, func(m tethering) error {
		info, err := m.inspect()
		if err != nil {
			return err
		}
		if w.owned && info.ours && info.state == apOn {
			if action == "wifi-start" && key == "" {
				return nil
			}
			return errors.New("Перед сменой пароля выключите точку доступа")
		}
		if info.state != apOff {
			return errors.New("Сначала выключите мобильный хот-спот в параметрах Windows")
		}
		w.owned = false
		w.status = wifiStatus{Configured: info.ours}
		if err = w.release(); err != nil {
			return err
		}
		if key != "" {
			if err = m.configure(key); err != nil {
				return fmt.Errorf("Windows не сохранила настройки Wi-Fi (%w)", err)
			}
			w.status.Configured = true
		}
		if action == "wifi-password" {
			return nil
		}
		if !w.status.Configured {
			return errors.New("Задайте пароль для сети home-betty")
		}
		if err = m.toggle(true); err != nil {
			if current, e := m.inspect(); e == nil && current.ours && current.state != apOff {
				w.owned = true
				err = errors.Join(err, w.stop(m))
			}
			return fmt.Errorf("Не удалось включить точку Wi-Fi (%w)", err)
		}
		w.owned = true
		// Windows reports On before ICS has finished assigning the address.
		var link privateAP
		for i := 0; i < 30; i++ {
			if i != 0 {
				time.Sleep(150 * time.Millisecond)
			}
			link, err = w.detect(w.tun)
			if err == nil {
				break
			}
		}
		if err == nil {
			info, err = m.inspect()
			if err == nil && (!info.ours || info.state != apOn) {
				err = errors.New("Состояние точки доступа изменилось")
			}
		}
		if err == nil {
			w.closeRules, err = w.permit(link)
		}
		if err != nil {
			return errors.Join(fmt.Errorf("Не удалось настроить раздачу через Betty (%w)", err), w.stop(m))
		}
		w.link = link
		w.status = wifiStatus{Enabled: true, Configured: true, Clients: info.clients}
		return nil
	})
}

func (w *wifiControl) poll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tun == 0 || (!w.owned && w.status.Configured && w.status.Problem == "" && w.closeRules == nil) {
		return
	}
	err := w.withManager(w.tun, func(m tethering) error {
		info, err := m.inspect()
		if err != nil {
			return err
		}
		if !w.owned || !info.ours || info.state == apOff {
			w.owned = false
			w.status = wifiStatus{Configured: info.ours}
			if info.state != apOff {
				w.status.Problem = "Сначала выключите хот-спот в Windows"
			}
			return w.release()
		}
		link, err := w.detect(w.tun)
		if err != nil || link != w.link || w.closeRules == nil {
			if err = w.stop(m); err != nil {
				return err
			}
			w.status.Problem = "Изменился сетевой адаптер. Включите точку снова."
			return nil
		}
		w.status = wifiStatus{Enabled: true, Configured: true, Clients: info.clients}
		return nil
	})
	if err != nil {
		w.status = wifiStatus{Unknown: true, Problem: wifiUnknown}
	}
}
