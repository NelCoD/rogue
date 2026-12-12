package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
	"rogue.local/core"
	"rogue.local/gateway/access"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func fixture(t *testing.T, public bool) (*authority, *httptest.Server) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	if public {
		addr = "203.0.113.42:8443"
	}
	dir := filepath.Join(t.TempDir(), "state")
	check(t, initialize(dir, netip.MustParseAddrPort(addr).Addr()))
	ca, err := os.ReadFile(filepath.Join(dir, "enrollment.crt"))
	check(t, err)
	c := config{Address: addr}
	routes := map[string]core.Route{}
	for i, id := range []string{"de-relay", "pl-relay", "de-direct"} {
		settings := core.Settings{Endpoint: netip.MustParseAddr("203.0.113.55"), ServerName: "gateway.example", Port: uint16(4433 + i), DNS: netip.MustParseAddr("1.1.1.1"), Subnet: netip.MustParsePrefix("1.1.1.1/32"), ExitLocation: []string{"Germany", "Poland", "Germany"}[i]}
		c.Routes = append(c.Routes, routeSpec{ID: id, Gateway: id[:2], Settings: settings})
		routes[id] = core.Route{Settings: settings, CA: string(ca)}
	}
	a, err := openAuthority(dir, c, routes)
	check(t, err)
	if !public {
		srv.TLS = a.tls.Clone()
		srv.Config.Handler = a.public()
		srv.StartTLS()
	}
	return a, srv
}
func create(t *testing.T, a *authority) issued {
	t.Helper()
	inv, err := a.manage(action{Op: "create", Name: "Иван", Hours: 24, Limit: 2, Mbps: 100, Routes: []string{"de-relay", "pl-relay", "de-direct"}})
	check(t, err)
	return inv
}
func localInvitation(a *authority, out issued) core.Invitation {
	// Loopback is intentionally not accepted by the user-facing parser.
	parts := strings.Split(out.Link, "/")
	return core.Invitation{Enrollment: core.Enrollment{Address: a.cfg.Address, Root: a.roots}, Token: parts[len(parts)-1]}
}
func TestPanelFormMethods(t *testing.T) {
	// Browsers expose controls by id as well as name on HTMLFormElement.
	// A button called "reset" hides form.reset() after the invitation is issued.
	shadow := regexp.MustCompile(`(?i)<(?:input|button|select|textarea|fieldset)\b[^>]*\s(?:id|name)\s*=\s*["']?(?:reset|submit|requestSubmit)(?:["'\s/>])`)
	if match := shadow.Find(panel); match != nil {
		t.Fatalf("form control shadows a built-in method: %s", match)
	}
}

func TestPanelAndInvitation(t *testing.T) {
	a, _ := fixture(t, true)
	req := func(handler http.Handler, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/manage", strings.NewReader(`{"Op":"create","Name":"test","Routes":["de-relay"],"Hours":2,"Limit":1}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if req(a.public(), a.admin).Code != 404 || req(a.local(), "").Code != 403 {
		t.Fatal("admin exposed")
	}
	w := req(a.local(), a.admin)
	var out issued
	check(t, json.Unmarshal(w.Body.Bytes(), &out))
	inv, err := core.ParseInvitation(out.Link)
	check(t, err)
	if len(out.QR) < 100 || len(inv.Token) != 43 || strings.Contains(out.Link, "PRIVATE") {
		t.Fatal("invitation")
	}
	for _, bad := range []string{out.Link + "A", strings.Replace(out.Link, a.cfg.Address, "127.0.0.1:8080", 1), strings.Replace(out.Link, a.cfg.Address, "203.0.113.43:4433", 1)} {
		if _, err := core.ParseInvitation(bad); err == nil {
			t.Fatal("accepted invalid invitation")
		}
	}
	data, err := os.ReadFile(filepath.Join(a.dir, "state.json"))
	check(t, err)
	if bytes.Contains(data, []byte(inv.Token)) || bytes.Contains(data, []byte("PRIVATE")) {
		t.Fatal("secret in database")
	}
	replaced, err := a.manage(action{Op: "invite", ID: out.User, Hours: 1})
	check(t, err)
	if replaced.Link == out.Link || len(a.db.Invites) != 1 || !a.db.Invites[hash([]byte(localInvitation(a, replaced).Token))].Shared {
		t.Fatal("a pending link must be replaceable even with a one-device limit")
	}
}

type active struct {
	slot    uint8
	lim     *rate.Limiter
	stopped bool
}

func (v *active) Retire() { v.stopped = true }

func TestTwoDevicesTLSRefreshAndRevocation(t *testing.T) {
	a, _ := fixture(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	first := create(t, a)
	var ids [2][]core.Identity
	var keys [2][]byte
	var errs [2]error
	var wg sync.WaitGroup
	for i := range keys {
		key, err := core.NewDeviceKey()
		check(t, err)
		keys[i] = key
		wg.Go(func() { ids[i], errs[i] = localInvitation(a, first).Redeem(ctx, keys[i]) })
	}
	wg.Wait()
	for i, err := range errs {
		check(t, err)
		if len(ids[i]) != 3 || !bytes.Equal(ids[i][1].PrivateKey, keys[i]) {
			t.Fatal("invalid route set")
		}
		if _, err := core.EncodeProfile(&ids[i][0]); err == nil {
			t.Fatal("exported enrollment")
		}
	}
	if ids[0][0].Tunnel() == ids[1][0].Tunnel() || ids[0][0].Tunnel() == core.Device {
		t.Fatal("shared tunnel address")
	}
	again, err := localInvitation(a, first).Redeem(ctx, keys[0])
	check(t, err)
	if again[0].ID() != ids[0][0].ID() {
		t.Fatal("duplicate device on retry")
	}
	third, err := core.NewDeviceKey()
	check(t, err)
	if _, err := localInvitation(a, first).Redeem(ctx, third); !errors.Is(err, core.ErrInvitation) {
		t.Fatal("device limit", err)
	}
	if _, err := a.manage(action{Op: "invite", ID: first.User, Hours: 1}); err == nil {
		t.Fatal("limit not enforced")
	}
	raw, err := os.ReadFile(filepath.Join(a.dir, "gateway-de.json"))
	check(t, err)
	var cfg access.Config
	check(t, json.Unmarshal(raw, &cfg))
	pool := x509.NewCertPool()
	feed, err := access.NewFeed(cfg, pool)
	check(t, err)
	var registry access.Registry[*active]
	reload := func(count int) {
		gs, err := feed.Fetch(ctx)
		check(t, err)
		if len(gs) != count {
			t.Fatal("wrong grants", len(gs))
		}
		check(t, registry.Replace(gs, time.Now(), func(slot uint8, l *rate.Limiter) *active { return &active{slot, l, false} }))
	}
	reload(2)
	lookup := func(i int) (*active, string) {
		block, _ := pem.Decode(ids[i][0].Certificate)
		cert, err := x509.ParseCertificate(block.Bytes)
		check(t, err)
		_, err = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		check(t, err)
		pin := sha256.Sum256(cert.Raw)
		value, ok := registry.Lookup(pin, time.Now())
		if !ok || value.slot != ids[i][0].Registration.Slot {
			t.Fatal("device mismatch")
		}
		return value, hash(cert.Raw)
	}
	d1, pin := lookup(0)
	d2, _ := lookup(1)
	if d1 == d2 || d1.lim == nil || d1.lim != d2.lim {
		t.Fatal("missing isolation or speed limit")
	}
	_, err = a.manage(action{Op: "remove", ID: pin})
	check(t, err)
	reload(1)
	remaining, _ := lookup(1)
	if !d1.stopped || d2.stopped || remaining != d2 {
		t.Fatal("revocation affected another session")
	}
	if _, err := ids[0][0].Refresh(ctx); err == nil {
		t.Fatal("revoked client could sync")
	}
	for _, k := range [][]byte{keys[0], third} {
		if _, err := localInvitation(a, first).Redeem(ctx, k); !errors.Is(err, core.ErrInvitation) {
			t.Fatal("revoked installation can rejoin using old link", err)
		}
	}
	_, err = a.manage(action{Op: "edit", ID: first.User, Name: "Иван", Limit: 2, Mbps: 100, Routes: []string{"pl-relay"}})
	check(t, err)
	routes, err := ids[1][0].Refresh(ctx)
	check(t, err)
	if len(routes) != 1 || routes[0].ExitLocation != "Poland" {
		t.Fatal("wrong refreshed routes")
	}
	reload(0)
	if !d2.stopped || len(a.grants("pl")) != 1 {
		t.Fatal("gateway restriction")
	}
	restarted, err := openAuthority(a.dir, a.cfg, a.routes)
	check(t, err)
	if len(restarted.grants("de")) != 0 || len(restarted.grants("pl")) != 1 {
		t.Fatal("lost access changes on restart")
	}
	_, err = a.manage(action{Op: "revoke", ID: first.User})
	check(t, err)
	if len(a.grants("pl")) > 0 {
		t.Fatal("revocation failed")
	}
}
func TestSharedLinkRaceAndExpiry(t *testing.T) {
	a, _ := fixture(t, false)
	out, err := a.manage(action{Op: "create", Name: "demo", Limit: 3, Hours: 1, Routes: []string{"de-relay"}})
	check(t, err)
	inv := localInvitation(a, out)
	var wg sync.WaitGroup
	var results [6]error
	for i := range results {
		key, err := core.NewDeviceKey()
		check(t, err)
		wg.Go(func() { _, results[i] = inv.Redeem(t.Context(), key) })
	}
	wg.Wait()
	ok := 0
	for _, err := range results {
		if err == nil {
			ok++
		} else if !errors.Is(err, core.ErrInvitation) {
			t.Fatal(err)
		}
	}
	if ok != 3 || a.db.count(out.User) != 3 {
		t.Fatal("concurrent limit", ok)
	}
	_, err = a.manage(action{Op: "edit", ID: out.User, Name: "demo", Limit: 4, Routes: []string{"de-relay"}})
	check(t, err)
	h := hash([]byte(inv.Token))
	check(t, a.change(func(d database) error {
		v := d.Invites[h]
		v.Until = time.Now().Add(-time.Hour)
		d.Invites[h] = v
		return nil
	}))
	key, err := core.NewDeviceKey()
	check(t, err)
	if _, err = inv.Redeem(t.Context(), key); !errors.Is(err, core.ErrInvitation) {
		t.Fatal("expired token")
	}
	if len(a.grants("de")) != 3 {
		t.Fatal("expired link revoked existing devices")
	}
	check(t, a.change(func(d database) error {
		u := d.Users[out.User]
		u.Until = time.Now().Add(-time.Hour)
		d.Users[out.User] = u
		return nil
	}))
	if len(a.grants("de")) > 0 {
		t.Fatal("expired account")
	}
}

func TestSharedLinkRotationAndRestart(t *testing.T) {
	a, _ := fixture(t, false)
	first, other := create(t, a), create(t, a)
	one, err := core.NewDeviceKey()
	check(t, err)
	two, err := core.NewDeviceKey()
	check(t, err)
	old := localInvitation(a, first)
	ids, err := old.Redeem(t.Context(), one)
	check(t, err)
	if _, err := localInvitation(a, other).Redeem(t.Context(), one); !errors.Is(err, core.ErrInvitation) {
		t.Fatal("key reused across users")
	}
	replacement, err := a.manage(action{Op: "invite", ID: first.User, Hours: 2})
	check(t, err)
	if _, err := old.Redeem(t.Context(), two); !errors.Is(err, core.ErrInvitation) {
		t.Fatal("replaced link still works")
	}
	updated := localInvitation(a, replacement)
	_, err = updated.Redeem(t.Context(), two)
	check(t, err)
	if len(a.grants("de")) != 2 {
		t.Fatal("link rotation changed active devices")
	}
	restarted, err := openAuthority(a.dir, a.cfg, a.routes)
	check(t, err)
	index := hash([]byte(updated.Token))
	if !restarted.db.Invites[index].Shared || len(restarted.db.Invites) != 2 {
		t.Fatal("lost shared invitation or another user's link")
	}
	_, err = a.manage(action{Op: "cancel", ID: index})
	check(t, err)
	_, err = ids[0].Refresh(t.Context())
	check(t, err)
	if _, err := updated.Redeem(t.Context(), two); !errors.Is(err, core.ErrInvitation) {
		t.Fatal("disabled link still works")
	}
}

func TestLegacyLinkStaysSingleUse(t *testing.T) {
	a, _ := fixture(t, false)
	out := create(t, a)
	inv := localInvitation(a, out)
	idx := hash([]byte(inv.Token))
	// Decode exactly the ticket fields present in a 1.1.1 database.
	check(t, a.change(func(d database) error {
		var legacy ticket
		b, err := json.Marshal(map[string]any{"User": out.User, "Until": d.Invites[idx].Until, "Device": ""})
		if err != nil {
			return err
		}
		if err = json.Unmarshal(b, &legacy); err != nil {
			return err
		}
		d.Invites[idx] = legacy
		return nil
	}))
	key, err := core.NewDeviceKey()
	check(t, err)
	first, err := inv.Redeem(t.Context(), key)
	check(t, err)
	retry, err := inv.Redeem(t.Context(), key)
	check(t, err)
	second, err := core.NewDeviceKey()
	check(t, err)
	if _, err = inv.Redeem(t.Context(), second); !errors.Is(err, core.ErrInvitation) || first[0].ID() != retry[0].ID() {
		t.Fatal("legacy link widened or retry failed")
	}
}
