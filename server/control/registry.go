package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"rogue.local/core"
	"rogue.local/gateway/access"
)

type user struct {
	Name        string
	Routes      []string
	Limit, Mbps int
	Until       time.Time
}
type ticket struct {
	User   string
	Until  time.Time
	Shared bool
	// Invitations issued before 1.1.2 were single-use. Never silently grant
	// additional enrollments to someone who received one of those links.
	Device string `json:",omitempty"`
}
type device struct {
	User, PublicKey, Certificate string
	SSHKey                       string `json:",omitempty"`
	Slot                         uint8
	Created                      time.Time
}
type database struct {
	Users   map[string]user
	Invites map[string]ticket
	Devices map[string]device
}

var denied = errors.New("access denied")

func (u user) active(now time.Time) bool {
	return u.Name != "" && (u.Until.IsZero() || now.Before(u.Until))
}
func (d database) count(id string) int {
	n := 0
	for _, dev := range d.Devices {
		if dev.User == id {
			n++
		}
	}
	return n
}

func (d database) cancelLinks(userID string) {
	for id, t := range d.Invites {
		if t.User == userID {
			delete(d.Invites, id)
		}
	}
}

func (a *authority) confirmLocked() error {
	if a.lastConfirmed == nil {
		return nil
	}
	current, err := json.Marshal(a.db)
	if err != nil {
		return errUnconfirmed
	}
	disk, err := os.ReadFile(filepath.Join(a.dir, "state.json"))
	if err != nil || !bytes.Equal(current, disk) || a.syncDir(a.dir) != nil {
		return errUnconfirmed
	}
	a.lastConfirmed = nil
	return nil
}

// Copy-on-write under one mutex. The response is returned only after the
// invitation and its new device record have been committed together.
func (a *authority) change(f func(database) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.confirmLocked(); err != nil {
		return err
	}
	var next database
	data, err := json.Marshal(a.db)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &next); err != nil {
		return err
	}
	for id, t := range next.Invites {
		if !time.Now().Before(t.Until) {
			delete(next.Invites, id)
		}
	}
	if err = f(next); err != nil {
		return err
	}
	data, err = json.Marshal(next)
	if err != nil {
		return err
	}
	if err = replaceFile(filepath.Join(a.dir, "state.json"), data, a.syncDir); err != nil {
		if errors.Is(err, errUnconfirmed) {
			// The rename already happened. Keeping the old database would
			// serve revoked devices and undo the change on the next write.
			previous := a.db
			a.db, a.lastConfirmed = next, &previous
		}
		return err
	}
	a.db = next
	return nil
}
func (a *authority) bundle(db database, pin, sshKey string) (core.Bundle, error) {
	d := db.Devices[pin]
	u := db.Users[d.User]
	if !u.active(time.Now()) {
		return core.Bundle{}, denied
	}
	if sshKey != "" {
		key, err := base64.StdEncoding.Strict().DecodeString(sshKey)
		if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != sshKey || (d.SSHKey != "" && d.SSHKey != sshKey) {
			return core.Bundle{}, denied
		}
	}
	out := core.Bundle{Slot: d.Slot, Certificate: d.Certificate}
	for _, id := range u.Routes {
		if route, ok := a.routes[id]; ok {
			// A legacy client would interpret SSH as plain TLS on port 22.
			if route.SSH != nil && sshKey == "" {
				continue
			}
			out.Routes = append(out.Routes, route)
		}
	}
	if len(out.Routes) == 0 {
		return core.Bundle{}, denied
	}
	if sshKey != "" && d.SSHKey == "" {
		d.SSHKey = sshKey
		db.Devices[pin] = d
	}
	return out, nil
}
func (a *authority) redeem(secret string, der []byte, sshKey string) (core.Bundle, error) {
	var result core.Bundle
	index := hash([]byte(secret))
	a.mu.Lock()
	_, exists := a.db.Invites[index]
	a.mu.Unlock()
	if !exists || len(secret) != 43 {
		return result, denied
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return result, denied
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || csr.CheckSignature() != nil {
		return result, denied
	}
	public := hash(csr.RawSubjectPublicKeyInfo)
	err = a.change(func(d database) error {
		now := time.Now()
		t, ok := d.Invites[index]
		u := d.Users[t.User]
		if !ok || !u.active(now) || !now.Before(t.Until) {
			return denied
		}
		if !t.Shared && t.Device != "" {
			dev, ok := d.Devices[t.Device]
			if !ok || dev.User != t.User || dev.PublicKey != public {
				return denied
			}
			result, err = a.bundle(d, t.Device, sshKey)
			return err
		}
		var used [256]bool
		for pin, dev := range d.Devices {
			if dev.PublicKey == public {
				// Retry a lost response even when the last free slot was used.
				if !t.Shared || dev.User != t.User {
					return denied
				}
				result, err = a.bundle(d, pin, sshKey)
				return err
			}
			if d.Users[dev.User].active(now) {
				used[dev.Slot] = true
			}
		}
		if d.count(t.User) >= u.Limit {
			return denied
		}
		var slot uint8
		for i := 1; i < 256; i++ {
			if !used[i] {
				slot = uint8(i)
				break
			}
		}
		if slot == 0 {
			return denied
		}
		pin, cert, e := a.issue(key, now)
		if e != nil {
			return e
		}
		dev := device{User: t.User, PublicKey: public, Certificate: cert, Slot: slot, Created: now.UTC()}
		d.Devices[pin] = dev
		if !t.Shared {
			t.Device = pin
			d.Invites[index] = t
		}
		result, err = a.bundle(d, pin, sshKey)
		return err
	})
	return result, err
}
func (a *authority) refresh(pin, sshKey string) (core.Bundle, error) {
	a.mu.Lock()
	if err := a.confirmLocked(); err != nil {
		a.mu.Unlock()
		return core.Bundle{}, err
	}
	dev, ok := a.db.Devices[pin]
	if !ok {
		a.mu.Unlock()
		return core.Bundle{}, denied
	}
	if sshKey == "" || dev.SSHKey != "" {
		defer a.mu.Unlock()
		return a.bundle(a.db, pin, sshKey)
	}
	a.mu.Unlock()
	var result core.Bundle
	err := a.change(func(db database) error {
		var err error
		result, err = a.bundle(db, pin, sshKey)
		return err
	})
	return result, err
}
func (a *authority) grants(gateway string) []access.Grant {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Until the rename is durable, keep only unchanged device permissions.
	// A failed revoke must neither resurrect a device nor drop other users.
	uncertain := a.confirmLocked() != nil
	var out []access.Grant
	now := time.Now()
	for pin, dev := range a.db.Devices {
		u := a.db.Users[dev.User]
		if !u.active(now) {
			continue
		}
		if uncertain {
			known, ok := a.lastConfirmed.Devices[pin]
			prior := a.lastConfirmed.Users[dev.User]
			if !ok || known != dev || !prior.active(now) || prior.Mbps != u.Mbps ||
				!prior.Until.Equal(u.Until) || !slices.Equal(prior.Routes, u.Routes) {
				continue
			}
		}
		for _, r := range a.cfg.Routes {
			if r.Gateway == gateway && slices.Contains(u.Routes, r.ID) {
				until := a.ca.NotAfter
				if !u.Until.IsZero() && u.Until.Before(until) {
					until = u.Until
				}
				grant := access.Grant{Pin: pin, Slot: dev.Slot, User: dev.User, Mbps: u.Mbps, Until: until}
				if r.SSH != nil {
					if dev.SSHKey == "" {
						continue
					}
					grant.SSHKey = dev.SSHKey
				}
				out = append(out, grant)
				break
			}
		}
	}
	return out
}

type action struct {
	Op, ID, Name             string
	Routes                   []string
	Limit, Days, Mbps, Hours int
}
type issued struct{ Link, QR, User string }

func (a *authority) manage(q action) (issued, error) {
	var out issued
	err := a.change(func(d database) error {
		u, found := d.Users[q.ID]
		now := time.Now().UTC()
		switch q.Op {
		case "create", "edit":
			name := strings.TrimSpace(q.Name)
			if name == "" || utf8.RuneCountInString(name) > 64 || q.Limit < 1 || q.Limit > 255 || q.Mbps < 0 || q.Mbps > 10000 || q.Days < 0 || q.Days > 3650 || len(q.Routes) == 0 || len(q.Routes) > 64 {
				return denied
			}
			seen := map[string]bool{}
			for _, id := range q.Routes {
				if _, ok := a.routes[id]; !ok || seen[id] {
					return denied
				}
				seen[id] = true
			}
			if q.Op == "edit" {
				if !found || !u.active(now) || q.Limit < d.count(q.ID) {
					return denied
				}
			} else {
				q.ID = token()[:18]
			}
			u.Name, u.Routes, u.Limit, u.Mbps = name, q.Routes, q.Limit, q.Mbps
			if q.Op == "create" || q.Days > 0 {
				u.Until = time.Time{}
				if q.Days > 0 {
					u.Until = now.Add(time.Hour * 24 * time.Duration(q.Days))
				}
			}
			d.Users[q.ID] = u
			if q.Op == "edit" {
				return nil
			}
			fallthrough
		case "invite":
			if !u.active(now) || q.Hours < 1 || q.Hours > 168 {
				return denied
			}
			if d.count(q.ID) >= u.Limit {
				return errors.New("Лимит устройств исчерпан. Увеличьте лимит или отзовите устройство.")
			}
			d.cancelLinks(q.ID)
			secret := token()
			until := now.Add(time.Hour * time.Duration(q.Hours))
			if !u.Until.IsZero() && u.Until.Before(until) {
				until = u.Until
			}
			d.Invites[hash([]byte(secret))] = ticket{User: q.ID, Until: until, Shared: true}
			out.User = q.ID
			out.Link = core.InvitePrefix + a.cfg.Address + "/" + base64.RawURLEncoding.EncodeToString(a.roots) + "/" + secret
		case "cancel":
			delete(d.Invites, q.ID)
		case "remove":
			dev, ok := d.Devices[q.ID]
			if !ok {
				return denied
			}
			delete(d.Devices, q.ID)
			// A bearer link could otherwise re-enroll the revoked installation
			// with a new key. Keep all other device certificates intact.
			d.cancelLinks(dev.User)
		case "revoke":
			if !found {
				return denied
			}
			delete(d.Users, q.ID)
			d.cancelLinks(q.ID)
			for id, dev := range d.Devices {
				if dev.User == q.ID {
					delete(d.Devices, id)
				}
			}
		default:
			return denied
		}
		return nil
	})
	return out, err
}
