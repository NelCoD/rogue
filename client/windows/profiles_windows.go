package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

// Keep the active identity at the root of the existing DPAPI document.
// An old single-profile file works unchanged. Selection and import replace
// the entire encrypted document atomically under the CLI's control/run locks.
type profileBook struct {
	identity
	Others []identity `json:"other_profiles,omitempty"`
}

func (b *profileBook) clearKeys() {
	clear(b.PrivateKey)
	for i := range b.Others {
		clear(b.Others[i].PrivateKey)
	}
}

func profileID(id *identity) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s:%d\x00%s\x00", id.Endpoint, id.Port, id.ServerName)
	h.Write(id.Certificate)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (s *installation) readProfiles() (*profileBook, error) {
	sealed, err := os.ReadFile(s.path("profile.dpapi"))
	if err != nil {
		return nil, err
	}
	raw, err := dpapi(sealed, false)
	if err != nil {
		return nil, errors.New("cannot decrypt profile under this Windows account")
	}
	defer clear(raw)
	var b profileBook
	if json.Unmarshal(raw, &b) != nil || b.validate() != nil {
		b.clearKeys()
		return nil, errors.New("invalid stored profile")
	}
	return &b, nil
}

func (s *installation) saveProfiles(b *profileBook) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	defer clear(raw)
	sealed, err := dpapi(raw, true)
	if err != nil {
		return err
	}
	return atomicWrite(s.path("profile.dpapi"), sealed)
}

func (s *installation) load() (*identity, error) {
	b, err := s.readProfiles()
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("import a device profile first")
	}
	if err != nil {
		return nil, err
	}
	active := b.identity
	b.PrivateKey = nil
	b.clearKeys()
	return &active, nil
}

func (s *installation) importFile(path string) error {
	id, err := loadImport(path)
	if err != nil {
		return err
	}
	defer clear(id.PrivateKey)
	next := profileBook{identity: *id}
	prev, err := s.readProfiles()
	if err == nil {
		defer prev.clearKeys()
		key := profileID(id)
		for _, old := range append([]identity{prev.identity}, prev.Others...) {
			if profileID(&old) != key {
				next.Others = append(next.Others, old)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.saveProfiles(&next)
}

func (s *installation) selectProfile(key string) error {
	b, err := s.readProfiles()
	if err != nil {
		return err
	}
	defer b.clearKeys()
	if profileID(&b.identity) == key {
		return nil
	}
	for i := range b.Others {
		if profileID(&b.Others[i]) == key {
			if err := b.Others[i].validate(); err != nil {
				return err
			}
			b.identity, b.Others[i] = b.Others[i], b.identity
			return s.saveProfiles(b)
		}
	}
	return errors.New("profile is no longer available")
}

// One UTF-8 line per profile, active first. No filenames, PEM data or keys.
func (s *installation) listProfiles(w io.Writer) error {
	b, err := s.readProfiles()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer b.clearKeys()
	for _, id := range append([]identity{b.identity}, b.Others...) {
		name := strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, id.ServerName)
		addr := fmt.Sprintf("%s:%d", id.Endpoint, id.Port)
		if name != "" && name != id.Endpoint.String() {
			addr = name + " (" + addr + ")"
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\n", profileID(&id), addr); err != nil {
			return err
		}
	}
	return nil
}
