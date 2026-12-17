package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"rogue.local/core"
	"strings"
	"time"
)

// Re-importing the same invitation refreshes an existing device. Only retain
// the digest in the encrypted profile book, never the invitation itself.
func (s *installation) enrolledProfile(digest string) (string, error) {
	book, err := s.readProfiles()
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer book.clearKeys()
	for _, id := range append([]core.Identity{book.Identity}, book.Others...) {
		if id.Registration != nil && id.Registration.InviteDigest == digest {
			return id.ID(), nil
		}
	}
	return "", nil
}

// Persist a pending key before redeeming so retrying after a network or disk
// failure cannot spend a second slot.
func (s *installation) enroll(text string) error {
	return s.enrollWith(text, core.Invitation.Redeem)
}

func (s *installation) enrollWith(text string, redeem func(core.Invitation, context.Context, []byte) ([]core.Identity, error)) error {
	text = strings.TrimSpace(text)
	invite, err := core.ParseInvitation(text)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	id, err := s.enrolledProfile(digest)
	if err != nil {
		return err
	}
	if id != "" {
		return s.refreshRoutes(id)
	}
	invite.InviteDigest = digest
	path := s.path(fmt.Sprintf("pending-%s-%s.dpapi", s.ownerSID, digest))
	sealed, err := os.ReadFile(path)
	var key []byte
	if os.IsNotExist(err) {
		key, err = core.NewDeviceKey()
		if err != nil {
			return err
		}
		defer clear(key)
		sealed, err = dpapi(key, true)
		if err != nil {
			return err
		}
		if err = atomicWrite(path, sealed); err != nil {
			return err
		}
	} else if err == nil {
		key, err = dpapi(sealed, false)
		if err != nil {
			return err
		}
		defer clear(key)
	} else {
		return err
	}
	profiles, err := redeem(*invite, context.Background(), key)
	if err != nil {
		if errors.Is(err, core.ErrInvitation) {
			os.Remove(path)
		}
		return err
	}
	if err = s.replaceRoutes(profiles, true); err != nil {
		return err
	}
	os.Remove(path)
	return nil
}

func (s *installation) refreshRoutes(id string) error {
	book, err := s.readProfiles()
	if err != nil {
		return err
	}
	defer book.clearKeys()
	for _, old := range append([]core.Identity{book.Identity}, book.Others...) {
		if old.ID() != id || old.Registration == nil {
			continue
		}
		profiles, err := old.Refresh(context.Background())
		if err != nil {
			return err
		}
		return s.replaceRoutes(profiles, false)
	}
	return errors.New("Профиль не найден")
}

func (s *installation) replaceRoutes(in []core.Identity, activate bool) error {
	if len(in) == 0 {
		return core.ErrBundle
	}
	defer func() {
		for i := range in {
			in[i].ClearKeys()
		}
	}()
	prev, err := s.readProfiles()
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	all := append([]core.Identity{}, in...)
	if prev != nil {
		defer prev.clearKeys()
		for _, old := range append([]core.Identity{prev.Identity}, prev.Others...) {
			if old.Registration == nil || old.DeviceKey() != in[0].DeviceKey() {
				all = append(all, old)
			}
		}
		if !activate {
			for i := range all {
				if all[i].ID() == prev.ID() {
					all[0], all[i] = all[i], all[0]
					break
				}
			}
		}
	}
	if len(all) > 128 {
		return errors.New("Недостаточно места для всех маршрутов")
	}
	return s.saveProfiles(&profileBook{Identity: all[0], Others: all[1:]})
}

func (s *installation) prunePending() {
	entries, _ := os.ReadDir(s.data)
	for _, f := range entries {
		if strings.HasPrefix(f.Name(), "pending-") && strings.HasSuffix(f.Name(), ".dpapi") {
			if info, err := f.Info(); err == nil && time.Since(info.ModTime()) > 8*24*time.Hour {
				os.Remove(s.path(f.Name()))
			}
		}
	}
}
