package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"rogue.local/core"
)

// Keep the selected identity at the root of the encrypted Betty profile book.
type profileBook struct {
	core.Identity
	Others []core.Identity `json:"other_profiles,omitempty"`
}

func (b *profileBook) clearKeys() {
	b.Identity.ClearKeys()
	for i := range b.Others {
		b.Others[i].ClearKeys()
	}
}

// Betty uses DPAPI as LocalSystem. A different installing account must never
// inherit the previous owner's profiles when reinstalling the service.
func (s *installation) profilePath() string {
	return s.path("profiles-" + s.ownerSID + ".dpapi")
}

func (s *installation) readProfiles() (*profileBook, error) {
	sealed, err := os.ReadFile(s.profilePath())
	if err != nil {
		return nil, err
	}
	raw, err := dpapi(sealed, false)
	if err != nil {
		return nil, errors.New("cannot decrypt profile under this Windows account")
	}
	defer clear(raw)
	var b profileBook
	if json.Unmarshal(raw, &b) != nil || b.Validate() != nil {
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
	return atomicWrite(s.profilePath(), sealed)
}

func (s *installation) load() (*core.Identity, error) {
	b, err := s.readProfiles()
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("import a device profile first")
	}
	if err != nil {
		return nil, err
	}
	active := b.Identity
	b.PrivateKey = nil
	b.SSH = nil
	b.clearKeys()
	return &active, nil
}

func (s *installation) storeIdentity(id *core.Identity) error {
	defer id.ClearKeys()
	next := profileBook{Identity: *id}
	prev, err := s.readProfiles()
	if err == nil {
		defer prev.clearKeys()
		key := id.ID()
		for _, old := range append([]core.Identity{prev.Identity}, prev.Others...) {
			if old.ID() != key {
				next.Others = append(next.Others, old)
			} else if id.ExitLocation == "" && id.RouteHint == "" {
				// Re-importing a legacy link must not erase a known location.
				next.ExitLocation, next.RouteHint = old.ExitLocation, old.RouteHint
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(next.Others) >= 128 {
		return errors.New("profile limit reached")
	}
	return s.saveProfiles(&next)
}

func (s *installation) selectProfile(key string) error {
	b, err := s.readProfiles()
	if err != nil {
		return err
	}
	defer b.clearKeys()
	if b.ID() == key {
		return nil
	}
	for i := range b.Others {
		if b.Others[i].ID() == key {
			if err := b.Others[i].Validate(); err != nil {
				return err
			}
			b.Identity, b.Others[i] = b.Others[i], b.Identity
			return s.saveProfiles(b)
		}
	}
	return errors.New("profile is no longer available")
}

type profileCard struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	RouteHint string `json:"routeHint,omitempty"`
	Managed   bool   `json:"managed,omitempty"`
}

func (s *installation) cards() ([]profileCard, error) {
	b, err := s.readProfiles()
	if errors.Is(err, os.ErrNotExist) {
		return []profileCard{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer b.clearKeys()
	cards := make([]profileCard, 0, len(b.Others)+1)
	byName := make(map[string][]int)
	for _, id := range append([]core.Identity{b.Identity}, b.Others...) {
		name := id.DisplayName()
		byName[name] = append(byName[name], len(cards))
		hint := id.RouteHint
		if id.SSH != nil {
			hint = "SSH"
		}
		cards = append(cards, profileCard{ID: id.ID(), Name: name, RouteHint: hint, Managed: id.Registration != nil})
	}
	for _, group := range byName {
		if len(group) == 1 {
			index := group[0]
			if (index == 0 && b.SSH == nil) || (index > 0 && b.Others[index-1].SSH == nil) {
				cards[index].RouteHint = ""
			}
			continue
		}
		// Selection moves a card to the front. Number indistinguishable routes
		// in stable ID order without changing the order of the cards.
		sort.Slice(group, func(i, j int) bool { return cards[group[i]].ID < cards[group[j]].ID })
		counts := make(map[string]int)
		for _, index := range group {
			counts[cards[index].RouteHint]++
		}
		for i, index := range group {
			card := &cards[index]
			if counts[card.RouteHint] > 1 {
				if card.RouteHint == "" {
					card.RouteHint = "Профиль"
				}
				card.RouteHint = fmt.Sprintf("%s %d", card.RouteHint, i+1)
			}
		}
	}
	return cards, nil
}

func (s *installation) removeProfile(key string) error {
	b, err := s.readProfiles()
	if err != nil {
		return err
	}
	defer b.clearKeys()
	if b.ID() == key {
		if len(b.Others) == 0 {
			return os.Remove(s.profilePath())
		}
		b.Identity.ClearKeys()
		b.Identity, b.Others = b.Others[0], b.Others[1:]
		return s.saveProfiles(b)
	}
	for i, id := range b.Others {
		if id.ID() == key {
			id.ClearKeys()
			b.Others = append(b.Others[:i], b.Others[i+1:]...)
			return s.saveProfiles(b)
		}
	}
	return errors.New("profile is no longer available")
}
