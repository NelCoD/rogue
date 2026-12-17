package main

import (
	"errors"
	"os"

	"rogue.local/core"
)

const (
	modeWarning = "Не удалось прочитать режим. Прямые исключения отключены. Выберите режим в меню."
	geoWarning  = "База IP недоступна. Прямые исключения отключены до следующего подключения."
)

type routePreference string

const (
	fullMode     routePreference = "full"
	ruDirectMode routePreference = "ru-direct"
)

func (r routePreference) valid() bool { return r == fullMode || r == ruDirectMode }

func loadMode(path string) routePreference {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ruDirectMode
	}
	if pref := routePreference(data); err == nil && pref.valid() {
		return pref
	}
	return ""
}

func (r routePreference) mode() string {
	if !r.valid() {
		return string(fullMode)
	}
	return string(r)
}

// Neither a corrupt preference nor an unavailable country database may
// authorize bypasses, including those compiled into a private SSH build.
func (r routePreference) plan(p core.Settings, hosts string, lookup func(core.Settings) (*directPlan, error), fallback func(error)) (*directPlan, error) {
	if !r.valid() {
		return nil, nil
	}
	var plan *directPlan
	if r == ruDirectMode {
		var err error
		plan, err = lookup(p)
		if err != nil {
			fallback(err)
			return nil, nil
		}
	}
	return withSSH(plan, hosts, p.DNS)
}
