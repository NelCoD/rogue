package main

import (
	"errors"
	"fmt"
	"os"
)

// Betty uses DPAPI as LocalSystem. A different installing account must never
// inherit the previous owner's profiles when reinstalling the service.
func (s *installation) profilePath() string {
	return s.path("profiles-" + s.ownerSID + ".dpapi")
}

func (s *installation) readSecret(path string) ([]byte, error) {
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := dpapi(sealed, false)
	if err != nil {
		return nil, errors.New("cannot decrypt profile under this Windows account")
	}
	return raw, nil
}
func (s *installation) writeSecret(path string, value []byte) error {
	sealed, err := dpapi(value, true)
	if err != nil {
		return err
	}
	return atomicWrite(path, sealed)
}
func (s *installation) deleteSecret(path string) error { return os.Remove(path) }
func (s *installation) pendingPath(digest string) string {
	return s.path(fmt.Sprintf("pending-%s-%s.dpapi", s.ownerSID, digest))
}
