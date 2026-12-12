package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const ProfilePrefix = "betty://v1/"
const MaxProfileText = 384 << 10

var ErrInvalidProfile = errors.New("invalid Betty profile")

// A portable profile is a single secret. v1 uses UTF-8 JSON with inline PEM,
// raw base64url and a truncated SHA-256 checksum for copy/paste mistakes.
func EncodeProfile(id *Identity) (string, error) {
	if id.Registration != nil {
		return "", errors.New("device enrollment cannot be exported")
	}
	p := importProfile{Settings: id.Settings, CA: string(id.CA), Certificate: string(id.Certificate), Key: string(id.PrivateKey)}
	if err := p.Validate(); err != nil {
		return "", err
	}
	if _, err := ClientTLS(p.ServerName, id.CA, id.Certificate, id.PrivateKey); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	sum := sha256.Sum256(raw)
	result := ProfilePrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + hex.EncodeToString(sum[:8])
	if len(result) > MaxProfileText {
		return "", ErrInvalidProfile
	}
	return result, nil
}

func ParseProfile(text string) (*Identity, error) {
	text = strings.TrimSpace(text)
	if len(text) > MaxProfileText || !strings.HasPrefix(text, ProfilePrefix) {
		return nil, ErrInvalidProfile
	}
	payload, checksum, ok := strings.Cut(text[len(ProfilePrefix):], ".")
	if !ok || len(checksum) != 16 {
		return nil, ErrInvalidProfile
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(raw)
	sum := sha256.Sum256(raw)
	if err != nil || checksum != hex.EncodeToString(sum[:8]) {
		return nil, ErrInvalidProfile
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p importProfile
	if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || p.Validate() != nil {
		return nil, ErrInvalidProfile
	}
	for _, pem := range []string{p.CA, p.Certificate, p.Key} {
		if len(pem) > 65536 || !strings.HasPrefix(strings.TrimSpace(pem), "-----BEGIN ") {
			return nil, ErrInvalidProfile
		}
	}
	id := &Identity{Settings: p.Settings, CA: []byte(p.CA), Certificate: []byte(p.Certificate), PrivateKey: []byte(p.Key)}
	if _, err = ClientTLS(p.ServerName, id.CA, id.Certificate, id.PrivateKey); err != nil {
		clear(id.PrivateKey)
		return nil, ErrInvalidProfile
	}
	return id, nil
}

// Preserve the identifier of previously imported Windows profiles.
func (id *Identity) ID() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s:%d\x00%s\x00", id.Endpoint, id.Port, id.ServerName)
	h.Write(id.Certificate)
	return hex.EncodeToString(h.Sum(nil))
}

func (id *Identity) DisplayName() string {
	if id.ExitLocation == "" {
		return "Без локации"
	}
	return id.ExitLocation
}
