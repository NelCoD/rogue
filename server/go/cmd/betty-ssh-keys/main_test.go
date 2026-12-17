package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDeviceKey(t *testing.T) {
	k := strings.Repeat("x", 32)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	valid := b64(ed25519Header + k)
	if deviceKey(valid) != b64(k) {
		t.Fatal("valid Ed25519")
	}
	for _, s := range []string{"", valid + "\n", valid + " command=evil", b64(ed25519Header + k + "x"), b64(k)} {
		if deviceKey(s) != "" {
			t.Fatal("accepted malformed key")
		}
	}
}
