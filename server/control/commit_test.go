package main

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rogue.local/core"
)

func TestRevocationAfterDirectorySyncFailure(t *testing.T) {
	a, _ := fixture(t, false)
	invite := create(t, a)
	key, err := core.NewDeviceKey()
	check(t, err)
	_, err = localInvitation(a, invite).Redeem(t.Context(), key)
	check(t, err)
	pin := a.grants("de")[0].Pin
	other := create(t, a)
	otherKey, err := core.NewDeviceKey()
	check(t, err)
	_, err = localInvitation(a, other).Redeem(t.Context(), otherKey)
	check(t, err)
	a.syncDir = func(string) error { return os.ErrPermission }
	req := httptest.NewRequest("POST", "/manage", strings.NewReader(`{"Op":"remove","ID":"`+pin+`"}`))
	req.Header.Set("Authorization", "Bearer "+a.admin)
	w := httptest.NewRecorder()
	a.local().ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), unconfirmedMessage) || a.lastConfirmed == nil {
		t.Fatal("panel acknowledged an unconfirmed replacement")
	}
	grants := a.grants("de")
	if _, ok := a.db.Devices[pin]; ok || len(grants) != 1 || grants[0].User != other.User {
		t.Fatal("kept revoked device or lost unchanged permissions")
	}
	if _, err := a.manage(action{Op: "invite", ID: invite.User, Hours: 2}); !errors.Is(err, errUnconfirmed) {
		t.Fatal("allowed another operation with an unconfirmed commit")
	}
	restarted, err := openAuthority(a.dir, a.cfg, a.routes)
	check(t, err)
	if got := restarted.grants("de"); len(got) != 1 || got[0].User != other.User || len(restarted.db.Invites) != 1 {
		t.Fatal("restart revived device or invitation")
	}
	a.syncDir = syncDirectory
	if _, err := a.manage(action{Op: "remove", ID: pin}); !errors.Is(err, denied) || a.lastConfirmed != nil {
		t.Fatal("retried removal did not reconcile the prior change")
	}
	_, err = a.manage(action{Op: "invite", ID: invite.User, Hours: 2})
	check(t, err)
}

func TestUnconfirmedStateMustMatchDiskBeforeRetry(t *testing.T) {
	a, _ := fixture(t, true)
	a.syncDir = func(string) error { return os.ErrPermission }
	_, err := a.manage(action{Op: "create", Name: "demo", Limit: 1, Hours: 1, Routes: []string{"de-relay"}})
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, os.ErrPermission) {
		t.Fatal("lost cause or stage of sync failure")
	}
	path := filepath.Join(a.dir, "state.json")
	different := []byte(`{"Users":{},"Invites":{},"Devices":{}}`)
	check(t, os.WriteFile(path, different, 0600))
	a.syncDir = syncDirectory
	if err := a.change(func(database) error { t.Fatal("applied mutation to stale state"); return nil }); !errors.Is(err, errUnconfirmed) {
		t.Fatal("mismatch ignored")
	}
	data, err := os.ReadFile(path)
	check(t, err)
	if !bytes.Equal(data, different) {
		t.Fatal("overwrote a different registry")
	}
}

func TestFailureBeforeRenameKeepsLiveState(t *testing.T) {
	a, _ := fixture(t, true)
	out := create(t, a)
	a.dir = filepath.Join(t.TempDir(), "missing")
	_, err := a.manage(action{Op: "revoke", ID: out.User})
	if err == nil || errors.Is(err, errUnconfirmed) || a.lastConfirmed != nil || len(a.db.Users) != 1 {
		t.Fatal("misclassified failure before replacement")
	}
}
