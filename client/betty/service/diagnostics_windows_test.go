package main

import (
	"fmt"
	"syscall"
	"testing"

	"rogue.local/journal"
)

func TestWindowsDiagnostics(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "")
	dir := t.TempDir()
	log := journal.NewClient(dir)
	logPolicy(log, "full", "policy", 4, 4, nil)
	logPolicy(log, "ru-direct", "verify", 4, 3, nil)
	logPolicy(log, "full", "policy", 4, 0, &guardError{"GuardPolicy", 0x80320001})
	logWindowsError(log, "adapter_error", "full", "dns", fmt.Errorf("private.example: %w", syscall.Errno(5)))
	log.Close()
	rows := clientRows(t, dir)
	if len(rows) != 3 || rows[0].Reason != "policy_mismatch" || rows[0].Blocks.Expected != 4 || rows[0].Blocks.Installed != 3 ||
		rows[1].WindowsCode != 0x80320001 || rows[2].Stage != "dns" || rows[2].WindowsCode != 5 {
		t.Fatal(rows)
	}
}

func TestActivationFailureUsesAdmittedSession(t *testing.T) {
	t.Setenv("ROGUE_LOG_LEVEL", "INFO")
	const id = "0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	d := startClientLog(dir, "full")
	d.attempt()
	d.observer().Admitted(id, id+id)
	logPolicy(d, "full", "verify", 4, 2, nil)
	d.finish(t.Context(), "verify", errLocalSetup)
	rows := clientRows(t, dir)
	if len(rows) != 3 || rows[0].SessionID != "" || rows[1].Event != "wfp_error" || rows[1].SessionID != id ||
		rows[2].Event != "connect_failed" || rows[2].SessionID != id {
		t.Fatal("activation failure lost its gateway ID")
	}
}
