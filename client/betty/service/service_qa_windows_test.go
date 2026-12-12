package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"rogue.local/core"
)

// Called only after TestFlowWintunQA has verified the disposable guest and PKI.
func runBettyQA(t *testing.T, path string) {
	dir := filepath.Join(os.Getenv("ProgramFiles"), "Betty")
	text, err := exec.Command(filepath.Join(dir, "betty-profile.exe"), path).Output()
	if err != nil {
		t.Fatal("converter", err)
	}
	rpc := func(action, value string) []byte {
		timeout := 3 * time.Second
		conn, err := winio.DialPipe(pipeName, &timeout)
		if err != nil {
			t.Fatal(action, err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		if err = json.NewEncoder(conn).Encode(request{action, value}); err != nil {
			t.Fatal(action, err)
		}
		data, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(action, err)
		}
		return data
	}
	requestState := func(action, value string) response {
		var r response
		if err := json.Unmarshal(rpc(action, value), &r); err != nil {
			t.Fatal(action, err)
		}
		if r.CommandError != "" {
			t.Fatal(action, r.CommandError)
		}
		return r
	}
	call := func(action, value string) response {
		r := requestState(action, value)
		if r.Error != "" {
			t.Fatal(action, r.Error)
		}
		return r
	}
	r := call("add", strings.TrimSpace(string(text)))
	if !r.Direct || len(r.Profiles) != 1 || !strings.HasPrefix(r.Profiles[0].Name, "betty-") {
		t.Fatal("initial preferences")
	}
	connect := func() {
		r := call("connect", "")
		deadline := time.Now().Add(30 * time.Second)
		for r.State != "on" {
			if time.Now().After(deadline) {
				t.Fatal("connect timeout", r.State)
			}
			time.Sleep(250 * time.Millisecond)
			r = call("status", "")
		}
	}
	connect()
	verifyFlowTraffic(t)
	if r = call("disconnect", ""); r.State != "off" || r.Running {
		t.Fatal("incomplete disconnect")
	}
	data := rpc("export", "")
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) != 1 || archive.File[0].Name != "client.jsonl" {
		t.Fatal("log archive", err)
	}
	f, err := archive.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	serviceBytes, err := os.ReadFile(filepath.Join(dir, "betty-service.exe"))
	if err != nil {
		t.Fatal(err)
	}
	build := fmt.Sprintf("%x", sha256.Sum256(serviceBytes))
	// The following crash test is outside this exported session.
	var session, peer, udp string
	dec := json.NewDecoder(f)
	for {
		var row struct {
			Event string `json:"event"`
			Mode  string `json:"mode"`
			ID    string `json:"session_id"`
			Build string `json:"build_sha256"`
			Peer  string `json:"peer_build_sha256"`
			Lost  int    `json:"lost"`
		}
		err = dec.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil || row.Lost != 0 {
			t.Fatal("invalid or incomplete journal", err)
		}
		switch row.Event {
		case "connected":
			if row.Mode != "ru-direct" || row.Build != build || session != "" {
				t.Fatal("unexpected session or service build")
			}
			session, peer = row.ID, row.Peer
		case "udp_connected":
			udp = row.ID
		}
	}
	if session == "" || udp != session || peer == "" {
		t.Fatal("missing Betty session identifiers")
	}
	t.Log("BETTY_SESSION", session, build, peer)
	if r = call("delete", r.Profiles[0].ID); len(r.Profiles) != 0 {
		t.Fatal("profile still present")
	}
	t.Log("Betty MSI, service, profile, ru-direct, ZIP and disconnect verified")

	// Observe BFE and the physical DNS server without polling the service.
	// Neither opening the UI nor pressing disconnect may be needed for recovery.
	guard, err := windows.LoadDLL(filepath.Join(dir, "betty-guard.dll"))
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Release()
	probe := installation{guard: guard}
	waitBlocks := func(want uint32, timeout time.Duration) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for {
			n, err := probe.policy(0)
			if err != nil || time.Now().After(deadline) {
				t.Fatalf("WFP blocks %d, want %d: %v", n, want, err)
			}
			if n == want {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	checkDirect := func() {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", "198.18.11.53:53", 3*time.Second)
		if err != nil {
			t.Fatal("physical DNS unreachable", err)
		}
		conn.Close()
	}
	checkDirect()
	id, err := core.LoadImport(path)
	if err != nil {
		t.Fatal(err)
	}
	id.Port++ // The isolated router drops connections to this port.
	bad, err := core.EncodeProfile(id)
	clear(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	call("add", bad)
	call("connect", "")
	waitBlocks(allBlocks, 5*time.Second)
	waitBlocks(0, bettyRecoveryLimit+5*time.Second)
	checkDirect()
	if r = requestState("status", ""); r.Running || !strings.Contains(r.Error, "VPN отключён") {
		t.Fatal("unexpected state after timeout", r.State, r.Error)
	}
	t.Log("unreachable gateway released WFP and restored the physical DNS path without UI")

	// Start a valid full tunnel, then simulate abrupt service termination
	// before the MSI uninstaller or another service process can help.
	requestState("add", strings.TrimSpace(string(text)))
	requestState("direct", "full")
	connect()
	waitBlocks(allBlocks, time.Second)
	scm, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer scm.Disconnect()
	service, err := scm.OpenService(serviceName)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil || status.State != svc.Running || status.ProcessId == 0 {
		t.Fatal("Betty service not running", err)
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, status.ProcessId)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	var name [windows.MAX_PATH]uint16
	size := uint32(len(name))
	if err := windows.QueryFullProcessImageName(process, 0, &name[0], &size); err != nil ||
		!strings.EqualFold(windows.UTF16ToString(name[:size]), filepath.Join(dir, "betty-service.exe")) {
		t.Fatal("unexpected service executable", err)
	}
	if err := windows.TerminateProcess(process, 1); err != nil {
		t.Fatal(err)
	}
	waitBlocks(0, 10*time.Second)
	checkDirect()
	t.Log("service crash released WFP and restored the physical DNS path without restart")
}
