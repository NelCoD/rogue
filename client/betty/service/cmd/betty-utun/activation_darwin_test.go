package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/betty/service/internal/macnet"
)

// Opt in to two real launchd activations in a temporary user-domain job.
// No installation, privileged process, interface or resolver is involved.
func TestLaunchdActivation(t *testing.T) {
	switch os.Getenv("BETTY_TEST_LAUNCHD") {
	case "child":
		l, err := activatedListener()
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		l.SetDeadline(time.Now().Add(5 * time.Second))
		c, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if !trustedClient(c, os.Getenv("BETTY_TEST_HASH")) {
			t.Fatal("wrong client signing identity")
		}
		fmt.Fprintln(c, os.Getpid())
		return
	case "1":
	default:
		t.Skip("set BETTY_TEST_LAUNCHD=1 to test user-domain socket activation")
	}
	file, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/codesign", "-d", "-vvv", file).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	hash := regexp.MustCompile("(?m)^CDHash=([0-9a-f]{40})$").FindSubmatch(out)
	if hash == nil {
		t.Fatal("no code signature")
	}
	dir, err := os.MkdirTemp("/private/tmp", "betty-activation-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	label := "local.rogue." + filepath.Base(dir)
	path := filepath.Join(dir, "control")
	plist := filepath.Join(dir, label+".plist")
	logPath := filepath.Join(dir, "test.log")
	data := fmt.Sprintf(`<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string><string>-test.run=^TestLaunchdActivation$</string></array>
<key>ThrottleInterval</key><integer>1</integer>
<key>EnvironmentVariables</key><dict>
<key>BETTY_TEST_LAUNCHD</key><string>child</string>
<key>BETTY_TEST_HASH</key><string>%s</string>
</dict>
<key>StandardOutPath</key><string>%s</string>
<key>StandardErrorPath</key><string>%s</string>
<key>Sockets</key><dict><key>Control</key><dict>
<key>SockPathName</key><string>%s</string>
<key>SockPathGroup</key><integer>80</integer>
<key>SockPathMode</key><integer>432</integer>
</dict></dict></dict></plist>`, label, file, hash[1], logPath, logPath, path)
	if err := os.WriteFile(plist, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/launchctl", "bootstrap", domain, plist).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	defer func() {
		if out, err := exec.Command("/bin/launchctl", "bootout", domain+"/"+label).CombinedOutput(); err != nil {
			t.Error(err, string(out))
		}
	}()
	deadline := time.Now().Add(4 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			out, _ := exec.Command("/bin/launchctl", "print", domain+"/"+label).CombinedOutput()
			t.Fatal("listener was not created", string(out))
		}
		time.Sleep(50 * time.Millisecond)
	}
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Gid != 80 || stat.Mode&0777 != 0660 {
		t.Fatal("wrong socket owner or permissions")
	}
	var prev string
	for range 2 {
		c, err := net.DialTimeout("unix", path, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := macnet.VerifyPeerUID(c.(*net.UnixConn), 0); err != nil {
			c.Close()
			t.Fatal("incorrect launchd credentials", err)
		}
		c.SetDeadline(time.Now().Add(8 * time.Second))
		resp, err := io.ReadAll(c)
		c.Close()
		pid := strings.TrimSpace(string(resp))
		if err != nil || pid == "" || pid == prev {
			logs, _ := os.ReadFile(logPath)
			t.Fatal("expected a fresh authorized process", err, string(logs))
		}
		prev = pid
	}
}
