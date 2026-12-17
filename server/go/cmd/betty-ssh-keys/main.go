// Command betty-ssh-keys is an OpenSSH AuthorizedKeysCommand. Run only
// for the tunnel account, under a separate read-only feed account.
package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"time"

	"rogue.local/gateway/access"
)

const config = "/etc/betty-ssh/feed.json"
const ed25519Header = "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"

func deviceKey(wire string) string {
	raw, err := base64.StdEncoding.Strict().DecodeString(wire)
	if err != nil || len(raw) != len(ed25519Header)+32 || string(raw[:len(ed25519Header)]) != ed25519Header ||
		base64.StdEncoding.EncodeToString(raw) != wire {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw[len(ed25519Header):])
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(1)
	}
	key := deviceKey(os.Args[1])
	if key == "" {
		return
	}
	feed, err := access.Load(config, x509.NewCertPool())
	if err != nil || feed.CheckMode("1", false) != nil {
		os.Exit(1)
	}
	rows, err := feed.Fetch(context.Background())
	if err != nil {
		os.Exit(1)
	}
	for _, g := range rows {
		if g.SSHKey == key && time.Now().Before(g.Until) {
			fmt.Printf("restrict,port-forwarding,permitopen=\"127.0.0.1:%d\",command=\"/usr/sbin/nologin\" ssh-ed25519 %s\n", access.SSHGatewayPort, os.Args[1])
			return
		}
	}
}
