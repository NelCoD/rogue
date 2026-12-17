// betty-admin is both a restricted SSH login shell and a socket-activated
// verifier. Only the latter receives the betty-control credential from systemd.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	socketPath = "/run/betty-admin.sock"
	rpID       = "betty-admin.invalid"
	panelPath  = "/run/betty-control/manage.sock"
	panelURL   = "http://betty-control" // HTTP Host only. Never resolve or dial it.
	tokenPath  = "/var/lib/betty/control/admin.token"
	idle       = 15 * time.Minute
	maxRequest = 16384
)

var denied = errors.New("access denied")

// Authenticate the connected socket before net/http can send any headers.
// The setup probe and every subsequent request use exactly the same transport.
func panelClient(dial func(context.Context) (net.Conn, error), trusted func(net.Conn) bool) *http.Client {
	return &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, err := dial(ctx)
				if err != nil {
					return nil, err
				}
				if !trusted(c) {
					c.Close()
					return nil, denied
				}
				return c, nil
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func localPanel(token string) panel {
	dial := func(ctx context.Context) (net.Conn, error) {
		d := net.Dialer{Timeout: 4 * time.Second}
		return d.DialContext(ctx, "unix", panelPath)
	}
	return panel{panelClient(dial, trustedPanel), token}
}

type proof struct {
	Auth      []byte
	Signature []byte
}

func clientData(challenge string) []byte {
	return []byte("{\"type\":\"webauthn.get\",\"challenge\":\"" + challenge + "\",\"origin\":\"https://" + rpID + "\",\"crossOrigin\":false}")
}

func verify(pub any, challenge string, p proof) bool {
	rp := sha256.Sum256([]byte(rpID))
	// Require presence AND user verification. This ceremony requests neither
	// attested credential data nor extensions. Reject backup-eligible keys.
	if len(p.Auth) != 37 || !bytes.Equal(p.Auth[:32], rp[:]) || p.Auth[32] != 0x05 {
		return false
	}
	c := sha256.Sum256(clientData(challenge))
	h := sha256.Sum256(append(p.Auth[:37:37], c[:]...))
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P256() && ecdsa.VerifyASN1(key, h[:], p.Signature)
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048 && rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], p.Signature) == nil
	}
	return false
}

func tokenFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(s) != 43 || len(raw) != 32 {
		return "", denied
	}
	return s, nil
}

type panel struct {
	client *http.Client
	token  string
}

func (a panel) call(payload []byte) (int, json.RawMessage) {
	req, err := http.NewRequest(http.MethodPost, panelURL+"/manage", bytes.NewReader(payload))
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Content-Type", "application/json")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20+1))
	if err != nil || len(b) > 4<<20 || !json.Valid(b) {
		return 502, nil
	}
	return 200, b
}

type result struct {
	Status int
	Data   json.RawMessage
}

func session(conn net.Conn, pub any, a panel) error {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	challenge := base64.RawURLEncoding.EncodeToString(cryptoRand())
	if _, err := fmt.Fprintln(conn, challenge); err != nil {
		return err
	}
	r := bufio.NewReaderSize(conn, maxRequest+1)
	read := func() ([]byte, error) {
		b, err := r.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		return b[:len(b)-1], nil
	}
	line, err := read()
	var p proof
	if err != nil || len(line) > 2048 || json.Unmarshal(line, &p) != nil || !verify(pub, challenge, p) {
		fmt.Fprintln(conn, "DENIED")
		return denied
	}
	if _, err = fmt.Fprintln(conn, "OK"); err != nil {
		return err
	}
	out := json.NewEncoder(conn)
	for {
		conn.SetDeadline(time.Now().Add(idle))
		line, err = read()
		if err != nil {
			return err
		}
		var action struct{ Op string }
		if json.Unmarshal(line, &action) != nil {
			return denied
		}
		switch action.Op {
		case "list", "invite", "create", "edit", "revoke", "remove", "cancel":
		default:
			return denied
		}
		status, data := a.call(line)
		conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err = out.Encode(result{status, data}); err != nil {
			return err
		}
	}
}

func cryptoRand() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func serve() error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return denied
	}
	token, err := tokenFile(filepath.Join(dir, "panel"))
	if err != nil {
		return err
	}
	b, err := os.ReadFile("/etc/betty-admin/hello.der")
	if err != nil {
		return err
	}
	pub, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return err
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	return session(conn, pub, localPanel(token))
}

func relay() error {
	c, err := net.DialTimeout("unix", socketPath, 4*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	go func() { io.Copy(c, os.Stdin); c.Close() }()
	_, err = io.Copy(os.Stdout, c)
	return err
}

// Only the one-time setup runs this check. Return status codes, never the
// admin credential, page contents, device details or invitation links.
func check() error {
	token, err := tokenFile(tokenPath)
	if err != nil {
		return err
	}
	a := localPanel("")
	resp, err := a.client.Get(panelURL + "/")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil || resp.StatusCode != 200 || !bytes.Contains(body, []byte("/manage")) {
		return denied
	}
	payload := []byte("{\"Op\":\"list\"}")
	anon, _ := a.call(payload)
	if anon != 403 {
		return denied
	}
	a.token = token
	status, data := a.call(payload)
	fmt.Printf("PANEL %d %d %d\n", resp.StatusCode, anon, status)
	var view struct{ Users map[string]any }
	if status != 200 || json.Unmarshal(data, &view) != nil || view.Users == nil {
		return denied
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "serve":
		err = serve()
	case len(os.Args) == 2 && os.Args[1] == "check":
		err = check()
	default:
		err = relay() // SSH runs login-shell -c forced-command. Never interpret it.
	}
	if err != nil && !errors.Is(err, io.EOF) {
		os.Exit(1)
	}
}
