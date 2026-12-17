package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"rogue.local/core"
	"rogue.local/gateway/access"
)

type routeSpec struct {
	ID      string         `json:"id"`
	Gateway string         `json:"gateway"`
	CAFile  string         `json:"ca_file"`
	SSH     *core.SSHRoute `json:"ssh,omitempty"`
	core.Settings
}
type config struct {
	Address string      `json:"address"`
	Routes  []routeSpec `json:"routes"`
}
type gatewayInfo struct {
	name, transport string
}
type authority struct {
	dir      string
	cfg      config
	tls      *tls.Config
	ca       *x509.Certificate
	signer   *ecdsa.PrivateKey
	roots    []byte
	routes   map[string]core.Route
	gateways map[string]gatewayInfo
	admin    string
	mu       sync.Mutex
	db       database
	// Protected by mu. After rename the new state is visible, but it must
	// be verified and synced before we can acknowledge another operation.
	lastConfirmed *database // only retained during a failed directory sync
	syncDir       func(string) error
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func hash(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func serial() *big.Int {
	var n [19]byte
	rand.Read(n[:])
	n[0] |= 1
	return new(big.Int).SetBytes(n[:])
}

var errUnconfirmed = errors.New("state replacement not confirmed durable")

func syncDirectory(path string) error {
	// The production service runs on Linux. Windows file handles used by
	// the local test harness do not support directory fsync.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func save(path string, data []byte) error {
	return replaceFile(path, data, syncDirectory)
}

func replaceFile(path string, data []byte, syncDir func(string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	// The Linux service must survive a reboot immediately after consuming a token.
	if err = syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %w", errUnconfirmed, err)
	}
	return nil
}
func pemText(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)

func readConfig(file string) (config, map[string]core.Route, error) {
	var c config
	raw, err := os.ReadFile(file)
	if err != nil {
		return c, nil, err
	}
	if err = json.Unmarshal(raw, &c); err != nil {
		return c, nil, err
	}
	hp, err := netip.ParseAddrPort(c.Address)
	if err != nil || !hp.Addr().Is4() || hp.Port() == 0 || hp.String() != c.Address || !hp.Addr().IsGlobalUnicast() || hp.Addr().IsPrivate() || len(c.Routes) == 0 || len(c.Routes) > 64 {
		return c, nil, errors.New("expected a public IPv4:port and 1..64 routes")
	}
	routes := map[string]core.Route{}
	seen := map[string]bool{}
	transports := map[string]bool{}
	network := netip.MustParsePrefix("10.253.240.0/22")
	for i := range c.Routes {
		r := &c.Routes[i]
		if !nameRE.MatchString(r.Gateway) || !nameRE.MatchString(r.ID) || r.Validate() != nil || r.ExitLocation == "" || network.Contains(r.Endpoint) || network.Contains(r.DNS) || network.Overlaps(r.Subnet) || !filepath.IsLocal(r.CAFile) {
			return c, nil, fmt.Errorf("invalid route %d", i)
		}
		if _, ok := routes[r.ID]; ok {
			return c, nil, errors.New("duplicate route ID")
		}
		// Different transports must never share the authorization feed.
		if ssh, exists := transports[r.Gateway]; exists && ssh != (r.SSH != nil) {
			return c, nil, errors.New("SSH requires a separate gateway")
		}
		transports[r.Gateway] = r.SSH != nil
		if r.SSH != nil {
			if r.SSH.User != access.SSHUser || r.SSH.GatewayPort != access.SSHGatewayPort {
				return c, nil, fmt.Errorf("route %s requires SSH user %s and gateway port %d", r.ID, access.SSHUser, access.SSHGatewayPort)
			}
			test := core.Identity{Settings: r.Settings, SSH: r.SSH.Profile(make([]byte, 32))}
			if test.Validate() != nil || r.Endpoint == hp.Addr() {
				return c, nil, errors.New("invalid or indirect SSH route")
			}
		}
		key := fmt.Sprint(r.Endpoint, ":", r.Port, "/", r.ServerName)
		if seen[key] {
			return c, nil, errors.New("duplicate route")
		}
		seen[key] = true
		data, err := os.ReadFile(filepath.Join(filepath.Dir(file), r.CAFile))
		if err != nil {
			return c, nil, err
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 || len(data) > 8192 {
			return c, nil, errors.New("expected one public gateway CA")
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !ca.IsCA {
			return c, nil, errors.New("invalid gateway CA")
		}
		routes[r.ID] = core.Route{Settings: r.Settings, CA: string(pemText("CERTIFICATE", ca.Raw)), SSH: r.SSH}
	}
	return c, routes, nil
}

func initialize(dir string, address netip.Addr) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, name := range []string{"enrollment", "devices"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		now := time.Now()
		c := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Betty " + name},
			NotBefore: now.Add(-time.Minute * 5), NotAfter: now.AddDate(10, 0, 0), BasicConstraintsValid: true,
			IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		if name == "enrollment" {
			c.IPAddresses = []net.IP{net.IP(address.AsSlice())}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
		if err != nil {
			return err
		}
		raw, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return err
		}
		if err = save(filepath.Join(dir, name+".key"), pemText("EC PRIVATE KEY", raw)); err != nil {
			return err
		}
		if err = save(filepath.Join(dir, name+".crt"), pemText("CERTIFICATE", der)); err != nil {
			return err
		}
	}
	for _, name := range []string{"admin.token", "gateway.seed"} {
		if err := save(filepath.Join(dir, name), []byte(token()+"\n")); err != nil {
			return err
		}
	}
	return save(filepath.Join(dir, "state.json"), []byte(`{"Users":{},"Invites":{},"Devices":{}}`))
}
func openAuthority(dir string, c config, routes map[string]core.Route) (*authority, error) {
	pair := func(name string) (tls.Certificate, error) {
		return tls.LoadX509KeyPair(filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"))
	}
	server, err := pair("enrollment")
	if err != nil {
		return nil, err
	}
	hp, err := netip.ParseAddrPort(c.Address)
	if err != nil || server.Leaf.VerifyHostname(hp.Addr().String()) != nil {
		return nil, errors.New("incorrect enrollment address")
	}
	issuer, err := pair("devices")
	if err != nil {
		return nil, err
	}
	key, ok := issuer.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("invalid issuer")
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer.Leaf)
	a := &authority{dir: dir, cfg: c, signer: key, ca: issuer.Leaf, roots: server.Leaf.Raw, routes: routes, gateways: map[string]gatewayInfo{}, syncDir: syncDirectory,
		tls: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, SessionTicketsDisabled: true}}
	secret, err := os.ReadFile(filepath.Join(dir, "admin.token"))
	if err != nil {
		return nil, err
	}
	a.admin = strings.TrimSpace(string(secret))
	seed, err := os.ReadFile(filepath.Join(dir, "gateway.seed"))
	if err != nil || len(a.admin) != 43 || len(seed) != 44 {
		return nil, errors.New("invalid server secrets")
	}
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || json.Unmarshal(data, &a.db) != nil || a.db.Users == nil || a.db.Devices == nil || a.db.Invites == nil {
		return nil, errors.New("invalid device database")
	}
	for _, r := range c.Routes {
		mac := hmac.New(sha256.New, seed)
		mac.Write([]byte(r.Gateway))
		secret := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if _, ok := a.gateways[secret]; ok {
			continue
		}
		transport := access.TransportTLS
		if r.SSH != nil {
			transport = access.TransportSSH
		}
		a.gateways[secret] = gatewayInfo{r.Gateway, transport}
		data, err = json.Marshal(access.Config{Gateway: r.Gateway, Transport: transport, Address: c.Address, Root: a.roots, ClientCA: a.ca.Raw, Token: secret})
		if err != nil {
			return nil, err
		}
		if err = save(filepath.Join(dir, "gateway-"+r.Gateway+".json"), data); err != nil {
			return nil, err
		}
	}
	return a, nil
}
func (a *authority) issue(key *ecdsa.PublicKey, now time.Time) (string, string, error) {
	if now.Before(a.ca.NotBefore) || !now.Before(a.ca.NotAfter) {
		return "", "", errors.New("issuer expired")
	}
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Betty device"}, NotBefore: now.Add(-time.Minute), NotAfter: a.ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.ca, key, a.signer)
	if err != nil {
		return "", "", err
	}
	return hash(der), string(pemText("CERTIFICATE", der)), nil
}
