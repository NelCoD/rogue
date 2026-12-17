package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const InvitePrefix = "betty://invite/v1/"

var ErrInvitation = errors.New("Приглашение недействительно, истекло или достигнут лимит устройств")
var ErrController = errors.New("Не удалось проверить сервер приглашений. Повторите попытку")
var ErrBundle = errors.New("Сервер вернул некорректные данные устройства")

// Enrollment is stored inside the local encrypted book only. The invitation
// token is discarded. Future refreshes require the device certificate.
type Enrollment struct {
	Address string
	Root    []byte
	Slot    uint8
	// A local digest lets re-import find the same device without storing the link.
	InviteDigest string `json:",omitempty"`
}
type Invitation struct {
	Enrollment
	Token string
}
type Route struct {
	Settings
	CA  string    `json:"ca"`
	SSH *SSHRoute `json:"ssh,omitempty"`
}

// SSHRoute is public metadata. The seed never crosses the enrollment link.
type SSHRoute struct {
	User        string `json:"user"`
	HostKey     []byte `json:"host_key"`
	GatewayPort uint16 `json:"gateway_port"`
}

func (r SSHRoute) Profile(seed []byte) *SSHProfile {
	return &SSHProfile{User: r.User, HostKey: r.HostKey, GatewayPort: r.GatewayPort, Seed: bytes.Clone(seed)}
}

const SSHKeyHeader = "Betty-SSH-Ed25519"

type Bundle struct {
	Routes      []Route
	Certificate string
	Slot        uint8
}

func ParseInvitation(text string) (*Invitation, error) {
	text = strings.TrimSpace(text)
	// Even Strict Base64 ignores CR/LF. Embedded line breaks would create
	// a second local digest for exactly the same invitation.
	if len(text) > 4096 || !strings.HasPrefix(text, InvitePrefix) || strings.ContainsAny(text, "\r\n") {
		return nil, ErrInvitation
	}
	parts := strings.Split(text[len(InvitePrefix):], "/")
	if len(parts) != 3 {
		return nil, ErrInvitation
	}
	addr, err := netip.ParseAddrPort(parts[0])
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsGlobalUnicast() || addr.Addr().IsPrivate() || addr.Port() == 0 || addr.String() != parts[0] {
		return nil, ErrInvitation
	}
	raw := base64.RawURLEncoding.Strict()
	token, err := raw.DecodeString(parts[2])
	if err != nil || len(token) != 32 || len(parts[2]) != 43 {
		return nil, ErrInvitation
	}
	root, err := raw.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvitation
	}
	crt, err := x509.ParseCertificate(root)
	if err != nil || crt.VerifyHostname(addr.Addr().String()) != nil || !crt.IsCA || crt.CheckSignatureFrom(crt) != nil {
		return nil, ErrInvitation
	}
	return &Invitation{Enrollment: Enrollment{Address: parts[0], Root: root}, Token: parts[2]}, nil
}

func NewDeviceKey() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func (inv Invitation) Redeem(ctx context.Context, key []byte) ([]Identity, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, ErrBundle
	}
	defer clear(block.Bytes)
	k, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrBundle
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		return nil, err
	}
	return inv.fetch(ctx, key, nil, inv.Token, csr)
}

func (id *Identity) Refresh(ctx context.Context) ([]Identity, error) {
	if id.Registration == nil {
		return nil, ErrBundle
	}
	return id.Registration.fetch(ctx, id.PrivateKey, id.Certificate, "", nil)
}

func (e Enrollment) fetch(ctx context.Context, key, certificate []byte, token string, csr []byte) ([]Identity, error) {
	root, err := x509.ParseCertificate(e.Root)
	if err != nil {
		return nil, ErrBundle
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	path := "/v1/enroll"
	if len(certificate) > 0 {
		pair, err := tls.X509KeyPair(certificate, key)
		if err != nil {
			return nil, ErrBundle
		}
		cfg.Certificates = []tls.Certificate{pair}
		path = "/v1/routes"
	}
	tr := &http.Transport{TLSClientConfig: cfg, MaxResponseHeaderBytes: 8192, DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+e.Address+path, bytes.NewReader(csr))
	if err != nil {
		return nil, ErrInvitation
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// Scope the SSH credential to this controller and installation. This
	// also lets a pre-SSH installation upgrade on its first mTLS refresh.
	seed, err := hkdf.Key(sha256.New, key, e.Root, "Betty SSH device v1", ed25519.SeedSize)
	if err != nil {
		return nil, ErrBundle
	}
	defer clear(seed)
	signingKey := ed25519.NewKeyFromSeed(seed)
	req.Header.Set(SSHKeyHeader, base64.StdEncoding.EncodeToString(signingKey.Public().(ed25519.PublicKey)))
	clear(signingKey)
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrController
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		if len(certificate) > 0 {
			return nil, errors.New("Доступ устройства отозван или истёк")
		}
		return nil, ErrInvitation
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrController
	}
	var bundle Bundle
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &bundle) != nil {
		return nil, ErrBundle
	}
	if bundle.Slot == 0 || len(bundle.Routes) < 1 || len(bundle.Routes) > 64 || len(bundle.Certificate) > 65536 {
		return nil, ErrBundle
	}
	if len(certificate) > 0 && (!bytes.Equal(certificate, []byte(bundle.Certificate)) || e.Slot != bundle.Slot) {
		return nil, ErrBundle
	}
	e.Slot = bundle.Slot
	pair, err := tls.X509KeyPair([]byte(bundle.Certificate), key)
	if err != nil {
		return nil, ErrBundle
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, ErrBundle
	}
	var result []Identity
	seen := map[string]bool{}
	for _, r := range bundle.Routes {
		if r.Validate() != nil || len(r.CA) > 65536 || r.TunnelConflict(e.Slot) {
			return nil, ErrBundle
		}
		id := Identity{Settings: r.Settings, CA: []byte(r.CA), Certificate: []byte(bundle.Certificate), PrivateKey: bytes.Clone(key), Registration: &e}
		if r.SSH != nil {
			id.SSH = r.SSH.Profile(seed)
			if id.Validate() != nil {
				id.ClearKeys()
				return nil, ErrBundle
			}
		}
		if _, err := ClientTLS(id.ServerName, id.CA, id.Certificate, key); err != nil || seen[id.ID()] {
			return nil, ErrBundle
		}
		result = append(result, id)
		seen[id.ID()] = true
	}
	return result, nil
}

// DeviceKey identifies a managed installation, independently of its route.
func (id *Identity) DeviceKey() [32]byte { return sha256.Sum256(id.Certificate) }

func Tunnel(slot uint8) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 253, 240 + slot/64, 2 + 4*(slot%64)}), 30)
}
func (p Settings) TunnelConflict(slot uint8) bool {
	subnet := Tunnel(slot).Masked()
	return subnet.Contains(p.Endpoint) || subnet.Contains(p.DNS) || subnet.Overlaps(p.Subnet)
}
func (id *Identity) Tunnel() netip.Prefix {
	if id.Registration == nil {
		return Device
	}
	return Tunnel(id.Registration.Slot)
}
