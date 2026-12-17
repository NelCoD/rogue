package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Settings struct {
	Endpoint   netip.Addr   `json:"endpoint"`
	Port       uint16       `json:"port"`
	ServerName string       `json:"server_name"`
	Subnet     netip.Prefix `json:"test_subnet"`
	DNS        netip.Addr   `json:"dns"`
	// Display metadata only. The gateway may be a relay in a different country.
	ExitLocation string `json:"exit_location,omitempty"`
	RouteHint    string `json:"route_hint,omitempty"`
}

type importProfile struct {
	Settings
	SSH *SSHProfile `json:"ssh,omitempty"`
	// Old JSON profiles may specify either value. UDP is always separate.
	LegacySeparateUDP bool   `json:"separate_udp,omitempty"`
	CA                string `json:"ca"`
	Certificate       string `json:"certificate"`
	Key               string `json:"key"`
}

type Identity struct {
	Settings
	SSH          *SSHProfile `json:"ssh,omitempty"`
	Registration *Enrollment `json:"registration,omitempty"`
	CA           []byte
	Certificate  []byte
	PrivateKey   []byte
}

// For SSH the public Endpoint/Port is the physical SSH socket, which is
// also the sole service exception in Windows. The inner TLS name is unchanged.
type SSHProfile struct {
	User        string
	HostKey     []byte // Ed25519 public key, raw 32 bytes
	Seed        []byte // separate Ed25519 device key seed
	GatewayPort uint16
}

var sshUser = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")

func (id *Identity) Validate() error {
	if p := id.SSH; p != nil && (id.Registration != nil || !sshUser.MatchString(p.User) || p.User == "root" ||
		len(p.HostKey) != 32 || len(p.Seed) != 32 || p.GatewayPort == 0 || id.Port == 0 || id.Port == p.GatewayPort) {
		return ErrInvalidProfile
	}
	return id.Settings.Validate()
}

func (id *Identity) ClearKeys() {
	clear(id.PrivateKey)
	if id.SSH != nil {
		clear(id.SSH.Seed)
	}
}

// Labels are visible in the profile list and deletion dialog. Keep them short
// and single-line, without control characters, hostnames or URLs.
func validProfileLabel(s string) bool {
	if s == "" {
		return true
	}
	if utf8.RuneCountInString(s) > 48 {
		return false
	}
	hasLetter := false
	for _, r := range s {
		if unicode.IsLetter(r) {
			hasLetter = true
		} else if !unicode.IsMark(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" -'’(),", r) {
			return false
		}
	}
	return hasLetter
}

func (p *Settings) Validate() error {
	p.ExitLocation = strings.TrimSpace(p.ExitLocation)
	p.RouteHint = strings.TrimSpace(p.RouteHint)
	if !validProfileLabel(p.ExitLocation) || !validProfileLabel(p.RouteHint) {
		return errors.New("invalid exit_location or route_hint")
	}
	tun := Device.Masked()
	if !p.Endpoint.Is4() || !p.Endpoint.IsGlobalUnicast() || tun.Contains(p.Endpoint) {
		return errors.New("endpoint must be a unicast IPv4 address outside tunnel link")
	}
	if p.Port == 0 {
		p.Port = 4433
	}
	if p.ServerName == "" {
		p.ServerName = p.Endpoint.String()
	}
	if !p.Subnet.Addr().Is4() || p.Subnet != p.Subnet.Masked() || p.Subnet.Contains(p.Endpoint) || p.Subnet.Overlaps(tun) {
		return errors.New("test_subnet must be an IPv4 network excluding the endpoint and tunnel link")
	}
	if !p.DNS.Is4() || !p.DNS.IsGlobalUnicast() || p.Endpoint == p.DNS || tun.Contains(p.DNS) {
		return errors.New("dns must be a unicast IPv4 resolver reachable via the gateway")
	}
	return nil
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if len(b) > 65536 {
		return nil, errors.New("profile input exceeds 64 KiB")
	}
	return b, err
}

func LoadImport(path string) (*Identity, error) {
	b, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	var p importProfile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, errors.New("invalid profile JSON")
	}
	if p.SSH != nil {
		return nil, errors.New("use the dedicated SSH profile importer")
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("unexpected data after profile")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	id := Identity{Settings: p.Settings}
	for _, input := range []struct {
		file string
		dest *[]byte
	}{{p.CA, &id.CA}, {p.Certificate, &id.Certificate}, {p.Key, &id.PrivateKey}} {
		if !filepath.IsLocal(input.file) {
			return nil, errors.New("credential files must be relative to profile directory")
		}
		*input.dest, err = readSmall(filepath.Join(filepath.Dir(path), input.file))
		if err != nil {
			return nil, errors.New("cannot read profile credential file")
		}
	}
	if _, err := ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey); err != nil {
		clear(id.PrivateKey)
		return nil, err
	}
	return &id, nil
}

// CIDR siblings along the endpoint's path cover all IPv4 except that /32.
// Its pre-existing route (including on-link, DHCP or VPN routes) stays in effect.
func FullRoutes(endpoint netip.Addr) []netip.Prefix {
	var routes []netip.Prefix
	for bit := 0; bit < 32; bit++ {
		a := endpoint.As4()
		a[bit/8] ^= 0x80 >> (bit % 8)
		routes = append(routes, netip.PrefixFrom(netip.AddrFrom4(a), bit+1).Masked())
	}
	return routes
}
