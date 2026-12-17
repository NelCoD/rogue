// Package access handles device leases. The original owner pin and the
// gateway server key are independent of this optional registry.
package access

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// The v1 grants array is also read by older gateways. Bind the response to
// the expected route using authenticated HTTP headers, even for an empty list.
const (
	TransportTLS    = "tls"
	TransportSSH    = "ssh"
	GatewayHeader   = "Betty-Gateway"
	TransportHeader = "Betty-Transport"
	SSHUser         = "betty-tunnel"
	SSHGatewayPort  = 14433
)

var errWrongFeed = errors.New("gateway identity or transport mismatch")

type Config struct {
	Gateway   string
	Transport string
	Address   string
	Root      []byte
	ClientCA  []byte
	Token     string
}
type Grant struct {
	Pin    string
	SSHKey string `json:",omitempty"`
	Slot   uint8
	User   string
	Mbps   int
	Until  time.Time
}
type Feed struct {
	url, token         string
	gateway, transport string
	http               *http.Client
}

// CheckMode also handles installations with only the original owner pin.
func (f *Feed) CheckMode(flag string, owner bool) error {
	switch flag {
	case "", "0":
		if f != nil && f.transport != TransportTLS {
			return errWrongFeed
		}
	case "1":
		if f == nil || f.transport != TransportSSH || owner {
			return errors.New("managed SSH requires a dedicated SSH registry and no owner pin")
		}
	default:
		return errors.New("invalid BETTY_SSH_GATEWAY setting")
	}
	return nil
}

func Load(path string, pool *x509.CertPool) (*Feed, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if json.Unmarshal(data, &c) != nil {
		return nil, errors.New("invalid registration settings")
	}
	return NewFeed(c, pool)
}
func NewFeed(c Config, pool *x509.CertPool) (*Feed, error) {
	if c.Gateway == "" || (c.Transport != TransportTLS && c.Transport != TransportSSH) {
		return nil, errors.New("missing or invalid gateway identity, refresh the registration file")
	}
	root, err := x509.ParseCertificate(c.Root)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(c.ClientCA)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(c.Address)
	if err != nil || !addr.Addr().Is4() || addr.Port() == 0 || root.VerifyHostname(addr.Addr().String()) != nil || !ca.IsCA || len(c.Token) != 43 {
		return nil, errors.New("invalid control service")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	pool.AddCert(ca)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Feed{url: "https://" + c.Address + "/v1/peers", token: c.Token,
		gateway: c.Gateway, transport: c.Transport, http: client}, nil
}
func (f *Feed) Fetch(ctx context.Context) ([]Grant, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", f.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK && (resp.Header.Get(GatewayHeader) != f.gateway ||
		resp.Header.Get(TransportHeader) != f.transport) {
		return nil, errWrongFeed
	}
	var grants []Grant
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if resp.StatusCode != 200 || err != nil || len(data) > 1<<20 || json.Unmarshal(data, &grants) != nil {
		return nil, errors.New("device list unavailable")
	}
	for _, grant := range grants {
		if f.transport == TransportSSH {
			key, err := base64.StdEncoding.Strict().DecodeString(grant.SSHKey)
			if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != grant.SSHKey {
				return nil, errWrongFeed
			}
		} else if grant.SSHKey != "" {
			return nil, errWrongFeed
		}
	}
	return grants, nil
}

type Owner interface{ Retire() }
type entry[T Owner] struct {
	value   T
	grant   Grant
	limiter *rate.Limiter
	start   func() T // delayed while this slot's previous owner drains
}
type Registry[T Owner] struct {
	mu       sync.RWMutex
	entries  map[[32]byte]entry[T]
	deadline time.Time
	draining map[uint8]chan struct{}
	timer    *time.Timer
}

func (r *Registry[T]) Lookup(hash [32]byte, now time.Time) (T, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.entries[hash]
	return v.value, ok && v.start == nil && now.Before(r.deadline) && now.Before(v.grant.Until)
}

// Synchronous one-shot update. The continuous polling loop does not wait for
// the OS to release retired slots between two snapshots.
func (r *Registry[T]) Replace(grants []Grant, now time.Time, create func(uint8, *rate.Limiter) T) error {
	if err := r.replace(grants, now, create); err != nil {
		return err
	}
	r.waitDrains()
	return nil
}

func (r *Registry[T]) replace(grants []Grant, now time.Time, create func(uint8, *rate.Limiter) T) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := map[[32]byte]entry[T]{}
	used := map[uint8]bool{}
	rates := map[string]int{}
	limits := map[string]*rate.Limiter{}
	reuse := map[[32]byte]bool{}
	for _, g := range grants {
		pin, err := hex.DecodeString(g.Pin)
		if err != nil || len(pin) != sha256.Size || g.Slot == 0 || used[g.Slot] || g.User == "" || g.Mbps < 0 || g.Mbps > 10000 {
			return errors.New("invalid grant")
		}
		h := [32]byte(pin)
		if _, ok := next[h]; ok {
			return errors.New("duplicate device")
		}
		if limit, ok := rates[g.User]; ok && limit != g.Mbps {
			return errors.New("inconsistent rate")
		}
		used[g.Slot], rates[g.User] = true, g.Mbps
		if !now.Before(g.Until) {
			continue
		}
		v := entry[T]{grant: g}
		if old, ok := r.entries[h]; ok && now.Before(r.deadline) && now.Before(old.grant.Until) &&
			old.grant.Slot == g.Slot && old.grant.User == g.User && old.grant.Mbps == g.Mbps {
			v.value, v.limiter, v.start = old.value, old.limiter, old.start
			limits[g.User] = old.limiter
			reuse[h] = true
		}
		next[h] = v
	}
	for h, old := range r.entries {
		if !reuse[h] {
			r.retireLocked(old)
		}
	}
	for h, v := range next {
		g := v.grant
		if reuse[h] {
			continue
		}
		if g.Mbps > 0 && limits[g.User] == nil {
			limits[g.User] = rate.NewLimiter(rate.Limit(g.Mbps*125000), 64<<10)
		}
		v.limiter = limits[g.User]
		if r.draining[g.Slot] == nil {
			v.value = create(g.Slot, v.limiter)
		} else {
			limiter := v.limiter
			v.start = func() T { return create(g.Slot, limiter) }
		}
		next[h] = v
	}
	r.entries, r.deadline = next, now.Add(time.Minute)
	r.scheduleLocked()
	return nil
}

// Only the draining slot is unavailable. A newer snapshot can change or
// revoke its proposed successor before conntrack and TUN cleanup completes.
func (r *Registry[T]) retireLocked(old entry[T]) {
	if old.start != nil {
		return
	}
	if r.draining == nil {
		r.draining = make(map[uint8]chan struct{})
	}
	slot := old.grant.Slot
	done := make(chan struct{})
	r.draining[slot] = done
	go func() {
		old.value.Retire()
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.draining, slot)
		defer close(done)
		for h, v := range r.entries {
			if v.grant.Slot == slot && v.start != nil {
				now := time.Now()
				if now.Before(r.deadline) && now.Before(v.grant.Until) {
					v.value, v.start = v.start(), nil
					r.entries[h] = v
				} else {
					delete(r.entries, h)
				}
				return
			}
		}
	}()
}

func (r *Registry[T]) waitDrains() {
	r.mu.RLock()
	var pending []chan struct{}
	for _, done := range r.draining {
		pending = append(pending, done)
	}
	r.mu.RUnlock()
	for _, done := range pending {
		<-done
	}
}

func (r *Registry[T]) Expire(now time.Time) {
	r.expire(now)
	r.waitDrains()
}

func (r *Registry[T]) expire(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for h, v := range r.entries {
		if !now.Before(r.deadline) || !now.Before(v.grant.Until) {
			delete(r.entries, h)
			r.retireLocked(v)
		}
	}
	r.scheduleLocked()
}

// One timer covers both the snapshot TTL and the nearest device deadline.
// All callbacks recheck the current snapshot, including after a timer reset.
func (r *Registry[T]) scheduleLocked() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if len(r.entries) == 0 {
		return
	}
	next := r.deadline
	for _, v := range r.entries {
		if v.grant.Until.Before(next) {
			next = v.grant.Until
		}
	}
	r.timer = time.AfterFunc(time.Until(next), func() { r.expire(time.Now()) })
}

func (r *Registry[T]) Run(ctx context.Context, feed *Feed, create func(uint8, *rate.Limiter) T) {
	defer feed.http.CloseIdleConnections()
	defer func() { r.Replace(nil, time.Now(), create) }()
	poll := time.NewTicker(5 * time.Second)
	defer poll.Stop()
	for {
		rows, err := feed.Fetch(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = r.replace(rows, time.Now(), create)
		} else if errors.Is(err, errWrongFeed) {
			// A positive identity mismatch is not a transient network outage.
			r.replace(nil, time.Now(), create)
		}
		if err != nil && ctx.Err() == nil {
			println("device registry unavailable")
		}
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
		}
	}
}

// Charge both directions and all HTTP/2 streams to the same user bucket.
type pacedBody struct {
	io.ReadCloser
	ctx   context.Context
	limit *rate.Limiter
}

func (p pacedBody) Read(buf []byte) (int, error) {
	n, err := p.ReadCloser.Read(buf[:min(len(buf), p.limit.Burst())])
	if n > 0 {
		if e := p.limit.WaitN(p.ctx, n); e != nil {
			return 0, e
		}
	}
	return n, err
}

type pacedWriter struct {
	http.ResponseWriter
	ctx   context.Context
	limit *rate.Limiter
}

func (p pacedWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

func (p pacedWriter) Write(b []byte) (int, error) {
	n, _, err := WritePaced(p, b, http.ResponseWriter.Write)
	return n, err
}

// WritePaced charges every configured bucket before handing a chunk to send.
// The final writer can arm a deadline for the actual I/O, even when both the
// per-user and per-device limits apply. Keep all writes on the caller's goroutine.
func WritePaced(w http.ResponseWriter, b []byte, send func(http.ResponseWriter, []byte) (int, error)) (int, time.Duration, error) {
	p, paced := w.(pacedWriter)
	if !paced {
		n, err := send(w, b)
		return n, 0, err
	}
	var n int
	var waited time.Duration
	for n < len(b) {
		size := min(len(b)-n, p.limit.Burst())
		if size == 0 {
			return n, waited, errors.New("empty rate limiter burst")
		}
		start := time.Now()
		err := p.limit.WaitN(p.ctx, size)
		waited += time.Since(start)
		if err != nil {
			return n, waited, err
		}
		sent, inner, err := WritePaced(p.ResponseWriter, b[n:n+size], send)
		waited += inner
		n += sent
		if err != nil {
			return n, waited, err
		}
		if sent != size {
			return n, waited, io.ErrShortWrite
		}
	}
	return n, waited, nil
}

func Pace(w http.ResponseWriter, r *http.Request, lim *rate.Limiter) http.ResponseWriter {
	if lim == nil {
		return w
	}
	r.Body = pacedBody{r.Body, r.Context(), lim}
	return PaceDownload(w, r, lim)
}

// PaceDownload applies only to responses on the supplied stream.
func PaceDownload(w http.ResponseWriter, r *http.Request, lim *rate.Limiter) http.ResponseWriter {
	if lim == nil {
		return w
	}
	return pacedWriter{w, r.Context(), lim}
}
