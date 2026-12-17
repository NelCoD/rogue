// Package access handles device leases. The original owner pin and the
// gateway server key are independent of this optional registry.
package access

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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

type Config struct {
	Address  string
	Root     []byte
	ClientCA []byte
	Token    string
}
type Grant struct {
	Pin   string
	Slot  uint8
	User  string
	Mbps  int
	Until time.Time
}
type Feed struct {
	url, token string
	http       *http.Client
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
	return &Feed{"https://" + c.Address + "/v1/peers", c.Token, &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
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
	var grants []Grant
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if resp.StatusCode != 200 || err != nil || len(data) > 1<<20 || json.Unmarshal(data, &grants) != nil {
		return nil, errors.New("device list unavailable")
	}
	return grants, nil
}

type Owner interface{ Retire() }
type entry[T Owner] struct {
	value   T
	grant   Grant
	limiter *rate.Limiter
}
type Registry[T Owner] struct {
	update   sync.Mutex
	mu       sync.RWMutex
	entries  map[[32]byte]entry[T]
	deadline time.Time
}

func (r *Registry[T]) Lookup(hash [32]byte, now time.Time) (T, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.entries[hash]
	return v.value, ok && now.Before(r.deadline) && now.Before(v.grant.Until)
}

// Each device owns its own transport, request counters, TUN and conntrack
// prefix. Never reassign a slot before its previous owner's cleanup finishes.
func (r *Registry[T]) Replace(grants []Grant, now time.Time, create func(uint8, *rate.Limiter) T) error {
	r.update.Lock()
	defer r.update.Unlock()
	// Only Replace/Expire mutate maps. Lookups continue for unrelated peers
	// while the kernel drains a retired slot's TUN and conntrack entries.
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
		if old, ok := r.entries[h]; ok && old.grant.Slot == g.Slot && old.grant.User == g.User && old.grant.Mbps == g.Mbps {
			v.value, v.limiter = old.value, old.limiter
			limits[g.User] = old.limiter
			reuse[h] = true
		}
		next[h] = v
	}
	r.retire(func(h [32]byte, v entry[T]) bool { return !reuse[h] })
	for h, v := range next {
		g := v.grant
		if reuse[h] {
			continue
		}
		if g.Mbps > 0 && limits[g.User] == nil {
			limits[g.User] = rate.NewLimiter(rate.Limit(g.Mbps*125000), 64<<10)
		}
		v.limiter = limits[g.User]
		v.value = create(g.Slot, v.limiter)
		next[h] = v
	}
	r.mu.Lock()
	r.entries, r.deadline = next, now.Add(time.Minute)
	r.mu.Unlock()
	return nil
}
func (r *Registry[T]) retire(remove func([32]byte, entry[T]) bool) {
	var retired []T
	r.mu.Lock()
	for h, v := range r.entries {
		if remove(h, v) {
			delete(r.entries, h)
			retired = append(retired, v.value)
		}
	}
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, v := range retired {
		wg.Go(v.Retire)
	}
	wg.Wait()
}
func (r *Registry[T]) Expire(now time.Time) {
	r.update.Lock()
	defer r.update.Unlock()
	r.retire(func(h [32]byte, v entry[T]) bool { return !now.Before(r.deadline) || !now.Before(v.grant.Until) })
}

func (r *Registry[T]) Run(ctx context.Context, feed *Feed, create func(uint8, *rate.Limiter) T) {
	defer feed.http.CloseIdleConnections()
	defer r.Replace(nil, time.Now(), create)
	poll := time.NewTicker(5 * time.Second)
	defer poll.Stop()
	expire := time.NewTicker(time.Second)
	defer expire.Stop()
	for {
		rows, err := feed.Fetch(ctx)
		if err == nil {
			err = r.Replace(rows, time.Now(), create)
		}
		if err != nil && ctx.Err() == nil {
			println("device registry unavailable")
		}
		r.Expire(time.Now())
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				break wait
			case <-expire.C:
				r.Expire(time.Now())
			}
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
	n := 0
	for n < len(b) {
		size := min(len(b)-n, p.limit.Burst())
		if err := p.limit.WaitN(p.ctx, size); err != nil {
			return n, err
		}
		sent, err := p.ResponseWriter.Write(b[n : n+size])
		n += sent
		if err != nil {
			return n, err
		}
		if sent != size {
			return n, io.ErrShortWrite
		}
	}
	return n, nil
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
