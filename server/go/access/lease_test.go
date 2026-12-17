package access

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func grantFor(id, slot byte, until time.Time) Grant {
	h := [32]byte{id}
	return Grant{Pin: hex.EncodeToString(h[:]), Slot: slot, User: "u", Until: until}
}

func response(t *testing.T, gateway, transport string, grants []Grant) *http.Response {
	t.Helper()
	data, err := json.Marshal(grants)
	if err != nil {
		t.Fatal(err)
	}
	h := make(http.Header)
	h.Set(GatewayHeader, gateway)
	h.Set(TransportHeader, transport)
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(string(data)))}
}

func TestFeedModeAndSnapshotIdentity(t *testing.T) {
	var absent *Feed
	tls := &Feed{gateway: "de", transport: TransportTLS}
	ssh := &Feed{gateway: "ssh-de", transport: TransportSSH}
	if absent.CheckMode("", true) != nil || tls.CheckMode("0", true) != nil || ssh.CheckMode("1", false) != nil {
		t.Fatal("expected a valid mode")
	}
	if absent.CheckMode("1", false) == nil || ssh.CheckMode("", false) == nil ||
		ssh.CheckMode("1", true) == nil || tls.CheckMode("1", false) == nil || tls.CheckMode("invalid", false) == nil {
		t.Fatal("accepted inconsistent mode")
	}
	for _, tc := range []struct {
		gateway, transport string
		rows               []Grant
	}{
		{"", "", nil},
		{"de", TransportSSH, nil},
		{"ssh-de", TransportTLS, []Grant{}},
		{"ssh-de", TransportSSH, []Grant{{SSHKey: "bad"}}},
		{"ssh-de", TransportSSH, []Grant{{}}},
	} {
		ssh.url = "https://panel.invalid/v1/peers"
		ssh.http = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return response(t, tc.gateway, tc.transport, tc.rows), nil
		})}
		if _, err := ssh.Fetch(t.Context()); !errors.Is(err, errWrongFeed) {
			t.Fatalf("unexpected result for %v: %v", tc, err)
		}
	}
}

func TestFeedMismatchImmediatelyRetiresCurrentSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r Registry[*slowOwner]
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		now := time.Now()
		feed := &Feed{gateway: "de", transport: TransportTLS, url: "https://panel.invalid/v1/peers",
			http: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				if time.Since(now) < 5*time.Second {
					return response(t, "de", TransportTLS, []Grant{grantFor(1, 1, now.Add(time.Hour))}), nil
				}
				return response(t, "de", TransportSSH, nil), nil
			})}}
		go r.Run(ctx, feed, func(uint8, *rate.Limiter) *slowOwner { return &slowOwner{} })
		synctest.Wait()
		x, ok := r.Lookup([32]byte{1}, now)
		if !ok {
			t.Fatal("first snapshot not applied")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if !x.closed.Load() {
			t.Fatal("mismatched feed given the network outage grace period")
		}
		cancel()
		synctest.Wait()
	})
}

// Virtual time keeps the outage deterministic even under the race detector.
func TestLeasesExpireDuringBlockedFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r Registry[*slowOwner]
		now := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := true
		feed := &Feed{gateway: "de", transport: TransportTLS, url: "https://panel.invalid/v1/peers",
			http: &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
				if first {
					first = false
					return response(t, "de", TransportTLS, []Grant{
						grantFor(1, 1, now.Add(6*time.Second)), grantFor(2, 2, now.Add(time.Hour)),
					}), nil
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			})}}
		go r.Run(ctx, feed, func(uint8, *rate.Limiter) *slowOwner { return &slowOwner{} })
		synctest.Wait()
		x, ok := r.Lookup([32]byte{1}, now)
		y, other := r.Lookup([32]byte{2}, now)
		if !ok || !other {
			t.Fatal("first snapshot not applied")
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if !x.closed.Load() || y.closed.Load() {
			t.Fatal("individual lease missed while waiting for panel")
		}
		time.Sleep(54 * time.Second)
		synctest.Wait()
		if !y.closed.Load() {
			t.Fatal("snapshot lifetime was extended by a blocked request")
		}
		cancel()
		synctest.Wait()
	})
}

type slowOwner struct {
	block  chan struct{}
	closed atomic.Bool
}

func (o *slowOwner) Retire() {
	if o.block != nil {
		<-o.block
	}
	o.closed.Store(true)
}

func TestDrainingNeverBlocksOtherLeasesOrResurrectsStaleGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		var r Registry[*slowOwner]
		var owners []*slowOwner
		create := func(uint8, *rate.Limiter) *slowOwner {
			v := &slowOwner{}
			owners = append(owners, v)
			return v
		}
		rows := []Grant{grantFor(1, 1, now.Add(time.Hour)), grantFor(2, 2, now.Add(time.Second))}
		if err := r.Replace(rows, now, create); err != nil {
			t.Fatal(err)
		}
		first, _ := r.Lookup([32]byte{1}, now)
		second, _ := r.Lookup([32]byte{2}, now)
		first.block = make(chan struct{})
		for _, id := range []byte{3, 4} {
			rows[0] = grantFor(id, 1, now.Add(time.Hour))
			if err := r.replace(rows, now, create); err != nil {
				t.Fatal(err)
			}
			if _, ok := r.Lookup([32]byte{id}, now); ok || len(owners) != 2 {
				t.Fatal("reassigned slot before cleanup")
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if first.closed.Load() || !second.closed.Load() {
			t.Fatal("another device's retirement blocked expiration")
		}
		close(first.block)
		synctest.Wait()
		_, stale := r.Lookup([32]byte{3}, time.Now())
		last, ok := r.Lookup([32]byte{4}, time.Now())
		if stale || !ok || len(owners) != 3 || last != owners[2] {
			t.Fatal("did not apply the most recent successor")
		}
		if err := r.Replace(nil, time.Now(), create); err != nil || !last.closed.Load() {
			t.Fatal("shutdown left live owners")
		}
	})
}
