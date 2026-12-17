package access

import (
	"context"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

type owner struct{ closed bool }

func (o *owner) Retire() { o.closed = true }
func TestLeaseIsolation(t *testing.T) {
	var r Registry[*owner]
	now := time.Now()
	a, b := [32]byte{1}, [32]byte{2}
	rows := []Grant{
		{Pin: hex.EncodeToString(a[:]), Slot: 1, User: "user", Until: now.Add(30 * time.Second)},
		{Pin: hex.EncodeToString(b[:]), Slot: 2, User: "other", Until: now.Add(3 * time.Hour)},
	}
	create := func(slot uint8, lim *rate.Limiter) *owner { return &owner{} }
	if err := r.Replace(rows, now, create); err != nil {
		t.Fatal(err)
	}
	x, ok := r.Lookup(a, now)
	y, ok2 := r.Lookup(b, now)
	if !ok || !ok2 || x == y {
		t.Fatal("session shared")
	}
	rows[1].Slot = 1
	if r.Replace(rows, now, create) == nil || x.closed || y.closed {
		t.Fatal("duplicate slot replaced working configuration")
	}
	r.Expire(now.Add(31 * time.Second))
	if !x.closed || y.closed {
		t.Fatal("wrong session expired")
	}
	r.Expire(now.Add(61 * time.Second))
	if !y.closed {
		t.Fatal("outage grace period exceeded")
	}
}
func TestRateCancellation(t *testing.T) {
	r := httptest.NewRequest("POST", "/packets", strings.NewReader("message"))
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	w := httptest.NewRecorder()
	out := Pace(w, r, rate.NewLimiter(1, 1))
	cancel()
	if n, err := out.Write([]byte("test")); n != 0 || err == nil {
		t.Fatal("write allowed")
	}
	if n, err := r.Body.Read(make([]byte, 16)); n != 0 || err == nil {
		t.Fatal("read allowed")
	}
}

func TestPaceDownloadOnly(t *testing.T) {
	r := httptest.NewRequest("POST", "/streams", strings.NewReader("message"))
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	w := httptest.NewRecorder()
	if PaceDownload(w, r, nil) != w {
		t.Fatal("disabled download limit wrapped writer")
	}
	out := PaceDownload(w, r, rate.NewLimiter(1, 1))
	cancel()
	if n, err := out.Write([]byte("test")); n != 0 || err == nil || w.Body.Len() != 0 {
		t.Fatal("write allowed after cancellation")
	}
	buf := make([]byte, 16)
	if n, err := r.Body.Read(buf); err != nil || string(buf[:n]) != "message" {
		t.Fatal("download limit affected upload")
	}
}
