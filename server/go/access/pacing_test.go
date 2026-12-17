package access

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
)

func TestWritePacedNestedLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := httptest.NewRequest("POST", "/streams", nil)
		rec := httptest.NewRecorder()
		limit := rate.NewLimiter(125000, 64<<10)
		// 255 other streams have reserved a full response frame each.
		for range 255 {
			limit.ReserveN(time.Now(), 16<<10)
		}
		w := Pace(rec, r, limit)
		w = PaceDownload(w, r, rate.NewLimiter(50*125000, 64<<10))
		start := time.Now()
		n, waited, err := WritePaced(w, make([]byte, 16<<10), func(raw http.ResponseWriter, b []byte) (int, error) {
			if raw != rec || time.Since(start) <= 30*time.Second {
				t.Fatal("writer invoked before both limits were charged")
			}
			time.Sleep(time.Second)
			return raw.Write(b)
		})
		if err != nil || n != 16<<10 || rec.Body.Len() != n || waited != time.Since(start)-time.Second {
			t.Fatalf("bytes=%d wait=%v err=%v", n, waited, err)
		}
	})
}

func TestCancelDuringWritePacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := httptest.NewRequestWithContext(ctx, "POST", "/streams", nil)
		rec := httptest.NewRecorder()
		w := Pace(rec, r, rate.NewLimiter(1, 2))
		time.AfterFunc(250*time.Millisecond, cancel)
		n, waited, err := WritePaced(w, []byte("abcd"), http.ResponseWriter.Write)
		if n != 2 || rec.Body.String() != "ab" || waited != 250*time.Millisecond || !errors.Is(err, context.Canceled) {
			t.Fatalf("partial send: bytes=%d wait=%v err=%v", n, waited, err)
		}
	})
}

func TestPacingRejectsShortWrites(t *testing.T) {
	r := httptest.NewRequest("POST", "/streams", nil)
	w := PaceDownload(httptest.NewRecorder(), r, rate.NewLimiter(10, 2))
	n, _, err := WritePaced(w, []byte("ab"), func(http.ResponseWriter, []byte) (int, error) {
		return 1, nil
	})
	if n != 1 || err != io.ErrShortWrite {
		t.Fatal(n, err)
	}
}

func TestSSHDownloadLimitDirections(t *testing.T) {
	const burst, perSecond = 64 << 10, 50 * 125000
	data := bytes.Repeat([]byte{0xa5}, 1<<20)
	for _, mode := range []string{"download", "upload", "duplex"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := httptest.NewRequest("POST", "/streams", bytes.NewReader(data))
				rec := httptest.NewRecorder()
				w := PaceDownload(rec, r, rate.NewLimiter(perSecond, burst))
				start := time.Now()
				type upload struct {
					elapsed time.Duration
					ok      bool
				}
				done := make(chan upload, 1)
				if mode != "download" {
					go func() {
						got, err := io.ReadAll(r.Body)
						done <- upload{time.Since(start), err == nil && bytes.Equal(got, data)}
					}()
				}
				if mode != "upload" {
					n, waited, err := WritePaced(w, data, http.ResponseWriter.Write)
					want := time.Duration(len(data)-burst) * time.Second / perSecond
					if err != nil || n != len(data) || !bytes.Equal(rec.Body.Bytes(), data) ||
						waited < want-time.Microsecond || waited > want+time.Microsecond {
						t.Fatalf("download: bytes=%d wait=%v want=%v err=%v", n, waited, want, err)
					}
				}
				if mode != "download" {
					if got := <-done; !got.ok || got.elapsed != 0 {
						t.Fatalf("upload consumed download tokens: %+v", got)
					}
				}
			})
		})
	}
}
