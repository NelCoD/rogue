package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"time"

	"rogue.local/journal"

	"rogue.local/core"
)

const (
	geoInterval    = 72 * time.Hour
	releaseURL     = "https://api.github.com/repos/sapics/ip-location-db/releases/tags/latest"
	csvURL         = "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-country-ipv4.csv"
	embeddedSource = "sha256:939069c666b51088e3dcc5d5859cf553bd3066d6ef425c1fa36b96abb14eaa62"
)

type geoSnapshot struct {
	Checked time.Time
	Source  string
	Ranges  []byte
	Digest  [32]byte
}

func (s *installation) snapshot() geoSnapshot {
	var g geoSnapshot
	data, err := os.ReadFile(s.path("geo.json"))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &g) != nil || len(g.Ranges)%8 != 0 || len(g.Ranges) < 8*5000 || sha256.Sum256(g.Ranges) != g.Digest {
		return geoSnapshot{}
	}
	return g
}

func (s *installation) directPlan(p core.Settings) (*directPlan, error) {
	if g := s.snapshot(); len(g.Ranges) > 0 {
		if plan, err := planRanges(g.Ranges, p); err == nil {
			return plan, nil
		}
	}
	return loadDirectPlan(countryData, p)
}

func countryRanges(raw []byte) ([]byte, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = 3
	r.ReuseRecord = true
	var data []byte
	var prev uint32
	var total uint64
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if row[2] != "RU" {
			continue
		}
		first, e1 := netip.ParseAddr(row[0])
		last, e2 := netip.ParseAddr(row[1])
		if e1 != nil || e2 != nil || !first.Is4() || !last.Is4() || !first.IsGlobalUnicast() || !last.IsGlobalUnicast() || first.IsPrivate() || last.IsPrivate() {
			return nil, errors.New("invalid country addresses")
		}
		a, b := ipv4Number(first), ipv4Number(last)
		if a <= prev || b < a || b >= 0xe0000000 || b-a >= 1<<24 {
			return nil, errors.New("invalid country interval")
		}
		if len(data) > 0 && prev+1 == a {
			binary.BigEndian.PutUint32(data[len(data)-4:], b)
		} else {
			data = binary.BigEndian.AppendUint32(data, a)
			data = binary.BigEndian.AppendUint32(data, b)
		}
		total += uint64(b-a) + 1
		prev = b
	}
	// Do not install a truncated or unexpectedly broad exemption list.
	if len(data) < 5000*8 || len(data) > 30000*8 || total < 20_000_000 || total > 80_000_000 {
		return nil, errors.New("unexpected country coverage")
	}
	return data, nil
}

func fetchGeo(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "betty-geo/1")
	client := http.Client{Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Scheme != "https" || req.URL.Hostname() != "release-assets.githubusercontent.com" {
			return errors.New("unexpected country data redirect")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("country update HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("oversized country data")
	}
	return data, err
}

func (s *installation) updateGeo(ctx context.Context, g geoSnapshot, get func(context.Context, string, int64) ([]byte, error)) error {
	manifest, err := get(ctx, releaseURL, 2<<20)
	if err != nil {
		return err
	}
	var release struct {
		Assets []struct {
			Name, Digest string
			Size         int64
		}
	}
	if err = json.Unmarshal(manifest, &release); err != nil {
		return err
	}
	for _, asset := range release.Assets {
		if asset.Name != "dbip-country-ipv4.csv" || asset.Size <= 0 || asset.Size > 32<<20 || len(asset.Digest) != 71 {
			continue
		}
		switch asset.Digest {
		case g.Source:
		case embeddedSource:
			if !validEmbedded(countryData) {
				return errors.New("invalid embedded RU snapshot")
			}
			g.Ranges = countryData
		default:
			raw, err := get(ctx, csvURL, asset.Size)
			if err != nil {
				return err
			}
			if int64(len(raw)) != asset.Size || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != asset.Digest {
				return errors.New("country checksum mismatch")
			}
			g.Ranges, err = countryRanges(raw)
			if err != nil {
				return err
			}
		}
		g.Checked, g.Source, g.Digest = time.Now().UTC(), asset.Digest, sha256.Sum256(g.Ranges)
		data, err := json.Marshal(g)
		if err != nil {
			return err
		}
		return atomicWrite(s.path("geo.json"), data)
	}
	return errors.New("country data missing")
}

func (s *installation) maintenance(ctx context.Context) {
	for ctx.Err() == nil {
		journal.PruneClient(s.path("logs"))
		s.prunePending()
		g := s.snapshot()
		delay := time.Hour
		if due := time.Until(g.Checked.Add(geoInterval)); due <= 0 || due > geoInterval {
			// A failed refresh keeps the last snapshot and is retried at the next tick.
			_ = s.updateGeo(ctx, g, fetchGeo)
		} else if due < delay {
			delay = due
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
