package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFlowParallelConnection(t *testing.T) {
	type arrival struct{ remote, proof, expected string }
	arrivals := make(chan arrival, 3)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.URL.Path != "/streams" || r.Header.Get("X-Destination") != resourceTCP {
			w.WriteHeader(400)
			return
		}
		key, e := r.TLS.ExportKeyingMaterial("EXPORTER-Rogue-flow-v1", nil, 32)
		if e != nil {
			t.Error(e)
			w.WriteHeader(500)
			return
		}
		arrivals <- arrival{r.RemoteAddr, r.Header.Get("Authorization"), "Bearer " + base64.RawURLEncoding.EncodeToString(key)}
		io.Copy(w, r.Body)
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	h := newWebTunnel(strings.TrimPrefix(s.URL, "https://"), s.Client().Transport.(*http.Transport).TLSClientConfig)
	h.readLimit = 16384
	defer h.transport.CloseIdleConnections()
	for i := range 3 {
		lane := h
		if i > 0 {
			lane = h.parallel
		}
		res, err := lane.open(ctx, "/streams", strings.NewReader("loopback"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || string(b) != "loopback" {
			t.Fatal("echo", err)
		}
		if i == 0 {
			if err = h.enableParallel(res.TLS); err != nil {
				t.Fatal(err)
			}
			defer h.parallel.transport.CloseIdleConnections()
		}
	}
	first, second, third := <-arrivals, <-arrivals, <-arrivals
	if h.parallel.readLimit != h.readLimit || first.proof != "" || first.remote == second.remote || second.remote != third.remote ||
		second.proof != first.expected || second.proof == second.expected || third.proof != second.proof {
		t.Fatal("unexpected channel reuse or binding")
	}
	if h.parallel.transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{}) == nil {
		t.Fatal("missing server certificate accepted")
	}
}

func TestFlowReaderDoesNotTruncate(t *testing.T) {
	data := bytes.Repeat([]byte("large enough"), 100000)
	r := flowReader{bytes.NewReader(data), 16384}
	buf := make([]byte, 512<<10)
	offset := 0
	for {
		n, err := r.Read(buf)
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 || n > r.limit || !bytes.Equal(buf[:n], data[offset:offset+n]) {
			t.Fatal("bad read", n, err)
		}
		offset += n
	}
	if offset != len(data) {
		t.Fatal("truncated body")
	}
}

func TestStreamRejectsOtherTargets(t *testing.T) {
	p := make([]byte, 40)
	p[0], p[3], p[9], p[32] = 0x45, 40, 6, 0x50
	binary.BigEndian.PutUint32(p[12:], localIP)
	binary.BigEndian.PutUint32(p[16:], resourceIP)
	binary.BigEndian.PutUint16(p[22:], 11000)
	for _, offset := range []int{0, 3, 6, 9, 12, 16, 23, 32} {
		bad := bytes.Clone(p)
		bad[offset]--
		if rewriteTCP(bad, 35000) {
			t.Fatalf("invalid field at %d", offset)
		}
	}
	if !rewriteTCP(p, 35000) || binary.BigEndian.Uint32(p[12:]) != virtualIP ||
		binary.BigEndian.Uint32(p[16:]) != localIP || binary.BigEndian.Uint16(p[22:]) != 35000 {
		t.Fatal("mapping")
	}
}
