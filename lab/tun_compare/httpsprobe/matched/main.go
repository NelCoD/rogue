// Plain HTTPS controls built with the tunnel client's Go toolchain. These
// endpoints serve fixed verified GETs, with or without a device cert.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	serving := os.Args[1] == "serve"
	mutual := os.Args[2] == "mutual"
	ca, err := os.ReadFile("/certs/ca.crt")
	check(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		log.Fatal("missing CA")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	if serving || mutual {
		who := "peer"
		if serving {
			who = "server"
		}
		cert, err := tls.LoadX509KeyPair("/certs/"+who+".crt", "/certs/"+who+".key")
		check(err)
		cfg.Certificates = []tls.Certificate{cert}
	}
	payload := bytes.Repeat([]byte("x"), 262144)
	if serving {
		cfg.SessionTicketsDisabled = true
		if mutual {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
			cfg.ClientCAs = pool
		}
		listener, err := net.Listen("tcp4", ":4433")
		check(err)
		server := http.Server{TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 || r.TLS == nil || r.Method != "GET" ||
					r.Host != "rogue-server:4433" || (len(r.TLS.VerifiedChains) > 0) != mutual {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				switch r.URL.Path {
				case "/data":
					w.Header().Set("Content-Length", "262144")
					w.Write(payload)
				case "/stream":
					w.Header().Set("Content-Length", "262144")
					w.Write(payload[:4096])
					w.(http.Flusher).Flush()
					time.Sleep(time.Second)
					w.Write(payload[4096:])
				case "/pulse":
					w.Write(payload[:96])
				default:
					http.NotFound(w, r)
				}
			})}
		fmt.Println("https ready")
		check(server.ServeTLS(listener, "", ""))
		return
	}
	cfg.RootCAs = pool
	cfg.ServerName = "rogue-server"
	newClient := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg.Clone(), ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
	}
	get := func(client *http.Client, path string) *http.Response {
		req, err := http.NewRequest("GET", "https://"+os.Args[1]+":4433/"+path, nil)
		check(err)
		req.Host = "rogue-server:4433"
		resp, err := client.Do(req)
		check(err)
		if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			log.Fatal("invalid HTTPS response")
		}
		return resp
	}
	verify := func(resp *http.Response, size int) {
		defer resp.Body.Close()
		got, err := io.ReadAll(io.LimitReader(resp.Body, int64(size+1)))
		check(err)
		if !bytes.Equal(got, payload[:size]) {
			log.Fatal("invalid HTTPS payload")
		}
	}
	if len(os.Args) == 4 && os.Args[3] == "parallel" && mutual {
		// Separate transports force two TLS connections with identical credentials.
		main := newClient()
		for i := 0; i < 4; i++ {
			verify(get(main, "pulse"), 96)
		}
		bulk := get(main, "stream")
		poll := newClient()
		for i := 0; i < 12; i++ {
			verify(get(poll, "pulse"), 96)
			time.Sleep(30 * time.Millisecond)
		}
		verify(bulk, len(payload))
		fmt.Println(bulk.Proto, len(payload), "mutual parallel 4+12x96")
		return
	}
	resp := get(newClient(), "data")
	verify(resp, len(payload))
	fmt.Println(resp.Proto, len(payload), os.Args[2])
}
