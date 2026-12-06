// Plain HTTPS controls built with the tunnel client's Go toolchain. These
// endpoints serve only a fixed verified GET, with or without a device cert.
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
				if r.ProtoMajor != 2 || r.TLS == nil || r.Method != "GET" || r.URL.Path != "/data" ||
					r.Host != "rogue-server:4433" || (len(r.TLS.VerifiedChains) > 0) != mutual {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", "262144")
				w.Write(payload)
			})}
		fmt.Println("https ready")
		check(server.ServeTLS(listener, "", ""))
		return
	}
	cfg.RootCAs = pool
	cfg.ServerName = "rogue-server"
	client := http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", "https://"+os.Args[1]+":4433/data", nil)
	check(err)
	req.Host = "rogue-server:4433"
	resp, err := client.Do(req)
	check(err)
	defer resp.Body.Close()
	got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(payload)+1)))
	check(err)
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 ||
		!bytes.Equal(got, payload) {
		log.Fatal("invalid HTTPS response")
	}
	fmt.Println(resp.Proto, len(got), os.Args[2])
}
