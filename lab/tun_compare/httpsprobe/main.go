// A standard, authenticated HTTPS fixture. Neither endpoint speaks Rogue.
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
	if os.Args[1] == "serve" {
		cert, err := tls.LoadX509KeyPair("/certs/server.crt", "/certs/server.key")
		check(err)
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.Host != "rogue-server:4433" || r.Method != "GET" || r.URL.Path != "/data" {
				http.Error(w, "unexpected request", 400)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "262144")
			w.Write(bytes.Repeat([]byte("x"), 262144))
		})
		listener, err := net.Listen("tcp4", ":4433")
		check(err)
		server := http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
		fmt.Println("https ready")
		check(server.ServeTLS(listener, "", ""))
		return
	}
	ca, err := os.ReadFile("/ca.crt")
	check(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		log.Fatal("missing CA")
	}
	// Route only this test hostname over the same fixed local DNAT as Rogue.
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "rogue-server", MinVersion: tls.VersionTLS13},
		ForceAttemptHTTP2: true, DisableKeepAlives: true}
	client := http.Client{Transport: transport, Timeout: 10 * time.Second}
	request, err := http.NewRequest("GET", "https://"+os.Args[1]+":4433/data", nil)
	check(err)
	request.Host = "rogue-server:4433"
	response, err := client.Do(request)
	check(err)
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 262145))
	check(err)
	if response.StatusCode != 200 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
		response.TLS.Version != tls.VersionTLS13 || !bytes.Equal(body, bytes.Repeat([]byte("x"), 262144)) {
		log.Fatal("unexpected HTTPS response")
	}
	fmt.Println(response.Proto, len(body))
}
