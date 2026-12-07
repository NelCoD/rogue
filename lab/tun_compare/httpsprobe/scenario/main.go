// One bounded application script, either directly over HTTP/2 or through the
// test TUN. The HTTPS service only answers local requests. It cannot forward.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

const resource = "10.246.3.3"
const exit = "10.246.3.2"
const maxMessage = 32768

func check(e error) {
	if e != nil {
		log.Fatal(e)
	}
}

func config(server bool) *tls.Config {
	ca, err := os.ReadFile("/certs/ca.crt")
	check(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		log.Fatal("invalid CA")
	}
	who := "peer"
	if server {
		who = "server"
	}
	cert, err := tls.LoadX509KeyPair("/certs/"+who+".crt", "/certs/"+who+".key")
	check(err)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	} else {
		cfg.RootCAs = pool
		cfg.ServerName = "rogue-server"
	}
	return cfg
}

func answer(msg []byte) []byte {
	if len(msg) < 8 || int(binary.BigEndian.Uint16(msg)) != len(msg) {
		return nil
	}
	n := int(binary.BigEndian.Uint16(msg[2:]))
	if n < 8 || n > maxMessage {
		return nil
	}
	h := sha256.Sum256(msg)
	return bytes.Repeat(h[:], (n+31)/32)[:n]
}

func stream(in io.Reader, out io.Writer, flush func()) {
	var buf [maxMessage]byte
	for {
		if _, err := io.ReadFull(in, buf[:8]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(buf[:]))
		if n < 8 || n > maxMessage {
			return
		}
		if _, err := io.ReadFull(in, buf[8:n]); err != nil {
			return
		}
		reply := answer(buf[:n])
		if reply == nil {
			return
		}
		if _, err := out.Write(reply); err != nil {
			return
		}
		flush()
	}
}

func serveWeb() {
	ln, err := net.Listen("tcp4", ":4433")
	check(err)
	srv := http.Server{TLSConfig: config(true), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 90 * time.Second,
		WriteTimeout: 90 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.Path != "/events" || r.Host != "rogue-server:4433" ||
				r.ProtoMajor != 2 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(200)
			flush := w.(http.Flusher).Flush
			flush()
			stream(r.Body, w, flush)
		})}
	fmt.Println("scenario ready")
	check(srv.ServeTLS(ln, "", ""))
}

func serveLocal() {
	ln, err := net.Listen("tcp4", resource+":11001")
	check(err)
	udp, err := net.ListenPacket("udp4", resource+":12001")
	check(err)
	go func() {
		var b [1400]byte
		for {
			n, a, err := udp.ReadFrom(b[:])
			check(err)
			if a.(*net.UDPAddr).IP.String() != exit {
				continue
			}
			if reply := answer(b[:n]); len(reply) > 0 && len(reply) <= 1200 {
				_, err = udp.WriteTo(reply, a)
				check(err)
			}
		}
	}()
	fmt.Println("scenario ready")
	for {
		c, err := ln.Accept()
		check(err)
		go func(c net.Conn) {
			defer c.Close()
			if c.RemoteAddr().(*net.TCPAddr).IP.String() != exit {
				return
			}
			check(c.SetDeadline(time.Now().Add(90 * time.Second)))
			stream(c, c, func() {})
		}(c)
	}
}

type channel struct {
	in  io.ReadCloser
	out io.WriteCloser
}

func open(mode string, lane int, cfg *tls.Config) channel {
	if mode == "tun" {
		network, address := "tcp4", resource+":11001"
		if lane == 1 {
			network, address = "udp4", resource+":12001"
		}
		c, err := net.DialTimeout(network, address, 5*time.Second)
		check(err)
		check(c.SetDeadline(time.Now().Add(70 * time.Second)))
		return channel{c, c}
	}
	tr := &http.Transport{TLSClientConfig: cfg.Clone(), ForceAttemptHTTP2: true}
	client := &http.Client{Transport: tr, Timeout: 70 * time.Second}
	r, w := io.Pipe()
	req, err := http.NewRequest("POST", "https://10.246.1.254:4433/events", r)
	check(err)
	req.Host = "rogue-server:4433"
	resp, err := client.Do(req)
	check(err)
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 ||
		resp.TLS.DidResume != (mode == "resume" && lane != 0) {
		log.Fatal("unexpected HTTP/2 session")
	}
	return channel{resp.Body, w}
}

func run(mode, schedule string) {
	var steps [][4]int // channel, think time in ms, request and response lengths
	check(json.Unmarshal([]byte(schedule), &steps))
	if len(steps) < 1 || len(steps) > 128 || steps[0][0] != 0 {
		log.Fatal("invalid plan")
	}
	var cfg *tls.Config
	if mode != "tun" {
		cfg = config(false)
		if mode == "resume" {
			cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		}
	}
	digest := sha256.Sum256([]byte(schedule))
	peers := map[int]channel{}
	totals := [2]int{}
	times := []int64{}
	start := time.Now()
	for i, s := range steps {
		lane, ms, n, m := s[0], s[1], s[2], s[3]
		if lane < 0 || lane > 2 || ms < 0 || ms > 30000 || n < 8 || m < 8 || n > maxMessage || m > maxMessage ||
			(lane == 1 && (n > 1200 || m > 1200)) {
			log.Fatal("invalid event")
		}
		time.Sleep(time.Duration(ms) * time.Millisecond)
		c, ok := peers[lane]
		if !ok {
			c = open(mode, lane, cfg)
			peers[lane] = c
			defer c.in.Close()
			defer c.out.Close()
		}
		msg := bytes.Repeat([]byte{byte(i)}, n)
		binary.BigEndian.PutUint16(msg, uint16(n))
		binary.BigEndian.PutUint16(msg[2:], uint16(m))
		binary.BigEndian.PutUint32(msg[4:], uint32(i))
		written, err := c.out.Write(msg)
		check(err)
		if written != n {
			check(io.ErrShortWrite)
		}
		reply := make([]byte, m)
		if lane == 1 && mode == "tun" {
			udp := c.in.(net.Conn)
			check(udp.SetReadDeadline(time.Now().Add(3 * time.Second)))
			packet := make([]byte, 1400)
			length, err := udp.Read(packet)
			check(err)
			reply = packet[:length]
		} else {
			_, err = io.ReadFull(c.in, reply)
			check(err)
		}
		if !bytes.Equal(reply, answer(msg)) {
			check(errors.New("invalid application reply"))
		}
		totals[0] += n
		totals[1] += m
		times = append(times, time.Since(start).Microseconds())
	}
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"mode": mode, "schedule": hex.EncodeToString(digest[:]),
		"channels": len(peers), "bytes": totals, "completed_us": times}))
}

func main() {
	switch os.Args[1] {
	case "web":
		serveWeb()
	case "resource":
		serveLocal()
	case "tun", "full", "resume":
		run(os.Args[1], os.Args[2])
	default:
		log.Fatal("unknown scenario role")
	}
}
