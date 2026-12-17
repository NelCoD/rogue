// Betty enrollment service. The public TLS listener never serves the admin UI.
package main

import (
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	qr "github.com/skip2/go-qrcode"
	"golang.org/x/time/rate"
	"rogue.local/core"
	"rogue.local/gateway/access"
)

//go:embed panel.html
var panel []byte

func respond(w http.ResponseWriter, data any, err error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		if errors.Is(err, denied) {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	json.NewEncoder(w).Encode(data)
}
func bearer(r *http.Request) string {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(t) != 43 {
		return ""
	}
	return t
}
func (a *authority) public() http.Handler {
	mux := http.NewServeMux()
	enrollments := rate.NewLimiter(12, 48)
	mux.HandleFunc("POST /v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		if !enrollments.Allow() {
			w.WriteHeader(429)
			return
		}
		csr, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			respond(w, nil, denied)
			return
		}
		data, err := a.redeem(bearer(r), csr, r.Header.Get(core.SSHKeyHeader))
		respond(w, data, err)
	})
	mux.HandleFunc("POST /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			respond(w, nil, denied)
			return
		}
		data, err := a.refresh(hash(r.TLS.PeerCertificates[0].Raw), r.Header.Get(core.SSHKeyHeader))
		respond(w, data, err)
	})
	mux.HandleFunc("POST /v1/peers", func(w http.ResponseWriter, r *http.Request) {
		gateway, ok := a.gateways[bearer(r)]
		if !ok {
			respond(w, nil, denied)
			return
		}
		w.Header().Set(access.GatewayHeader, gateway.name)
		w.Header().Set(access.TransportHeader, gateway.transport)
		respond(w, a.grants(gateway.name), nil)
	})
	return mux
}

func (a *authority) view() any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.confirmLocked() != nil {
		return map[string]string{"error": unconfirmedMessage}
	}
	routes := map[string]string{}
	for _, r := range a.cfg.Routes {
		routes[r.ID] = strings.TrimSpace(r.ExitLocation + " " + r.RouteHint)
	}
	devices := map[string]any{}
	pending := map[string]ticket{}
	for id, d := range a.db.Devices {
		devices[id] = map[string]any{"User": d.User, "Created": d.Created}
	}
	for id, t := range a.db.Invites {
		if t.Device == "" && time.Now().Before(t.Until) {
			pending[id] = t
		}
	}
	return map[string]any{"routes": routes, "users": a.db.Users, "devices": devices, "pending": pending}
}

const unconfirmedMessage = "Запись реестра не подтверждена. Проверьте диск и обновите список перед повтором действия."

func (a *authority) local() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == "GET" && r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(panel)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/manage" || subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(a.admin)) != 1 {
			respond(w, nil, denied)
			return
		}
		var q action
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&q) != nil {
			w.WriteHeader(400)
			return
		}
		if q.Op == "list" {
			respond(w, a.view(), nil)
			return
		}
		out, err := a.manage(q)
		if err != nil {
			message := "Проверьте параметры и срок доступа."
			if strings.HasPrefix(err.Error(), "Лимит устройств") {
				message = err.Error()
			}
			if !errors.Is(err, denied) && !strings.HasPrefix(err.Error(), "Лимит устройств") {
				message = "Не удалось сохранить изменения."
			}
			if errors.Is(err, errUnconfirmed) {
				message = unconfirmedMessage
			}
			respond(w, map[string]string{"error": message}, nil)
			return
		}
		if out.Link != "" {
			png, err := qr.Encode(out.Link, qr.Medium, 768)
			if err == nil {
				out.QR = base64.StdEncoding.EncodeToString(png)
			}
		}
		respond(w, out, nil)
	})
}

// The service owns this runtime directory. Never remove an existing socket
// here: a second process must not take over a running instance's endpoint.
func listenAdminSocket(path string) (*net.UnixListener, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) || !dir.IsDir() || dir.Mode().Perm()&0027 != 0 {
		return nil, errors.New("expected a protected admin socket directory")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func run() error {
	dir := flag.String("dir", "betty-state", "private state directory")
	file := flag.String("config", "routes.json", "public route configuration")
	initMode := flag.Bool("init", false, "initialize a new directory and exit")
	checkOnly := flag.Bool("check", false, "validate routes without creating keys or opening ports")
	local := flag.String("admin", "127.0.0.1:8787", "local administration endpoint")
	socket := flag.String("admin-socket", "", "optional private Unix socket for Betty Admin")
	flag.Parse()
	admin, err := netip.ParseAddrPort(*local)
	if err != nil || !admin.Addr().IsLoopback() {
		return errors.New("admin must listen on loopback")
	}
	c, routes, err := readConfig(*file)
	if err != nil {
		return err
	}
	if *checkOnly {
		fmt.Printf("Validated %d routes\n", len(routes))
		return nil
	}
	addr := netip.MustParseAddrPort(c.Address)
	if *initMode {
		if err = initialize(*dir, addr.Addr()); err != nil {
			return err
		}
	}
	a, err := openAuthority(*dir, c, routes)
	if err != nil {
		return err
	}
	if *initMode {
		fmt.Println("Initialized. Use admin.token to open the local panel.")
		return nil
	}
	server := func(bind string, handler http.Handler) *http.Server {
		return &http.Server{Addr: bind, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	}
	pub := server(fmt.Sprintf("0.0.0.0:%d", addr.Port()), a.public())
	pub.TLSConfig = a.tls
	done := make(chan error, 3)
	if *socket != "" {
		listener, err := listenAdminSocket(*socket)
		if err != nil {
			return err
		}
		defer listener.Close()
		go func() { done <- server("", a.local()).Serve(listener) }()
	}
	go func() { done <- server(*local, a.local()).ListenAndServe() }()
	go func() { done <- pub.ListenAndServeTLS("", "") }()
	fmt.Println("Betty admin: http://" + *local)
	return <-done
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
