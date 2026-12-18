// Package journal writes Rogue diagnostics. Only explicitly allowed fields
// cross the boundary from the VPN process into the log writer.
package journal

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
)

type Event struct {
	Name              string
	Mode              string
	Stage             string
	Err               error
	SessionID         string
	PreviousSessionID string
	Channel           string
	Reason            string
	BuildSHA256       string
	PeerBuildSHA256   string
	QueueMode         string
	Transport         string
	Data              GatewayData
	Client            ClientData
}

// A closed vocabulary keeps both the JSON and the set of repeat keys bounded.
// Never include an error string, address, profile or request in these fields.
type fields struct {
	Level             string `json:"level"`
	Name              string `json:"event"`
	Mode              string `json:"mode,omitempty"`
	Stage             string `json:"stage,omitempty"`
	Reason            string `json:"reason,omitempty"`
	SessionID         string `json:"session_id,omitempty"`
	PreviousSessionID string `json:"previous_session_id,omitempty"`
	Channel           string `json:"channel,omitempty"`
	BuildSHA256       string `json:"build_sha256,omitempty"`
	PeerBuildSHA256   string `json:"peer_build_sha256,omitempty"`
	QueueMode         string `json:"queue_mode,omitempty"`
	Transport         string `json:"transport,omitempty"`
}

var levels = map[string]string{
	"server_started":    "INFO",
	"server_stopped":    "INFO",
	"session_started":   "INFO",
	"session_ended":     "INFO",
	"session_stats":     "INFO",
	"session_minute":    "INFO",
	"udp_connected":     "INFO",
	"channel_failed":    "WARN",
	"tls_failed":        "WARN",
	"startup_failed":    "ERROR",
	"gateway_error":     "ERROR",
	"connect_requested": "INFO",
	"connect_attempt":   "DEBUG",
	"connected":         "INFO",
	"connect_failed":    "ERROR",
	"connection_lost":   "WARN",
	"reconnecting":      "INFO",
	"reconnected":       "INFO",
	"network_changed":   "INFO",
	"suspend_gap":       "INFO",
	"udp_failed":        "WARN",
	"wfp_error":         "ERROR",
	"adapter_error":     "ERROR",
	"helper_lost":       "WARN",
	"helper_restored":   "INFO",
	"mode_fallback":     "WARN",
	"client_stats":      "INFO",
	"client_minute":     "INFO",
	"disconnected":      "INFO",
	"cleanup_completed": "INFO",
	"retrying":          "WARN",
	"auth_rejected":     "WARN",
	"queue_overflow":    "WARN",
	"capacity_reached":  "WARN",
}

func (e Event) safe() (fields, bool) {
	level, ok := levels[e.Name]
	if !ok {
		return fields{}, false
	}
	switch e.Stage {
	case "", "configuration", "firewall", "conntrack", "tun", "listen", "protocol", "serve",
		"profile", "wfp", "adapter", "connect", "tls", "pin", "stream_proof", "udp_proof",
		"requests", "streams", "session", "greeting", "read", "write", "feedback", "shutdown", "bridge",
		"dns", "routes", "cleanup", "policy", "verify", "direct", "status", "geo", "watch":
	default:
		return fields{}, false
	}
	switch e.Mode {
	case "", "full", "ru-direct":
	default:
		return fields{}, false
	}
	switch e.Channel {
	case "", "main", "udp", "tun":
	default:
		return fields{}, false
	}
	switch e.Reason {
	case "":
		e.Reason = Code(e.Err)
	case "server_stop", "invalid_frame", "peer_closed", "handshake_failed", "invalid_proof", "pin_mismatch", "certificate_invalid",
		"user_stop", "interrupt", "route_changed", "interface_changed", "suspend_gap", "no_uplink",
		"policy_mismatch", "incompatible_gateway", "not_admitted", "gateway_unavailable", "setup_failed":
	default:
		return fields{}, false
	}
	switch e.QueueMode {
	case "", "adaptive", "stock", "bounded":
	default:
		return fields{}, false
	}
	if e.Transport != "" && e.Transport != "http2_flows" {
		return fields{}, false
	}
	if !hexField(e.SessionID, 32) || !hexField(e.PreviousSessionID, 32) ||
		!hexField(e.BuildSHA256, 64) || !hexField(e.PeerBuildSHA256, 64) {
		return fields{}, false
	}
	return fields{Level: level, Name: e.Name, Mode: e.Mode, Stage: e.Stage, Reason: e.Reason,
		SessionID: e.SessionID, PreviousSessionID: e.PreviousSessionID, Channel: e.Channel,
		BuildSHA256: e.BuildSHA256, PeerBuildSHA256: e.PeerBuildSHA256, QueueMode: e.QueueMode, Transport: e.Transport}, true
}

// Diagnostic headers belong only to the primary /packets exchange. An
// absent, duplicate or malformed value must never affect admission or
// cause the whole event to be rejected by the journal's allowlist.
const (
	SessionHeader = "X-Rogue-Session-ID"
	BuildHeader   = "X-Rogue-Build-SHA256"
)

func SessionFromHeader(values []string) string { return singleHex(values, 32) }
func BuildFromHeader(values []string) string   { return singleHex(values, 64) }

func singleHex(values []string, size int) string {
	if len(values) != 1 || !hexField(values[0], size) {
		return ""
	}
	return strings.ToLower(values[0])
}

func hexField(value string, size int) bool {
	if value == "" {
		return true
	}
	if len(value) != size {
		return false
	}
	var dst [32]byte
	_, err := hex.Decode(dst[:], []byte(value))
	return err == nil
}

// Code classifies wrapped errors without ever formatting their contents.
func Code(err error) string {
	var cert *tls.CertificateVerificationError
	var network net.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &cert):
		return "certificate_invalid"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe), errors.Is(err, net.ErrClosed):
		return "closed"
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, os.ErrNotExist):
		return "not_found"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	}
	// Winsock returns native WSA codes, distinct from Go's POSIX Errno values.
	if runtime.GOOS == "windows" {
		switch {
		case errors.Is(err, syscall.Errno(10060)): // WSAETIMEDOUT
			return "timeout"
		case errors.Is(err, syscall.Errno(10061)): // WSAECONNREFUSED
			return "connection_refused"
		case errors.Is(err, syscall.Errno(10054)): // WSAECONNRESET
			return "connection_reset"
		case errors.Is(err, syscall.Errno(10051)), errors.Is(err, syscall.Errno(10065)):
			return "unreachable"
		}
	}
	return "unknown"
}
