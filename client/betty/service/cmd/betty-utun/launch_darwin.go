package main

/*
#cgo LDFLAGS: -framework Security
#include <stdlib.h>
int betty_listener(void);
int betty_client(int fd, const char *hash);
*/
import "C"

import (
	"encoding/hex"
	"errors"
	"net"
	"os"
	"time"
	"unsafe"

	"rogue.local/betty/service/internal/macnet"
)

// Filled by build_macos.py from the signed arm64 slice of this package.
var hostCDHash string

func trustedClient(conn *net.UnixConn, hash string) bool {
	if _, err := hex.DecodeString(hash); len(hash) != 40 || err != nil {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	pin := C.CString(hash)
	defer C.free(unsafe.Pointer(pin))
	var ok bool
	err = raw.Control(func(fd uintptr) { ok = C.betty_client(C.int(fd), pin) != 0 })
	return err == nil && ok
}

func activatedListener() (*net.UnixListener, error) {
	fd := int(C.betty_listener())
	if fd < 0 {
		return nil, errors.New("missing launchd socket")
	}
	file := os.NewFile(uintptr(fd), "Control")
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	socket, ok := listener.(*net.UnixListener)
	if !ok {
		listener.Close()
		return nil, errors.New("unexpected socket type")
	}
	socket.SetUnlinkOnClose(false)
	return socket, nil
}

func main() {
	if len(os.Args) != 1 || os.Geteuid() != 0 || len(hostCDHash) != 40 {
		os.Exit(1)
	}
	listener, err := activatedListener()
	if err != nil {
		os.Exit(1)
	}
	defer listener.Close()
	if serve(listener, func(c *net.UnixConn) bool { return trustedClient(c, hostCDHash) }, run) != nil {
		os.Exit(1)
	}
}

// One machine-wide tunnel. Never queue a second setup behind a live one.
// Once idle we can exit. launchd will activate a new process on the next dial.
func serve(listener *net.UnixListener, authorized func(*net.UnixConn) bool, setup func(*net.UnixConn) error) error {
	busy := make(chan struct{}, 1)
	for {
		listener.SetDeadline(time.Now().Add(30 * time.Second))
		conn, err := listener.AcceptUnix()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if len(busy) == 0 {
				return nil
			}
			continue
		}
		if err != nil {
			return err
		}
		if !authorized(conn) {
			conn.Write([]byte{macnet.Denied})
			conn.Close()
			continue
		}
		select {
		case busy <- struct{}{}:
			go func() {
				if _, err := conn.Write([]byte{macnet.Authorized}); err == nil && setup(conn) != nil {
					conn.Write([]byte{macnet.Failed})
				}
				<-busy
				conn.Close()
			}()
		default:
			conn.Write([]byte{macnet.Busy})
			conn.Close()
		}
	}
}
