// Package macnet defines the private socket contract between Betty and its
// socket-activated macOS network helper.
package macnet

import (
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

const SocketPath = "/var/run/local.rogue.betty.utun.sock"

const (
	Failed byte = iota
	Ready
	Denied
	Busy
	Resumed
	Authorized
)

// launchd owns the listener, so its credentials are independent of the
// process it activates. The daemon authenticates the host by audit token.
func VerifyPeerUID(c *net.UnixConn, uid uint32) error {
	fd, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var check error
	err = fd.Control(func(s uintptr) {
		cred, e := unix.GetsockoptXucred(int(s), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil || cred.Uid != uid {
			check = errors.New("unexpected peer uid")
		}
	})
	return errors.Join(err, check)
}

type Config struct {
	Endpoint netip.Addr
	DNS      netip.Addr
	Slot     uint8
	Resume   string `json:",omitempty"`
}
