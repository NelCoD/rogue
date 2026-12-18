// Package macnet defines the private socket contract between Betty and its
// per-connection macOS network helper.
package macnet

import (
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

const Helper = "/Library/PrivilegedHelperTools/local.rogue.betty.utun"

func VerifyPeer(c *net.UnixConn, uid uint32, pid int) error {
	fd, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var check error
	err = fd.Control(func(s uintptr) {
		cred, e := unix.GetsockoptXucred(int(s), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil || cred.Uid != uid {
			check = errors.New("unexpected peer uid")
			return
		}
		if pid != 0 {
			actual, e := unix.GetsockoptInt(int(s), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
			if e != nil || actual != pid {
				check = errors.New("unexpected peer pid")
			}
		}
	})
	return errors.Join(err, check)
}

type Config struct {
	Endpoint netip.Addr
	DNS      netip.Addr
	Slot     uint8
}
